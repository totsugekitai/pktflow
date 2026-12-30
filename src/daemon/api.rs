//! REST API front-end for daemon mode, implementing the subset of the
//! Open Traffic Generator (OTG) REST API pktflow supports. Runs on a
//! plain OS thread; each request is translated into a
//! [`Command`](super::Command) and executed by the daemon loop, so
//! this layer never touches DPDK itself. Every connection with requests in
//! progress has a thread of its own, which handles them in order.
//!
//! Endpoints (all bodies are JSON; see `artifacts/openapi.yaml` in
//! open-traffic-generator/models for the full schema):
//! - `POST /config`               sets the whole configuration
//! - `GET  /config`               returns the current configuration
//! - `POST /control/state`        `choice`: `port` (`link`/`capture`)
//!   or `traffic` (`flow_transmit`)
//! - `POST /monitor/metrics`      `choice`: `port` or `flow`
//! - `POST /monitor/capture`      stops the port's capture (if
//!   running) and returns the pcapng bytes
//! - `GET  /capabilities/version`
//!
//! `PATCH /config` (update/append/delete), `POST /control/action`,
//! `POST /monitor/states` and `protocol` control state are not
//! implemented; see `TODO.md`.

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    fs::File,
    io::{self, Read},
    mem,
    net::SocketAddr,
    panic::{self, AssertUnwindSafe},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

use anyhow::{Context as aContext, Result, anyhow};
use tiny_http::{Header, Method, Response, Server, StatusCode};
use tracing::{debug, error, warn};

use crate::{
    daemon::{
        CmdResult, Command, Reply, Request,
        otg::model::{
            CaptureRequest, Config, ControlAction, ControlState, ErrorBody, MetricsRequest,
            MetricsSelector, Warning,
        },
    },
    worker::StopFlag,
};

/// How long `recv_timeout` blocks before re-checking the stop flag.
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// How long shutdown waits for requests in progress.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
/// Upper bound on accepted request bodies.
const MAX_BODY_LEN: u64 = 1 << 20;

/// A failure to answer with, mapped onto an HTTP status code and the
/// OTG `Error` schema (`{code, kind, errors}`).
struct ApiError {
    status: u16,
    kind: &'static str,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            kind: "validation",
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: 404,
            kind: "validation",
            message: message.into(),
        }
    }

    /// The daemon loop is gone (shutting down).
    fn unavailable() -> Self {
        Self {
            status: 503,
            kind: "internal",
            message: "daemon is shutting down".into(),
        }
    }
}

/// Starts the HTTP server on its own OS thread, which hands the requests of
/// each connection to a further thread. Once `stop` is signaled it stops
/// taking requests (tiny_http keeps accepting connections until the process
/// exits), waits up to [`SHUTDOWN_GRACE`] for the busy connection threads and
/// exits. Requests that remain, including those queued behind a stuck one,
/// are abandoned.
pub(super) fn spawn(
    listen: &str,
    cmd_tx: mpsc::Sender<Request>,
    stop: StopFlag,
) -> Result<thread::JoinHandle<()>> {
    let server = Server::http(listen).map_err(|e| anyhow!("Failed to listen on {listen}: {e}"))?;
    thread::Builder::new()
        .name("pktflow-api".into())
        .spawn(move || {
            serve(&server, &cmd_tx, &stop, spawn_thread);
            // Dropping the server would drop the requests still inside it,
            // each blocking on its client. The process exits next.
            mem::forget(server);
        })
        .context("Failed to spawn the API server thread")
}

/// Requests not yet handled, in arrival order, per connection (the peer
/// address is unique among live connections to one local address; listening on
/// 0.0.0.0, two connections from the same ip:port to different local
/// addresses share a queue). A connection has an entry from its first waiting
/// request until its thread finds nothing left to do.
type Waiting = Arc<Mutex<HashMap<Option<SocketAddr>, VecDeque<tiny_http::Request>>>>;

/// What a connection thread runs.
type Job = Box<dyn FnOnce() + Send>;

fn spawn_thread(_connection: Option<SocketAddr>, job: Job) -> io::Result<()> {
    thread::Builder::new()
        .name("pktflow-api-conn".into())
        .spawn(job)
        .map(drop)
}

/// Takes requests until `stop` is signaled, with `spawn` starting the thread
/// of a connection.
fn serve(
    server: &Server,
    cmd_tx: &mpsc::Sender<Request>,
    stop: &StopFlag,
    mut spawn: impl FnMut(Option<SocketAddr>, Job) -> io::Result<()>,
) {
    let waiting = Waiting::default();
    // Connections that have requests waiting but no thread yet.
    let mut unstarted: Vec<Option<SocketAddr>> = Vec::new();
    let mut spawn_failing = false;
    // Every connection thread holds a clone and nothing is ever sent: the
    // channel disconnects once no request is in progress.
    let (busy, idle) = mpsc::channel::<()>();
    // Nothing on this thread may drop or answer a request: both block on the
    // client.
    while !stop.is_signaled() {
        match server.recv_timeout(POLL_INTERVAL) {
            Ok(Some(request)) => {
                let connection = request.remote_addr().copied();
                if enqueue(&waiting, connection, request) {
                    unstarted.push(connection);
                }
            }
            Ok(None) => {}
            Err(e) => warn!("API server error: {e}"),
        }
        // Those whose thread could not be spawned are retried every time.
        unstarted.retain(|&connection| {
            let (waiting, cmd_tx, busy) = (waiting.clone(), cmd_tx.clone(), busy.clone());
            let job = Box::new(move || {
                serve_connection(connection, &waiting, &cmd_tx);
                drop(busy);
            });
            match spawn(connection, job) {
                Ok(()) => {
                    spawn_failing = false;
                    false
                }
                Err(e) => {
                    // Once per run of failures, not on every retry.
                    if !spawn_failing {
                        warn!("Failed to spawn a thread for an API connection, will retry: {e}");
                    }
                    spawn_failing = true;
                    true
                }
            }
        });
    }
    // Requests may still be queued, for want of a thread or behind a stuck
    // one. They are abandoned: the queue is leaked so that dropping the last
    // reference here cannot drop them. The process exits next.
    mem::forget(waiting);
    drop(busy);
    if idle.recv_timeout(SHUTDOWN_GRACE) == Err(mpsc::RecvTimeoutError::Timeout) {
        // These threads never touch DPDK.
        warn!("Abandoning API requests still in progress.");
    }
}

/// Queues the request behind the others of its connection. Returns `true` if
/// the connection had no entry, so that it needs a thread.
fn enqueue(waiting: &Waiting, connection: Option<SocketAddr>, request: tiny_http::Request) -> bool {
    match waiting.lock().unwrap().entry(connection) {
        Entry::Occupied(mut entry) => {
            entry.get_mut().push_back(request);
            false
        }
        Entry::Vacant(entry) => {
            entry.insert(VecDeque::from([request]));
            true
        }
    }
}

/// Takes the connection's next request, removing its entry if there is none.
/// Both happen under one lock, so no request can be left without a thread.
/// The lock is released on return: handling a request may block.
fn next_request(waiting: &Waiting, connection: Option<SocketAddr>) -> Option<tiny_http::Request> {
    let mut waiting = waiting.lock().unwrap();
    let request = waiting.get_mut(&connection).and_then(VecDeque::pop_front);
    if request.is_none() {
        waiting.remove(&connection);
    }
    request
}

/// Handles the requests of one connection, one at a time and in order: this
/// keeps pipelined commands in order and lets a client that does not read
/// its responses tie up only one thread.
fn serve_connection(
    connection: Option<SocketAddr>,
    waiting: &Waiting,
    cmd_tx: &mpsc::Sender<Request>,
) {
    while let Some(request) = next_request(waiting, connection) {
        // A panic (tiny_http has one for an absurd Content-Length) must not
        // kill this thread: the connection's entry would stay, and nothing
        // would serve it again. AssertUnwindSafe: all the closure captures is
        // the request, which is consumed here and never seen again, and a
        // channel sender, which a panic cannot leave half updated. No lock is
        // held meanwhile.
        let handled = panic::catch_unwind(AssertUnwindSafe(|| handle(request, cmd_tx)));
        if handled.is_err() {
            error!("Panic while handling an API request from {connection:?}.");
        }
    }
}

fn handle(mut request: tiny_http::Request, cmd_tx: &mpsc::Sender<Request>) {
    let method = request.method().clone();
    let url = request.url().to_string();
    debug!("API request: {method} {url}");

    let mut body = String::new();
    if let Err(e) = request
        .as_reader()
        .take(MAX_BODY_LEN)
        .read_to_string(&mut body)
    {
        respond(
            request,
            error_response(400, "validation", &format!("unreadable body: {e}")),
        );
        return;
    }

    let path = url.split('?').next().unwrap_or("");
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    let outcome = route(&method, &segments, &body).and_then(|cmd| dispatch(cmd, cmd_tx));
    let response = match outcome {
        Ok(Reply::Empty) => json_response(200, &Warning::none()),
        Ok(Reply::Config(config)) => json_response(200, &config),
        Ok(Reply::Metrics(metrics)) => json_response(200, &metrics),
        Ok(Reply::Version(version)) => json_response(200, &version),
        Ok(Reply::Pcap(file)) => file_response(file),
        Err(e) => error_response(e.status, e.kind, &e.message),
    };
    respond(request, response);
}

fn route(method: &Method, segments: &[&str], body: &str) -> Result<Command, ApiError> {
    match (method, segments) {
        (Method::Post, ["config"]) => {
            let config: Config = parse_body(body)?;
            Ok(Command::SetConfig(config))
        }
        (Method::Get, ["config"]) => Ok(Command::GetConfig),
        (Method::Post, ["control", "state"]) => {
            let state: ControlState = parse_body(body)?;
            let action = ControlAction::try_from(state)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            Ok(Command::SetControlState(action))
        }
        (Method::Post, ["monitor", "metrics"]) => {
            let req: MetricsRequest = parse_body(body)?;
            let selector = MetricsSelector::try_from(req)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            Ok(Command::GetMetrics(selector))
        }
        (Method::Post, ["monitor", "capture"]) => {
            let req: CaptureRequest = parse_body(body)?;
            Ok(Command::GetCapture(req))
        }
        (Method::Get, ["capabilities", "version"]) => Ok(Command::GetVersion),
        _ => Err(ApiError::not_found("no such endpoint")),
    }
}

/// Sends the command to the daemon loop and waits for its outcome.
fn dispatch(cmd: Command, cmd_tx: &mpsc::Sender<Request>) -> Result<Reply, ApiError> {
    let (reply_tx, reply_rx) = mpsc::channel::<CmdResult>();
    cmd_tx
        .send(Request {
            cmd,
            reply: reply_tx,
        })
        .map_err(|_| ApiError::unavailable())?;
    match reply_rx.recv() {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(message)) => Err(ApiError::bad_request(message)),
        Err(_) => Err(ApiError::unavailable()),
    }
}

fn parse_body<'a, T: serde::Deserialize<'a>>(body: &'a str) -> Result<T, ApiError> {
    serde_json::from_str(body).map_err(|e| ApiError::bad_request(format!("invalid body: {e}")))
}

struct HttpReply {
    status: u16,
    content_type: &'static str,
    body: Body,
}

enum Body {
    Bytes(Vec<u8>),
    /// Streamed from the file, so that a client that does not read its
    /// response holds no copy of it.
    File {
        file: File,
        len: usize,
    },
}

fn json_response(status: u16, value: &impl serde::Serialize) -> HttpReply {
    HttpReply {
        status,
        content_type: "application/json",
        body: Body::Bytes(serde_json::to_vec(value).expect("response types always serialize")),
    }
}

/// A 200 reply carrying the whole file, or a 500 if its length is unknown.
fn file_response(file: File) -> HttpReply {
    let len = file
        .metadata()
        .map_err(anyhow::Error::from)
        .and_then(|m| usize::try_from(m.len()).map_err(anyhow::Error::from));
    match len {
        Ok(len) => HttpReply {
            status: 200,
            content_type: "application/octet-stream",
            body: Body::File { file, len },
        },
        Err(e) => error_response(
            500,
            "internal",
            &format!("failed to read the size of the capture file: {e}"),
        ),
    }
}

fn error_response(status: u16, kind: &'static str, message: &str) -> HttpReply {
    json_response(
        status,
        &ErrorBody {
            code: status,
            kind,
            errors: vec![message.to_string()],
        },
    )
}

fn respond(request: tiny_http::Request, reply: HttpReply) {
    let header = Header::from_bytes("Content-Type", reply.content_type)
        .expect("static content type is a valid header");
    let status = StatusCode(reply.status);
    let sent = match reply.body {
        Body::Bytes(data) => request.respond(
            Response::from_data(data)
                .with_status_code(status)
                .with_header(header),
        ),
        // Without the threshold, tiny_http sends long bodies chunked and
        // without a Content-Length.
        Body::File { file, len } => request.respond(
            Response::new(status, vec![header], file.take(len as u64), Some(len), None)
                .with_chunked_threshold(usize::MAX),
        ),
    };
    if let Err(e) = sent {
        warn!("Failed to send API response: {e}");
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Write},
        net::{Shutdown, TcpStream},
    };

    use super::*;

    /// Generous bound for anything that must not block.
    const TIMEOUT: Duration = Duration::from_secs(5);

    struct TestServer {
        addr: SocketAddr,
        stop: StopFlag,
        /// Receives once `serve` has returned.
        ended: mpsc::Receiver<()>,
    }

    /// Runs `serve` on an ephemeral port, with `daemon` standing in for the
    /// daemon loop.
    fn start_server(daemon: impl FnMut(Request) + Send + 'static) -> TestServer {
        start_server_with(daemon, spawn_thread)
    }

    /// [`start_server`], with `spawn` starting the connection threads.
    fn start_server_with(
        daemon: impl FnMut(Request) + Send + 'static,
        spawn: impl FnMut(Option<SocketAddr>, Job) -> io::Result<()> + Send + 'static,
    ) -> TestServer {
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        thread::spawn(move || cmd_rx.into_iter().for_each(daemon));
        let stop = StopFlag::new();
        let (ended_tx, ended) = mpsc::channel();
        let serve_stop = stop.clone();
        thread::spawn(move || {
            serve(&server, &cmd_tx, &serve_stop, spawn);
            let _ = ended_tx.send(());
        });
        TestServer { addr, stop, ended }
    }

    /// Answers `GET /config`, the only request the tests complete.
    fn answer(request: Request) {
        let reply = match request.cmd {
            Command::GetConfig => Ok(Reply::Config(Config::default())),
            _ => Err("unexpected command".to_string()),
        };
        let _ = request.reply.send(reply);
    }

    fn send(addr: SocketAddr, data: &str) -> TcpStream {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.write_all(data.as_bytes()).unwrap();
        stream
    }

    fn get_config(addr: SocketAddr) -> TcpStream {
        send(addr, GET_CONFIG)
    }

    fn status_line(stream: &TcpStream) -> String {
        let mut line = String::new();
        BufReader::new(stream)
            .read_line(&mut line)
            .expect("no response in time");
        line.trim_end().to_string()
    }

    /// Sends a request whose body never completes, and returns once its
    /// handler is waiting for the rest.
    fn unfinished_request(addr: SocketAddr) -> TcpStream {
        // tiny_http reads bodies up to 1024 bytes before handing the request
        // over, and answers "100 Continue" when the handler starts reading.
        let mut stream = send(
            addr,
            "POST /config HTTP/1.1\r\nHost: pktflow\r\nContent-Length: 2000\r\n\
             Expect: 100-continue\r\n\r\n",
        );
        assert_eq!(status_line(&stream), "HTTP/1.1 100 Continue");
        stream.write_all(b"{").unwrap();
        stream
    }

    /// Reads one response of a connection that stays open.
    fn read_response(reader: &mut BufReader<&TcpStream>) -> (String, Vec<String>, Vec<u8>) {
        let mut line = |what: &str| {
            let mut line = String::new();
            reader.read_line(&mut line).expect(what);
            line.trim_end().to_string()
        };
        let status = line("no response in time");
        let headers: Vec<String> = std::iter::from_fn(|| Some(line("unfinished response head")))
            .take_while(|header| !header.is_empty())
            .collect();
        let length = headers
            .iter()
            .find_map(|h| h.strip_prefix("Content-Length: "))
            .map_or(0, |value| value.parse().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        (status, headers, body)
    }

    const GET_CONFIG: &str = "GET /config HTTP/1.1\r\nHost: pktflow\r\n\r\n";
    const GET_VERSION: &str = "GET /capabilities/version HTTP/1.1\r\nHost: pktflow\r\n\r\n";

    #[test]
    fn pipelined_requests_of_a_connection_are_handled_one_at_a_time() {
        let (received_tx, received) = mpsc::channel::<Request>();
        let server = start_server(move |request| received_tx.send(request).unwrap());
        let client = send(server.addr, &GET_CONFIG.repeat(3));

        let mut request = received.recv_timeout(TIMEOUT).unwrap();
        for _ in 0..2 {
            assert!(
                received.recv_timeout(Duration::from_millis(300)).is_err(),
                "a request was dispatched before the previous one was answered"
            );
            answer(request);
            request = received.recv_timeout(TIMEOUT).unwrap();
        }
        answer(request);

        let mut reader = BufReader::new(&client);
        for _ in 0..3 {
            assert_eq!(read_response(&mut reader).0, "HTTP/1.1 200 OK");
        }
        server.stop.signal();
    }

    #[test]
    fn a_request_arriving_while_its_predecessor_is_handled_waits_for_it() {
        let (received_tx, received) = mpsc::channel::<Request>();
        let server = start_server(move |request| received_tx.send(request).unwrap());
        let mut client = send(server.addr, GET_CONFIG);
        // Its thread has taken it, and the queue is empty.
        let first = received.recv_timeout(TIMEOUT).unwrap();

        client.write_all(GET_CONFIG.as_bytes()).unwrap();

        assert!(
            received.recv_timeout(Duration::from_millis(300)).is_err(),
            "the second request was dispatched before the first was answered"
        );
        answer(first);
        answer(received.recv_timeout(TIMEOUT).unwrap());
        let mut reader = BufReader::new(&client);
        for _ in 0..2 {
            assert_eq!(read_response(&mut reader).0, "HTTP/1.1 200 OK");
        }
        server.stop.signal();
    }

    #[test]
    fn pipelined_commands_reach_the_daemon_in_the_order_sent() {
        let (order_tx, order) = mpsc::channel();
        let server = start_server(move |request| {
            let is_version = matches!(request.cmd, Command::GetVersion);
            order_tx.send(is_version).unwrap();
            let _ = request.reply.send(Ok(Reply::Empty));
        });
        let pairs = 100;
        let client = send(
            server.addr,
            &[GET_CONFIG, GET_VERSION].concat().repeat(pairs),
        );

        let mut reader = BufReader::new(&client);
        for _ in 0..pairs * 2 {
            assert_eq!(read_response(&mut reader).0, "HTTP/1.1 200 OK");
        }
        let received: Vec<bool> = order.try_iter().collect();
        assert_eq!(received, [false, true].repeat(pairs));
        server.stop.signal();
    }

    fn no_thread() -> io::Error {
        io::Error::other("no more threads")
    }

    #[test]
    fn a_connection_waits_for_its_thread_without_holding_up_others() {
        // The connection whose threads cannot be spawned.
        let broken = Arc::new(Mutex::new(None));
        let (failed_tx, failed) = mpsc::channel();
        let spawn_broken = broken.clone();
        let server = start_server_with(answer, move |connection, job| {
            if connection == *spawn_broken.lock().unwrap() {
                failed_tx.send(()).unwrap();
                Err(no_thread())
            } else {
                spawn_thread(connection, job)
            }
        });
        let mut first = TcpStream::connect(server.addr).unwrap();
        first.set_read_timeout(Some(TIMEOUT)).unwrap();
        *broken.lock().unwrap() = Some(first.local_addr().unwrap());
        first.write_all(GET_CONFIG.repeat(2).as_bytes()).unwrap();
        failed.recv_timeout(TIMEOUT).unwrap();

        assert_eq!(status_line(&get_config(server.addr)), "HTTP/1.1 200 OK");
        // It is retried, and fails again.
        failed.recv_timeout(TIMEOUT).unwrap();

        *broken.lock().unwrap() = None;
        let mut reader = BufReader::new(&first);
        for _ in 0..2 {
            assert_eq!(read_response(&mut reader).0, "HTTP/1.1 200 OK");
        }
        server.stop.signal();
    }

    #[test]
    fn stopping_is_prompt_when_no_thread_can_be_spawned() {
        let (failed_tx, failed) = mpsc::channel();
        let server = start_server_with(answer, move |_, _| {
            // The test stops listening once it has seen one failure.
            let _ = failed_tx.send(());
            Err(no_thread())
        });
        // Dropping this request would block until its body is complete.
        let _unfinished = send(
            server.addr,
            "POST /config HTTP/1.1\r\nHost: pktflow\r\nContent-Length: 2000\r\n\r\n{",
        );
        failed.recv_timeout(TIMEOUT).unwrap();

        server.stop.signal();
        server.ended.recv_timeout(SHUTDOWN_GRACE).unwrap();
    }

    /// An open temporary file holding `content`, already unlinked.
    fn temp_file(name: &str, content: &[u8]) -> File {
        let path =
            std::env::temp_dir().join(format!("pktflow-test-{}-{name}.pcapng", std::process::id()));
        std::fs::write(&path, content).unwrap();
        let file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }

    #[test]
    fn a_capture_is_sent_whole_with_its_length() {
        // Both sides of tiny_http's default chunking threshold (32 KiB).
        for len in [100, 100_000] {
            let content: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut file = Some(temp_file(&format!("download-{len}"), &content));
            let server = start_server(move |request| {
                assert!(matches!(request.cmd, Command::GetCapture(_)));
                let _ = request.reply.send(Ok(Reply::Pcap(file.take().unwrap())));
            });
            let body = r#"{"port_name": "p1"}"#;
            let client = send(
                server.addr,
                &format!(
                    "POST /monitor/capture HTTP/1.1\r\nHost: pktflow\r\n\
                     Content-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            );

            let (status, headers, received) = read_response(&mut BufReader::new(&client));

            assert_eq!(status, "HTTP/1.1 200 OK");
            for expected in [
                "Content-Type: application/octet-stream".to_string(),
                format!("Content-Length: {len}"),
            ] {
                assert!(headers.contains(&expected), "{len}: {headers:?}");
            }
            assert!(received == content, "{len}: wrong content");
            server.stop.signal();
        }
    }

    #[test]
    fn a_panic_while_handling_a_request_does_not_strand_the_next_ones() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let receive = || server.recv_timeout(TIMEOUT).unwrap().unwrap();
        // tiny_http panics with "capacity overflow" when it drops the unread
        // rest of this body.
        let bad_client = send(
            addr,
            "POST /config HTTP/1.1\r\nHost: pktflow\r\n\
             Content-Length: 18446744073709551615\r\n\r\n{",
        );
        bad_client.shutdown(Shutdown::Write).unwrap();
        let bad = receive();
        let client = get_config(addr);
        let good = receive();
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        thread::spawn(move || cmd_rx.into_iter().for_each(answer));

        // Both under one key, as if the second followed on that connection.
        let waiting = Waiting::default();
        let key = bad.remote_addr().copied();
        assert!(enqueue(&waiting, key, bad));
        assert!(!enqueue(&waiting, key, good));
        serve_connection(key, &waiting, &cmd_tx);

        assert_eq!(status_line(&client), "HTTP/1.1 200 OK");
        assert!(waiting.lock().unwrap().is_empty());
    }

    #[test]
    fn an_unfinished_request_does_not_block_others() {
        let server = start_server(answer);
        let _unfinished = unfinished_request(server.addr);
        let other = get_config(server.addr);
        assert_eq!(status_line(&other), "HTTP/1.1 200 OK");
        server.stop.signal();
    }

    #[test]
    fn stopping_an_idle_server_does_not_wait_out_the_grace_period() {
        let server = start_server(answer);
        assert_eq!(status_line(&get_config(server.addr)), "HTTP/1.1 200 OK");
        let stopped_at = std::time::Instant::now();
        server.stop.signal();
        server.ended.recv_timeout(TIMEOUT).unwrap();
        assert!(stopped_at.elapsed() < SHUTDOWN_GRACE);
    }

    #[test]
    fn stopping_waits_a_bounded_time_for_requests_in_progress() {
        let (received_tx, received) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let server = start_server(move |request| {
            received_tx.send(()).unwrap();
            released.recv().unwrap();
            answer(request);
        });
        let _unfinished = unfinished_request(server.addr);
        let pending = get_config(server.addr);
        received.recv_timeout(TIMEOUT).unwrap();

        let stopped_at = std::time::Instant::now();
        server.stop.signal();
        assert_eq!(
            server.ended.recv_timeout(SHUTDOWN_GRACE / 2),
            Err(mpsc::RecvTimeoutError::Timeout),
            "serve returned with a request in progress"
        );
        release.send(()).unwrap();
        assert_eq!(status_line(&pending), "HTTP/1.1 200 OK");
        // The unfinished request is abandoned.
        server.ended.recv_timeout(TIMEOUT).unwrap();
        assert!(stopped_at.elapsed() < SHUTDOWN_GRACE * 3);
    }

    #[test]
    fn routes_get_config() {
        let cmd = route(&Method::Get, &["config"], "").unwrap_or_else(|e| panic!("{}", e.message));
        assert!(matches!(cmd, Command::GetConfig));
    }

    #[test]
    fn routes_post_config_with_ports_and_flows() {
        let body = r#"{
            "ports": [{"name": "p1", "location": "0000:02:00.0"}],
            "flows": [{
                "name": "f1",
                "tx_rx": {"choice": "port", "port": {"tx_name": "p1", "rx_names": ["p1"]}},
                "packet": [
                    {"choice": "ethernet", "ethernet": {
                        "src": {"choice": "value", "value": "00:11:22:33:44:55"},
                        "dst": {"choice": "value", "value": "66:77:88:99:aa:bb"}
                    }},
                    {"choice": "ipv4", "ipv4": {
                        "src": {"choice": "value", "value": "10.0.0.1"},
                        "dst": {"choice": "value", "value": "10.0.0.2"}
                    }}
                ]
            }]
        }"#;
        let cmd =
            route(&Method::Post, &["config"], body).unwrap_or_else(|e| panic!("{}", e.message));
        let Command::SetConfig(config) = cmd else {
            panic!("expected SetConfig");
        };
        assert_eq!(config.ports.len(), 1);
        assert_eq!(config.flows.len(), 1);
    }

    #[test]
    fn rejects_invalid_control_state_choice() {
        let body = r#"{"choice": "protocol"}"#;
        let err = route(&Method::Post, &["control", "state"], body)
            .err()
            .expect("must be rejected");
        assert_eq!(err.status, 400);
    }

    #[test]
    fn routes_control_state_flow_transmit_start() {
        let body = r#"{"choice": "traffic", "traffic": {"choice": "flow_transmit", "flow_transmit": {"flow_names": ["f1"], "state": "start"}}}"#;
        let cmd = route(&Method::Post, &["control", "state"], body)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let Command::SetControlState(ControlAction::FlowTransmit { flow_names, .. }) = cmd else {
            panic!("expected FlowTransmit");
        };
        assert_eq!(flow_names, vec!["f1".to_string()]);
    }

    #[test]
    fn routes_monitor_metrics_port_choice() {
        let body = r#"{"choice": "port", "port": {"port_names": []}}"#;
        let cmd = route(&Method::Post, &["monitor", "metrics"], body)
            .unwrap_or_else(|e| panic!("{}", e.message));
        assert!(matches!(cmd, Command::GetMetrics(MetricsSelector::Port(_))));
    }

    #[test]
    fn routes_monitor_capture() {
        let body = r#"{"port_name": "p1"}"#;
        let cmd = route(&Method::Post, &["monitor", "capture"], body)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let Command::GetCapture(req) = cmd else {
            panic!("expected GetCapture");
        };
        assert_eq!(req.port_name, "p1");
    }

    #[test]
    fn unknown_route_is_not_found() {
        let err = route(&Method::Get, &["nope"], "").err().expect("404");
        assert_eq!(err.status, 404);
    }
}
