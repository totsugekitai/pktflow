//! REST API front-end for daemon mode, implementing the subset of the
//! Open Traffic Generator (OTG) REST API pktflow supports. Each request is
//! translated into a [`Command`](super::Command) and executed by the daemon
//! loop, so this layer never touches DPDK itself. The HTTP transport, with
//! its limits and timeouts, is [`http`].
//! Requests that a web page in a browser caused are refused where their headers
//! tell; see [`access`], and `route` for what this asks of `GET` endpoints.
//!
//! Endpoints (all bodies are JSON; see `artifacts/openapi.yaml` in
//! open-traffic-generator/models for the full schema):
//! - `POST /config`               sets the whole configuration
//! - `GET  /config`               returns the current configuration
//! - `PATCH /config`              updates the rate and/or size of flows,
//!   also of transmitting ones
//! - `PATCH /config/append`       adds flows
//! - `PATCH /config/delete`       removes flows
//! - `POST /control/state`        `choice`: `port` (`link`/`capture`)
//!   or `traffic` (`flow_transmit`)
//! - `POST /monitor/metrics`      `choice`: `port` or `flow`
//! - `POST /monitor/capture`      stops the port's capture (if
//!   running) and returns the capture file, or a slice of it
//! - `GET  /capabilities/version`
//!
//! `POST /control/action`, `POST /monitor/states` and `protocol` control
//! state are not implemented; see `docs/specs/daemon-api.md`.

use std::{
    fs::File,
    io::{Seek, SeekFrom},
    net::TcpListener,
    sync::{Arc, mpsc},
    thread,
};

use anyhow::{Context as aContext, Result};
use hyper::{HeaderMap, Method, StatusCode, Uri};
use tokio::{
    sync::{Semaphore, oneshot},
    task::JoinHandle,
};
use tracing::debug;

use crate::{
    capture_format::{self, CaptureFormat, Slice},
    config::HostName,
    daemon::{
        CmdResult, Command, Reply, Request, access,
        http::{self, Body, Failure, Handler, HttpReply, Limits},
        otg::{
            capture::{CaptureQuery, Packets},
            model::{
                CaptureRequest, Config, ConfigAppendResources, ConfigDeleteResources, ConfigUpdate,
                ControlAction, ControlState, ErrorBody, MetricsRequest, MetricsSelector, Warning,
            },
            patch::{FlowsAppend, FlowsDelete, FlowsUpdate},
        },
    },
    worker::StopFlag,
};

/// A failure to answer with, mapped onto an HTTP status code and the
/// OTG `Error` schema (`{code, kind, errors}`).
struct ApiError {
    status: StatusCode,
    kind: &'static str,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            kind: "validation",
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            kind: "validation",
            message: message.into(),
        }
    }

    /// The daemon loop is gone (shutting down).
    fn unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            kind: "internal",
            message: "daemon is shutting down".into(),
        }
    }
}

/// Starts the HTTP server on its own OS thread, which runs a single-threaded
/// runtime; see [`http::spawn`] for how it behaves once `stop` is signaled.
pub(super) fn spawn(
    listen: &str,
    allowed_hosts: Vec<HostName>,
    cmd_tx: mpsc::Sender<Request>,
    stop: StopFlag,
) -> Result<thread::JoinHandle<()>> {
    let listener =
        TcpListener::bind(listen).with_context(|| format!("Failed to listen on {listen}"))?;
    serve_on(listener, allowed_hosts, cmd_tx, stop)
}

/// [`spawn`] on an already bound listener.
fn serve_on(
    listener: TcpListener,
    allowed_hosts: Vec<HostName>,
    cmd_tx: mpsc::Sender<Request>,
    stop: StopFlag,
) -> Result<thread::JoinHandle<()>> {
    let api = Api::new(cmd_tx, allowed_hosts);
    http::spawn(listener, Arc::new(api), Limits::PRODUCTION, stop)
}

/// The OTG endpoints on top of the HTTP transport.
struct Api {
    cmd_tx: mpsc::Sender<Request>,
    /// Names, besides `localhost`, that requests may address the daemon by.
    allowed_hosts: Vec<HostName>,
    /// One permit per capture file that may be walked at a time.
    walks: Arc<Semaphore>,
}

/// The most capture files walked at a time. A walk of a large file keeps a
/// thread of the runtime's blocking pool for long, and file downloads need that
/// pool too, so walks must not be able to take all of it. A request beyond this
/// is refused rather than queued: a waiting request keeps its connection slot
/// even if its client is gone, so clients that send one and disconnect could
/// take all connections.
const MAX_WALKS: usize = 2;
// Downloads need threads of the pool while the walks have theirs.
const _: () = assert!(MAX_WALKS < http::MAX_BLOCKING_THREADS);

impl Api {
    fn new(cmd_tx: mpsc::Sender<Request>, allowed_hosts: Vec<HostName>) -> Self {
        Self {
            cmd_tx,
            allowed_hosts,
            walks: Arc::new(Semaphore::new(MAX_WALKS)),
        }
    }
}

impl Handler for Api {
    fn admit(&self, headers: &HeaderMap) -> Result<(), HttpReply> {
        access::check(headers, &self.allowed_hosts).map_err(|refusal| {
            // Any client can bring this about, so it must not flood the log.
            debug!("API request refused: {refusal}");
            error_response(StatusCode::FORBIDDEN, "validation", &refusal.to_string())
        })
    }

    async fn handle(&self, method: Method, uri: Uri, body: String) -> HttpReply {
        let segments: Vec<&str> = uri.path().split('/').filter(|s| !s.is_empty()).collect();
        let outcome = match route(&method, &segments, &body) {
            Ok(cmd) => dispatch(cmd, &self.cmd_tx).await,
            Err(e) => Err(e),
        };
        match outcome {
            Ok(Reply::Empty) => json_response(StatusCode::OK, &Warning::none()),
            Ok(Reply::Warnings(warnings)) => json_response(StatusCode::OK, &Warning { warnings }),
            Ok(Reply::Config(config)) => json_response(StatusCode::OK, &config),
            Ok(Reply::Metrics(metrics)) => json_response(StatusCode::OK, &metrics),
            Ok(Reply::Version(version)) => json_response(StatusCode::OK, &version),
            Ok(Reply::Capture {
                file,
                format,
                packets,
            }) => match packets {
                Packets::All => file_response(file),
                Packets::Slice(slice) => {
                    slice_response(self.walks.clone(), file, format, slice).await
                }
            },
            Err(e) => error_response(e.status, e.kind, &e.message),
        }
    }

    fn failure(&self, failure: Failure) -> HttpReply {
        match failure {
            Failure::BodyTooLarge { limit } => error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "validation",
                &format!("the request body is larger than {limit} bytes"),
            ),
            Failure::BodyTimeout => error_response(
                StatusCode::REQUEST_TIMEOUT,
                "validation",
                "the request body did not arrive in time",
            ),
            Failure::Panic => error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "failed to handle the request",
            ),
            Failure::BodyUnreadable(reason) => error_response(
                StatusCode::BAD_REQUEST,
                "validation",
                &format!("unreadable body: {reason}"),
            ),
        }
    }
}

/// Maps a request to its command.
///
/// A `GET` endpoint must not change anything: a `GET` caused by a web page
/// cannot always be told apart from another client's (browsers may send neither
/// `Origin` nor `Sec-Fetch-Site` with it), so [`access`] may let it through.
fn route(method: &Method, segments: &[&str], body: &str) -> Result<Command, ApiError> {
    match (method, segments) {
        (&Method::POST, ["config"]) => {
            let config: Config = parse_body(body)?;
            Ok(Command::SetConfig(config))
        }
        (&Method::GET, ["config"]) => Ok(Command::GetConfig),
        (&Method::PATCH, ["config"]) => {
            let req: ConfigUpdate = parse_body(body)?;
            let update =
                FlowsUpdate::try_from(req).map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            Ok(Command::UpdateConfig(update))
        }
        (&Method::PATCH, ["config", "append"]) => {
            let entries: Vec<ConfigAppendResources> = parse_body(body)?;
            let append = FlowsAppend::try_from(entries)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            Ok(Command::AppendConfig(append))
        }
        (&Method::PATCH, ["config", "delete"]) => {
            let entries: Vec<ConfigDeleteResources> = parse_body(body)?;
            let delete = FlowsDelete::try_from(entries)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            Ok(Command::DeleteConfig(delete))
        }
        (&Method::POST, ["control", "state"]) => {
            let state: ControlState = parse_body(body)?;
            let action = ControlAction::try_from(state)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            Ok(Command::SetControlState(action))
        }
        (&Method::POST, ["monitor", "metrics"]) => {
            let req: MetricsRequest = parse_body(body)?;
            let selector = MetricsSelector::try_from(req)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            Ok(Command::GetMetrics(selector))
        }
        (&Method::POST, ["monitor", "capture"]) => {
            let req: CaptureRequest = parse_body(body)?;
            let query =
                CaptureQuery::try_from(req).map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            Ok(Command::GetCapture(query))
        }
        (&Method::GET, ["capabilities", "version"]) => Ok(Command::GetVersion),
        _ => Err(ApiError::not_found("no such endpoint")),
    }
}

/// Sends the command to the daemon loop and waits for its outcome.
async fn dispatch(cmd: Command, cmd_tx: &mpsc::Sender<Request>) -> Result<Reply, ApiError> {
    let (reply_tx, reply_rx) = oneshot::channel::<CmdResult>();
    cmd_tx
        .send(Request {
            cmd,
            reply: reply_tx,
        })
        .map_err(|_| ApiError::unavailable())?;
    match reply_rx.await {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(message)) => Err(ApiError::bad_request(message)),
        Err(_) => Err(ApiError::unavailable()),
    }
}

fn parse_body<'a, T: serde::Deserialize<'a>>(body: &'a str) -> Result<T, ApiError> {
    serde_json::from_str(body).map_err(|e| ApiError::bad_request(format!("invalid body: {e}")))
}

fn json_response(status: StatusCode, value: &impl serde::Serialize) -> HttpReply {
    HttpReply {
        status,
        content_type: "application/json",
        body: Body::Bytes(serde_json::to_vec(value).expect("response types always serialize")),
    }
}

/// A 200 reply carrying a capture file: `head`, then `len` bytes of `file`.
fn capture_reply(head: Vec<u8>, file: File, len: u64) -> HttpReply {
    HttpReply {
        status: StatusCode::OK,
        content_type: "application/octet-stream",
        body: Body::File { head, file, len },
    }
}

/// A 200 reply carrying the whole file, or a 500 if its length is unknown.
fn file_response(file: File) -> HttpReply {
    let len = file.metadata().map(|m| m.len());
    match len {
        Ok(len) => capture_reply(Vec::new(), file, len),
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            &format!("failed to read the size of the capture file: {e}"),
        ),
    }
}

/// A 200 reply carrying a capture file of `slice` of the capture `file`, or a
/// 500 if the packets cannot be found in it, or a 503 if none of the `walks` is
/// free.
async fn slice_response(
    walks: Arc<Semaphore>,
    mut file: File,
    format: CaptureFormat,
    slice: Slice,
) -> HttpReply {
    let walk = move || {
        let excerpt = capture_format::locate(&file, format, slice)?;
        file.seek(SeekFrom::Start(excerpt.offset))
            .context("failed to go to the first packet of the capture file")?;
        anyhow::Ok((file, excerpt))
    };
    let Some(walked) = spawn_walk(walks, walk) else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "internal",
            "too many slices of capture files are being read, try again later",
        );
    };
    let found = walked.await;
    let found = found
        .context("failed to read the capture file")
        .and_then(|found| found);
    match found {
        Ok((file, excerpt)) => capture_reply(excerpt.head, file, excerpt.len),
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            &format!("{e:#}"),
        ),
    }
}

/// Runs `walk` on the blocking pool, because walking a large file takes long
/// and must not hold up the runtime. `None`, without running it, if none of the
/// `walks` is free.
fn spawn_walk<T: Send + 'static>(
    walks: Arc<Semaphore>,
    walk: impl FnOnce() -> T + Send + 'static,
) -> Option<JoinHandle<T>> {
    let permit = walks.try_acquire_owned().ok()?;
    Some(tokio::task::spawn_blocking(move || {
        // Held as long as the walk runs, also if nothing waits for it any more
        // because the client is gone.
        let _permit = permit;
        walk()
    }))
}

fn error_response(status: StatusCode, kind: &'static str, message: &str) -> HttpReply {
    json_response(
        status,
        &ErrorBody {
            code: status.as_u16(),
            kind,
            errors: vec![message.to_string()],
        },
    )
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{Ipv4Addr, SocketAddr, TcpStream},
        time::Duration,
    };

    use super::*;
    use crate::daemon::otg::{model::TransmitState, patch::FlowsDelete};

    /// Generous bound for anything that must not block.
    const TIMEOUT: Duration = Duration::from_secs(5);
    /// Nothing arrives for long enough to say that it is being held back.
    const QUIET: Duration = Duration::from_millis(200);

    /// The next `count` requests, and no more for [`QUIET`] after them. They
    /// are returned unanswered.
    fn receive_exactly(requests: &mpsc::Receiver<Request>, count: usize) -> Vec<Request> {
        let received = (0..count)
            .map(|_| requests.recv_timeout(TIMEOUT).expect("too few requests"))
            .collect();
        assert!(requests.recv_timeout(QUIET).is_err(), "too many requests");
        received
    }

    struct TestServer {
        addr: SocketAddr,
        stop: StopFlag,
        /// Receives once `serve` has returned.
        ended: mpsc::Receiver<()>,
    }

    /// Runs the server on an ephemeral port, with `daemon` standing in for the
    /// daemon loop.
    fn start_server(daemon: impl FnMut(Request) + Send + 'static) -> TestServer {
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        thread::spawn(move || cmd_rx.into_iter().for_each(daemon));
        serve_api(cmd_tx, Limits::PRODUCTION)
    }

    fn serve_api(cmd_tx: mpsc::Sender<Request>, limits: Limits) -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = StopFlag::new();
        let (ended_tx, ended) = mpsc::channel();
        let serve_stop = stop.clone();
        thread::spawn(move || {
            let api = Api::new(cmd_tx, Vec::new());
            let server = http::spawn(listener, Arc::new(api), limits, serve_stop);
            server.unwrap().join().unwrap();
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

    /// [`get_config`] from `source`, a loopback address.
    fn get_config_from(source: Ipv4Addr, addr: SocketAddr) -> TcpStream {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let mut stream = runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((source, 0).into()).unwrap();
            socket.connect(addr).await.unwrap().into_std().unwrap()
        });
        stream.set_nonblocking(false).unwrap();
        stream.write_all(GET_CONFIG.as_bytes()).unwrap();
        stream
    }

    fn status_line(stream: &TcpStream) -> String {
        let mut line = String::new();
        BufReader::new(stream)
            .read_line(&mut line)
            .expect("no response in time");
        line.trim_end().to_string()
    }

    /// Sends a request whose body never completes, and returns once the
    /// server is waiting for the rest.
    fn unfinished_request(addr: SocketAddr) -> TcpStream {
        // The server answers "100 Continue" when it starts reading the body.
        let mut stream = send(
            addr,
            "POST /config HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2000\r\n\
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

    const GET_CONFIG: &str = "GET /config HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const GET_VERSION: &str = "GET /capabilities/version HTTP/1.1\r\nHost: localhost\r\n\r\n";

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
        // The first request has reached the daemon.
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

    #[test]
    fn the_warnings_of_a_request_are_in_its_reply() {
        let server = start_server(|request| {
            let warnings = vec!["a is ignored".to_string(), "b is ignored".to_string()];
            let _ = request.reply.send(Ok(Reply::Warnings(warnings)));
        });
        let client = send(server.addr, GET_CONFIG);

        let (status, _, body) = read_response(&mut BufReader::new(&client));

        assert_eq!(status, "HTTP/1.1 200 OK");
        assert_eq!(
            String::from_utf8_lossy(&body),
            r#"{"warnings":["a is ignored","b is ignored"]}"#
        );
        server.stop.signal();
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
        // Both within one chunk of the file and across several.
        for len in [100, 100_000] {
            let content: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut file = Some(temp_file(&format!("download-{len}"), &content));
            let server = start_server(move |request| {
                assert!(matches!(request.cmd, Command::GetCapture(_)));
                let _ = request.reply.send(Ok(Reply::Capture {
                    file: file.take().unwrap(),
                    format: CaptureFormat::Pcapng,
                    packets: Packets::All,
                }));
            });
            let body = r#"{"port_name": "p1"}"#;
            let client = send(
                server.addr,
                &format!(
                    "POST /monitor/capture HTTP/1.1\r\nHost: localhost\r\n\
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

    /// The reply to a request for `count` packets from `start` of a capture
    /// file holding `content`.
    fn request_slice(
        name: &str,
        format: CaptureFormat,
        content: &[u8],
        (start, count): (u64, u64),
    ) -> (String, Vec<String>, Vec<u8>) {
        let mut file = Some(temp_file(name, content));
        let server = start_server(move |request| {
            let Command::GetCapture(query) = request.cmd else {
                panic!("expected GetCapture");
            };
            let _ = request.reply.send(Ok(Reply::Capture {
                file: file.take().unwrap(),
                format,
                packets: query.packets,
            }));
        });
        let body = format!(
            r#"{{"port_name": "p1", "packets": {{"choice": "slice", "slice":
                {{"initial": {{"start": {start}, "count": {count}}}}}}}}}"#
        );
        let client = send(
            server.addr,
            &format!(
                "POST /monitor/capture HTTP/1.1\r\nHost: localhost\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        let response = read_response(&mut BufReader::new(&client));
        server.stop.signal();
        response
    }

    /// A pcap header and records of 1, 2, and 3 bytes of data.
    fn pcap_file() -> Vec<u8> {
        let mut file = capture_format::pcap_file_header(2048).to_vec();
        for len in 1..=3 {
            let data = vec![len; len.into()];
            capture_format::encode_pcap_record(&mut file, Duration::from_secs(7), 9, &data);
        }
        file
    }

    #[test]
    fn a_slice_request_is_answered_with_the_head_and_the_selected_records() {
        let file = pcap_file();
        // The records are at 24, 41, and 59.
        for (start, count, records) in [
            (2, 1, &file[41..59]),
            (2, 100, &file[41..]),
            (4, 1, &file[..0]),
        ] {
            let (status, headers, body) = request_slice(
                &format!("slice-{start}-{count}"),
                CaptureFormat::Pcap,
                &file,
                (start, count),
            );

            assert_eq!(status, "HTTP/1.1 200 OK");
            let expected = [&file[..24], records].concat();
            for header in [
                "Content-Type: application/octet-stream".to_string(),
                format!("Content-Length: {}", expected.len()),
            ] {
                assert!(headers.contains(&header), "{headers:?}");
            }
            assert_eq!(body, expected, "{count} from {start}");
        }
    }

    #[test]
    fn a_slice_of_a_pcapng_capture_is_answered_with_the_head_and_the_selected_blocks() {
        let section: &[u8] = &[
            0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, // type, length
            0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, // byte-order magic, version 1.0
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // section length
            28, 0, 0, 0,
        ];
        let interface: &[u8] = &[
            1, 0, 0, 0, 20, 0, 0, 0, // type, length
            1, 0, 0, 0, 0, 8, 0, 0, // Ethernet, snaplen
            20, 0, 0, 0,
        ];
        // A packet of 1 to 4 bytes of data.
        let packet = |len: u8| {
            [
                6, 0, 0, 0, 36, 0, 0, 0, // type, length
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // interface, time
                len, 0, 0, 0, len, 0, 0, 0, // captured and original length
                len, len, len, len, // data
                36, 0, 0, 0,
            ]
        };
        let statistics: &[u8] = &[
            5, 0, 0, 0, 24, 0, 0, 0, // type, length
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // interface, time
            24, 0, 0, 0,
        ];
        let head = [section, interface].concat();
        let file = [&head[..], &packet(1), &packet(2), &packet(3), statistics].concat();

        let (status, headers, body) =
            request_slice("slice-pcapng", CaptureFormat::Pcapng, &file, (2, 5));

        assert_eq!(status, "HTTP/1.1 200 OK");
        let expected = [&head[..], &packet(2), &packet(3)].concat();
        let length = format!("Content-Length: {}", expected.len());
        assert!(headers.contains(&length), "{headers:?}");
        assert_eq!(body, expected);
    }

    #[test]
    fn a_slice_request_is_refused_while_all_walks_are_taken() {
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        let content = pcap_file();
        thread::spawn(move || {
            for (i, request) in cmd_rx.into_iter().enumerate() {
                let reply = match request.cmd {
                    Command::GetCapture(query) => Reply::Capture {
                        file: temp_file(&format!("refused-{i}"), &content),
                        format: CaptureFormat::Pcap,
                        packets: query.packets,
                    },
                    _ => Reply::Config(Config::default()),
                };
                let _ = request.reply.send(Ok(reply));
            }
        });
        let api = Api::new(cmd_tx, Vec::new());
        let walks = api.walks.clone();
        let all = u32::try_from(MAX_WALKS).unwrap();
        // As held by walks in progress.
        let permits = walks.clone().try_acquire_many_owned(all).unwrap();
        assert_eq!(walks.available_permits(), 0);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = StopFlag::new();
        http::spawn(listener, Arc::new(api), Limits::PRODUCTION, stop.clone()).unwrap();
        let capture = |body: &str| {
            send(
                addr,
                &format!(
                    "POST /monitor/capture HTTP/1.1\r\nHost: localhost\r\n\
                     Content-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            )
        };
        let slice = r#"{"port_name": "p1", "packets": {"choice": "slice"}}"#;

        let refused = capture(slice);
        let (status, _, body) = read_response(&mut BufReader::new(&refused));
        assert_eq!(status, "HTTP/1.1 503 Service Unavailable");
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], 503);
        assert_eq!(body["kind"], "internal");
        let message = body["errors"][0].as_str().unwrap();
        for part in ["too many slices", "try again later"] {
            assert!(message.contains(part), "{message}");
        }
        let whole = capture(r#"{"port_name": "p1"}"#);
        assert_eq!(status_line(&whole), "HTTP/1.1 200 OK");
        assert_eq!(status_line(&get_config(addr)), "HTTP/1.1 200 OK");

        drop(permits);
        assert_eq!(status_line(&capture(slice)), "HTTP/1.1 200 OK");
        stop.signal();
    }

    #[test]
    fn a_walk_keeps_its_permit_until_it_ends_even_if_nothing_waits_for_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let walks = Arc::new(Semaphore::new(MAX_WALKS));
            let (started_tx, started) = mpsc::channel();
            let (release, released) = mpsc::channel::<()>();
            let walk = spawn_walk(walks.clone(), move || {
                started_tx.send(()).unwrap();
                released.recv_timeout(TIMEOUT).unwrap();
            })
            .expect("a permit is free");
            started.recv_timeout(TIMEOUT).unwrap();

            drop(walk);
            assert_eq!(walks.available_permits(), MAX_WALKS - 1);

            release.send(()).unwrap();
            let all = u32::try_from(MAX_WALKS).unwrap();
            let _back = tokio::time::timeout(TIMEOUT, walks.acquire_many(all))
                .await
                .expect("the permit did not come back")
                .unwrap();
        });
    }

    #[test]
    fn slices_one_after_another_each_give_their_permit_back() {
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        let content = pcap_file();
        thread::spawn(move || {
            for (i, request) in cmd_rx.into_iter().enumerate() {
                let Command::GetCapture(query) = request.cmd else {
                    panic!("expected GetCapture");
                };
                let _ = request.reply.send(Ok(Reply::Capture {
                    file: temp_file(&format!("in-a-row-{i}"), &content),
                    format: CaptureFormat::Pcap,
                    packets: query.packets,
                }));
            }
        });
        let api = Api::new(cmd_tx, Vec::new());
        let walks = api.walks.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = StopFlag::new();
        http::spawn(listener, Arc::new(api), Limits::PRODUCTION, stop.clone()).unwrap();
        let body = r#"{"port_name": "p1", "packets": {"choice": "slice"}}"#;

        for i in 0..MAX_WALKS + 2 {
            let client = send(
                addr,
                &format!(
                    "POST /monitor/capture HTTP/1.1\r\nHost: localhost\r\n\
                     Content-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            );
            let (status, _, _) = read_response(&mut BufReader::new(&client));
            assert_eq!(status, "HTTP/1.1 200 OK", "slice {i}");
            assert_eq!(walks.available_permits(), MAX_WALKS, "slice {i}");
        }
        stop.signal();
    }

    #[test]
    fn a_slice_of_a_damaged_capture_file_is_answered_500() {
        for (name, format) in [
            ("damaged-pcap", CaptureFormat::Pcap),
            ("damaged-pcapng", CaptureFormat::Pcapng),
        ] {
            let (status, headers, body) = request_slice(name, format, b"not a capture", (1, 1));

            assert_eq!(status, "HTTP/1.1 500 Internal Server Error");
            assert!(
                headers.contains(&"Content-Type: application/json".to_string()),
                "{headers:?}"
            );
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["code"], 500);
            assert_eq!(body["kind"], "internal");
            let message = body["errors"][0].as_str().unwrap();
            assert!(message.contains("byte 0"), "{message}");
        }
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
        // Far longer than stopping takes even on an overloaded machine.
        let shutdown_grace = Duration::from_secs(10);
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        thread::spawn(move || cmd_rx.into_iter().for_each(answer));
        let limits = Limits {
            shutdown_grace,
            ..Limits::PRODUCTION
        };
        let server = serve_api(cmd_tx, limits);
        // Kept open: the server has to close it.
        let client = get_config(server.addr);
        assert_eq!(status_line(&client), "HTTP/1.1 200 OK");
        let stopped_at = std::time::Instant::now();
        server.stop.signal();
        server.ended.recv_timeout(TIMEOUT).unwrap();
        assert!(stopped_at.elapsed() < shutdown_grace / 2);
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
            server
                .ended
                .recv_timeout(Limits::PRODUCTION.shutdown_grace / 2),
            Err(mpsc::RecvTimeoutError::Timeout),
            "serve returned with a request in progress"
        );
        release.send(()).unwrap();
        assert_eq!(status_line(&pending), "HTTP/1.1 200 OK");
        // The unfinished request is abandoned.
        server.ended.recv_timeout(TIMEOUT).unwrap();
        assert!(stopped_at.elapsed() < Limits::PRODUCTION.shutdown_grace * 3);
    }

    #[test]
    fn get_config_is_answered_with_json_and_its_length() {
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        thread::spawn(move || cmd_rx.into_iter().for_each(answer));
        let server = serve_api(cmd_tx, Limits::PRODUCTION);
        let client = get_config(server.addr);

        let (status, headers, body) = read_response(&mut BufReader::new(&client));

        assert_eq!(status, "HTTP/1.1 200 OK");
        for expected in [
            "Content-Type: application/json".to_string(),
            format!("Content-Length: {}", body.len()),
        ] {
            assert!(headers.contains(&expected), "{headers:?}");
        }
        serde_json::from_slice::<serde_json::Value>(&body).unwrap();
        server.stop.signal();
    }

    #[test]
    fn an_unusable_listen_address_is_an_error() {
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = taken.local_addr().unwrap().to_string();
        let (cmd_tx, _cmd_rx) = mpsc::channel();

        let err = spawn(&listen, Vec::new(), cmd_tx, StopFlag::new())
            .expect_err("the address is already in use");

        assert!(
            err.to_string()
                .starts_with(&format!("Failed to listen on {listen}")),
            "{err:#}"
        );
    }

    #[test]
    fn disconnecting_at_once_does_not_let_commands_pile_up() {
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        let limits = Limits {
            max_connections: 3,
            ..Limits::PRODUCTION
        };
        let server = serve_api(cmd_tx, limits);
        for _ in 0..30 {
            drop(get_config(server.addr));
        }

        // Nothing is answered, as if the daemon loop were busy.
        let _waiting = receive_exactly(&cmd_rx, 3);
        server.stop.signal();
    }

    #[test]
    fn the_production_limits_apply_to_the_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        let stop = StopFlag::new();
        serve_on(listener, Vec::new(), cmd_tx, stop.clone()).unwrap();
        let status = |data: &str| status_line(&send(addr, data));

        assert_eq!(
            status("POST /config HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n"),
            "HTTP/1.1 413 Payload Too Large"
        );
        let headers = "X-Fill: x\r\n".repeat(101);
        assert_eq!(
            status(&format!("GET /config HTTP/1.1\r\n{headers}\r\n")),
            "HTTP/1.1 431 Request Header Fields Too Large"
        );
        let mut head = "GET /config HTTP/1.1\r\nX-Fill: ".to_string();
        head.push_str(&"x".repeat(64 * 1024 - head.len()));
        assert_eq!(
            status(&head),
            "HTTP/1.1 431 Request Header Fields Too Large"
        );

        // From several clients, none of which reaches its own limit.
        let _clients: Vec<TcpStream> = (0..70)
            .map(|i| get_config_from(Ipv4Addr::new(127, 0, 0, 1 + i % 5), addr))
            .collect();
        let _waiting = receive_exactly(&cmd_rx, 64);
        stop.signal();
    }

    #[test]
    fn the_production_timeouts_are_thirty_seconds() {
        let limits = Limits::PRODUCTION;
        for timeout in [
            limits.header_timeout,
            limits.body_timeout,
            limits.write_stall_timeout,
        ] {
            assert_eq!(timeout, Duration::from_secs(30));
        }
        assert_eq!(limits.shutdown_grace, Duration::from_secs(1));
    }

    #[test]
    fn no_get_endpoint_changes_anything() {
        // Every path that `route` serves, whatever its method.
        let paths: [&[&str]; 5] = [
            &["config"],
            &["control", "state"],
            &["monitor", "metrics"],
            &["monitor", "capture"],
            &["capabilities", "version"],
        ];
        for path in paths {
            assert!(
                matches!(
                    route(&Method::GET, path, ""),
                    Err(_) | Ok(Command::GetConfig | Command::GetVersion)
                ),
                "{path:?}"
            );
        }
    }

    #[test]
    fn a_request_that_cannot_be_handled_gets_an_otg_error() {
        let (cmd_tx, _cmd_rx) = mpsc::channel();
        let api = Api::new(cmd_tx, Vec::new());
        for (failure, code, kind, detail) in [
            (
                Failure::BodyTooLarge { limit: 12345 },
                413,
                "validation",
                "12345",
            ),
            (Failure::BodyTimeout, 408, "validation", "in time"),
            (
                Failure::BodyUnreadable("cut".into()),
                400,
                "validation",
                "cut",
            ),
            (Failure::Panic, 500, "internal", "failed to handle"),
        ] {
            let reply = api.failure(failure);

            assert_eq!(reply.status.as_u16(), code);
            assert_eq!(reply.content_type, "application/json");
            let Body::Bytes(body) = reply.body else {
                panic!("{code}: not a JSON body");
            };
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["code"], code);
            assert_eq!(body["kind"], kind);
            assert_eq!(body["errors"].as_array().map(Vec::len), Some(1));
            let message = body["errors"][0].as_str().unwrap();
            assert!(message.contains(detail), "{code}: {message}");
        }
    }

    #[test]
    fn a_wrong_method_is_not_found_and_a_query_is_ignored() {
        let server = start_server(answer);
        for (request_line, expected) in [
            ("GET /config?verbose=1", "HTTP/1.1 200 OK"),
            ("DELETE /config", "HTTP/1.1 404 Not Found"),
            ("GET /control/state", "HTTP/1.1 404 Not Found"),
        ] {
            let request = format!("{request_line} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assert_eq!(
                status_line(&send(server.addr, &request)),
                expected,
                "{request_line}"
            );
        }
        server.stop.signal();
    }

    #[test]
    fn a_dropped_daemon_is_reported_as_unavailable() {
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        let server = serve_api(cmd_tx, Limits::PRODUCTION);
        let waiting = get_config(server.addr);
        // The reply sender is dropped with the request.
        drop(cmd_rx.recv_timeout(TIMEOUT).unwrap());
        assert_eq!(status_line(&waiting), "HTTP/1.1 503 Service Unavailable");

        drop(cmd_rx);
        assert_eq!(
            status_line(&get_config(server.addr)),
            "HTTP/1.1 503 Service Unavailable"
        );
        server.stop.signal();
    }

    #[test]
    fn an_error_from_the_daemon_loop_is_answered_400_with_its_message() {
        let server = start_server(|request| {
            let _ = request.reply.send(Err("boom".to_string()));
        });
        let client = get_config(server.addr);

        let (status, _, body) = read_response(&mut BufReader::new(&client));

        assert_eq!(status, "HTTP/1.1 400 Bad Request");
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"code": 400, "kind": "validation", "errors": ["boom"]})
        );
        server.stop.signal();
    }

    #[test]
    fn requests_from_web_pages_are_refused_and_reach_no_command() {
        let (received_tx, received) = mpsc::channel();
        let server = start_server(move |request| {
            received_tx.send(()).unwrap();
            let _ = request.reply.send(Ok(Reply::Empty));
        });
        let own_host = format!("Host: {}\r\n", server.addr);
        let state = r#"{"choice": "traffic", "traffic": {"choice": "flow_transmit", "flow_transmit": {"state": "stop"}}}"#;
        for (request_line, body) in [
            ("POST /config", "{}"),
            ("POST /control/state", state),
            ("GET /config", ""),
            ("OPTIONS /config", ""),
        ] {
            for (headers, at_fault) in [
                (
                    format!("{own_host}Origin: http://example.com\r\n"),
                    "Origin header",
                ),
                ("Host: example.com\r\n".to_string(), "Host header"),
                (
                    format!("{own_host}Sec-Fetch-Site: cross-site\r\n"),
                    "Sec-Fetch-Site",
                ),
            ] {
                let request = format!(
                    "{request_line} HTTP/1.1\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let client = send(server.addr, &request);

                let (status, response_headers, response) =
                    read_response(&mut BufReader::new(&client));

                assert_eq!(status, "HTTP/1.1 403 Forbidden", "{request}");
                assert!(
                    response_headers.contains(&"Content-Type: application/json".to_string()),
                    "{response_headers:?}"
                );
                let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
                assert_eq!(response["code"], 403, "{request}");
                assert_eq!(response["kind"], "validation", "{request}");
                assert_eq!(response["errors"].as_array().map(Vec::len), Some(1));
                let error = response["errors"][0].as_str().unwrap_or_default();
                assert!(error.contains(at_fault), "{request}: {error}");
            }
        }
        assert!(received.try_recv().is_err(), "a command reached the daemon");
        server.stop.signal();
    }

    #[test]
    fn requests_of_other_clients_are_handled_whatever_their_content_type() {
        let server = start_server(|request| {
            let _ = request.reply.send(Ok(Reply::Empty));
        });
        for content_type in [
            "Content-Type: application/x-www-form-urlencoded\r\n",
            "Content-Type: application/json\r\n",
            "",
        ] {
            let request = format!(
                "POST /config HTTP/1.1\r\nHost: {}\r\n{content_type}Content-Length: 2\r\n\r\n{{}}",
                server.addr
            );
            let client = send(server.addr, &request);
            assert_eq!(status_line(&client), "HTTP/1.1 200 OK", "{content_type:?}");
        }
        server.stop.signal();
    }

    #[test]
    fn a_request_addressed_to_an_allowed_host_is_handled() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
        thread::spawn(move || cmd_rx.into_iter().for_each(answer));
        let stop = StopFlag::new();
        let allowed = vec!["dut1".parse().unwrap()];
        serve_on(listener, allowed, cmd_tx, stop.clone()).unwrap();

        for (host, expected) in [
            ("dut1:7878", "HTTP/1.1 200 OK"),
            ("dut2:7878", "HTTP/1.1 403 Forbidden"),
        ] {
            let request = format!("GET /config HTTP/1.1\r\nHost: {host}\r\n\r\n");
            assert_eq!(status_line(&send(addr, &request)), expected, "{host}");
        }
        stop.signal();
    }

    #[test]
    fn routes_get_config() {
        let cmd = route(&Method::GET, &["config"], "").unwrap_or_else(|e| panic!("{}", e.message));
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
            route(&Method::POST, &["config"], body).unwrap_or_else(|e| panic!("{}", e.message));
        let Command::SetConfig(config) = cmd else {
            panic!("expected SetConfig");
        };
        assert_eq!(config.ports.len(), 1);
        assert_eq!(config.flows.len(), 1);
    }

    #[test]
    fn rejects_invalid_control_state_choice() {
        let body = r#"{"choice": "protocol"}"#;
        let err = route(&Method::POST, &["control", "state"], body)
            .err()
            .expect("must be rejected");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn routes_control_state_flow_transmit_start() {
        let body = r#"{"choice": "traffic", "traffic": {"choice": "flow_transmit", "flow_transmit": {"flow_names": ["f1"], "state": "start"}}}"#;
        let cmd = route(&Method::POST, &["control", "state"], body)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let Command::SetControlState(ControlAction::FlowTransmit { flow_names, .. }) = cmd else {
            panic!("expected FlowTransmit");
        };
        assert_eq!(flow_names, vec!["f1".to_string()]);
    }

    #[test]
    fn routes_control_state_flow_transmit_pause_and_resume() {
        for (state, expected) in [
            ("pause", TransmitState::Pause),
            ("resume", TransmitState::Resume),
        ] {
            let body = format!(
                r#"{{"choice": "traffic", "traffic": {{"choice": "flow_transmit", "flow_transmit": {{"flow_names": ["f1", "f2"], "state": "{state}"}}}}}}"#
            );
            let cmd = route(&Method::POST, &["control", "state"], &body)
                .unwrap_or_else(|e| panic!("{}", e.message));
            let Command::SetControlState(ControlAction::FlowTransmit {
                flow_names,
                state: parsed,
            }) = cmd
            else {
                panic!("{state}: expected FlowTransmit");
            };
            assert_eq!(flow_names, ["f1", "f2"], "{state}");
            assert_eq!(parsed, expected, "{state}");
        }
    }

    #[test]
    fn routes_monitor_metrics_port_choice() {
        let body = r#"{"choice": "port", "port": {"port_names": []}}"#;
        let cmd = route(&Method::POST, &["monitor", "metrics"], body)
            .unwrap_or_else(|e| panic!("{}", e.message));
        assert!(matches!(cmd, Command::GetMetrics(MetricsSelector::Port(_))));
    }

    #[test]
    fn routes_monitor_capture() {
        let body = r#"{"port_name": "p1"}"#;
        let cmd = route(&Method::POST, &["monitor", "capture"], body)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let Command::GetCapture(req) = cmd else {
            panic!("expected GetCapture");
        };
        assert_eq!(req.port_name, "p1");
    }

    #[test]
    fn an_invalid_capture_request_is_refused_by_the_route() {
        let body = r#"{"port_name": "p1", "packets": {"choice": "slice",
            "slice": {"initial": {"count": 0}}}}"#;
        let err = route(&Method::POST, &["monitor", "capture"], body)
            .err()
            .expect("400");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("count 0"), "{}", err.message);
    }

    #[test]
    fn routes_patch_config() {
        let body = r#"{"choice": "flows", "flows": {"property_names": ["size"], "flows": []}}"#;
        let cmd =
            route(&Method::PATCH, &["config"], body).unwrap_or_else(|e| panic!("{}", e.message));
        let Command::UpdateConfig(update) = cmd else {
            panic!("expected UpdateConfig");
        };
        assert!(update.properties.size && !update.properties.rate);
    }

    #[test]
    fn routes_patch_config_append_and_delete() {
        let body = r#"[{"choice": "flows", "flows": []}]"#;
        let cmd = route(&Method::PATCH, &["config", "append"], body)
            .unwrap_or_else(|e| panic!("{}", e.message));
        assert!(matches!(cmd, Command::AppendConfig(_)));

        let body = r#"[{"choice": "flows", "flows": ["f1"]}]"#;
        let cmd = route(&Method::PATCH, &["config", "delete"], body)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let Command::DeleteConfig(FlowsDelete(names)) = cmd else {
            panic!("expected DeleteConfig");
        };
        assert_eq!(names, ["f1"]);
    }

    #[test]
    fn an_invalid_patch_request_is_refused_by_the_route() {
        for (segments, body) in [
            (&["config"][..], r#"{"choice": "protocols"}"#),
            (&["config", "append"][..], r#"[{"choice": "protocols"}]"#),
            (&["config", "delete"][..], r#"[{"choice": "protocols"}]"#),
        ] {
            let err = route(&Method::PATCH, segments, body).err().expect("400");

            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{segments:?}");
            assert!(
                err.message.contains("protocols"),
                "{segments:?}: {}",
                err.message
            );
        }
    }

    #[test]
    fn append_and_delete_take_only_patch() {
        for segments in [["config", "append"], ["config", "delete"]] {
            for method in [Method::GET, Method::POST, Method::PUT, Method::DELETE] {
                let err = route(&method, &segments, "[]").err().expect("404");

                assert_eq!(err.status, StatusCode::NOT_FOUND, "{method} {segments:?}");
            }
        }
    }

    #[test]
    fn unknown_route_is_not_found() {
        let err = route(&Method::GET, &["nope"], "").err().expect("404");
        assert_eq!(err.status, StatusCode::NOT_FOUND);
    }
}
