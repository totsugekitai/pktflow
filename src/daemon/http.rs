//! HTTP/1 transport of the REST API: connections, limits, timeouts, bodies and
//! shutdown. What a request means is the [`Handler`]'s business.

use std::{
    collections::{HashMap, hash_map::Entry},
    convert::Infallible,
    fs::File,
    future::Future,
    io::{self, IoSlice, Read},
    net::{IpAddr, TcpListener},
    os::fd::AsRawFd,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, ready},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as aContext, Result};
use http_body_util::{BodyExt, Either, Full};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::{Body as HttpBody, Bytes, Frame, SizeHint},
    header::{CONTENT_TYPE, HeaderMap, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    runtime::{self, Runtime},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::{Sleep, sleep},
};
use tracing::{debug, error, warn};

use crate::worker::StopFlag;

/// How often the stop flag is checked.
const STOP_CHECK_INTERVAL: Duration = Duration::from_millis(100);
/// Pause before looking at a draining send queue again for the first time.
const FIRST_DRAIN_PAUSE: Duration = Duration::from_millis(1);
/// The longest pause between looks at a draining send queue.
const MAX_DRAIN_PAUSE: Duration = Duration::from_millis(100);
/// How often the send queue is looked at while a write is pending. Both seeing
/// progress and giving up can be late by this much.
const STALL_CHECK_INTERVAL: Duration = Duration::from_millis(100);
/// Pause before accepting again after a failure, which may well persist (no
/// file descriptors left, for instance).
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// The most a connection takes from its socket in one read. hyper reads on
/// until tokio's cooperative budget (a number of reads) is used up, and parses
/// some things, like a chunk size line, byte by byte: with large reads a
/// flooding client holds the only runtime thread for long at a time.
const READ_CAP: usize = 4 * 1024;
/// `tcpi_state` of a connection that is gone, one the peer has reset for
/// instance (`TCP_CLOSE` in `linux/tcp_states.h`).
const TCP_STATE_CLOSE: u8 = 7;
/// The most input discarded when a connection is left to the kernel, so that a
/// client that keeps sending cannot hold up stopping. Far more than a receive
/// buffer usually holds.
const MAX_DISCARDED_INPUT: usize = 8 * 1024 * 1024;
/// Why a client is given up on.
const UNREAD_RESPONSE: &str = "the client does not read the response";
/// How much of a file is read at once.
const FILE_CHUNK_LEN: u64 = 64 * 1024;
/// Threads for blocking file reads: of downloads, and of the walks that find
/// slices. More than one, so that a slow read does not stall every other
/// download.
pub(super) const MAX_BLOCKING_THREADS: usize = 8;

/// The limits a server enforces; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// Connections served at once; further ones are not accepted until one of
    /// these is done with.
    pub(super) max_connections: u32,
    /// Connections served at once for one client (see [`client_of`]); further
    /// ones are closed without a response.
    pub(super) max_connections_per_client: u32,
    /// Time to receive a whole request head, counted from the start of the
    /// connection or the previous response, so it also ends idle connections.
    pub(super) header_timeout: Duration,
    /// Time to receive a whole request body.
    pub(super) body_timeout: Duration,
    /// How long sending may make no progress at all before the connection is
    /// dropped.
    pub(super) write_stall_timeout: Duration,
    /// Longest request head (request line and headers) accepted.
    pub(super) max_head_len: usize,
    /// Most headers a request may carry.
    pub(super) max_headers: usize,
    /// Longest request body accepted.
    pub(super) max_body_len: usize,
    /// How long shutdown waits for requests in progress.
    pub(super) shutdown_grace: Duration,
}

impl Limits {
    pub(super) const PRODUCTION: Self = Self {
        max_connections: 64,
        max_connections_per_client: 16,
        header_timeout: Duration::from_secs(30),
        body_timeout: Duration::from_secs(30),
        write_stall_timeout: Duration::from_secs(30),
        max_head_len: 64 * 1024,
        max_headers: 100,
        max_body_len: 1 << 20,
        shutdown_grace: Duration::from_secs(1),
    };
}

/// A response to send.
pub(super) struct HttpReply {
    pub(super) status: StatusCode,
    pub(super) content_type: &'static str,
    pub(super) body: Body,
}

pub(super) enum Body {
    Bytes(Vec<u8>),
    /// Streamed from the file, so that a client that does not read its
    /// response holds no copy of it. `head` is sent, then `len` bytes of the
    /// file from its position, and that total is announced.
    File {
        head: Vec<u8>,
        file: File,
        len: u64,
    },
}

/// Why the server cannot have a request handled.
#[derive(Debug)]
pub(super) enum Failure {
    BodyTooLarge {
        limit: usize,
    },
    /// The whole body did not arrive in time.
    BodyTimeout,
    /// The body ended early, was malformed or is not UTF-8.
    BodyUnreadable(String),
    /// The handler panicked.
    Panic,
}

/// What the server calls for the requests it receives.
pub(super) trait Handler: Send + Sync + 'static {
    /// Decides from the headers of a request whether it is handled at all, and
    /// gives the reply to one that is not. Its body is not read.
    fn admit(&self, headers: &HeaderMap) -> Result<(), HttpReply>;

    fn handle(
        &self,
        method: Method,
        uri: Uri,
        body: String,
    ) -> impl Future<Output = HttpReply> + Send;

    /// The reply to a request the server could not have handled.
    fn failure(&self, failure: Failure) -> HttpReply;
}

/// Serves `listener` on a new OS thread until `stop` is signaled; see
/// [`serve`].
pub(super) fn spawn(
    listener: TcpListener,
    handler: Arc<impl Handler>,
    limits: Limits,
    stop: StopFlag,
) -> Result<thread::JoinHandle<()>> {
    let runtime = new_runtime().context("Failed to start the API server runtime")?;
    listener
        .set_nonblocking(true)
        .context("Failed to make the API listener non-blocking")?;
    let listener = {
        // Registers the listener with this runtime.
        let _runtime = runtime.enter();
        tokio::net::TcpListener::from_std(listener)
            .context("Failed to register the API listener with its runtime")?
    };
    thread::Builder::new()
        .name("pktflow-api".into())
        .spawn(move || run(runtime, listener, handler, limits, stop))
        .context("Failed to spawn the API server thread")
}

fn new_runtime() -> io::Result<Runtime> {
    runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .build()
}

/// [`serve`] on `runtime`, which is then torn down without waiting for
/// anything still running on it.
fn run(
    runtime: Runtime,
    listener: tokio::net::TcpListener,
    handler: Arc<impl Handler>,
    limits: Limits,
    stop: StopFlag,
) {
    runtime.block_on(serve(listener, handler, limits, stop));
    runtime.shutdown_background();
}

/// The client a connection from `peer` counts against.
fn client_of(peer: IpAddr) -> IpAddr {
    peer.to_canonical()
}

/// How many connections each client holds a place for.
struct Clients {
    limit: u32,
    held: Mutex<HashMap<IpAddr, u32>>,
}

/// One connection's place among those of its client, given back when dropped.
struct ClientPlace {
    clients: Arc<Clients>,
    client: IpAddr,
}

impl Clients {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            held: Mutex::default(),
        }
    }

    /// A place for a connection from `peer`, unless its client holds as many
    /// as it may.
    fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<ClientPlace> {
        let client = client_of(peer);
        let mut held = self.held();
        let count = held.entry(client).or_default();
        (*count < self.limit).then(|| {
            *count += 1;
            ClientPlace {
                clients: Arc::clone(self),
                client,
            }
        })
    }

    fn held(&self) -> MutexGuard<'_, HashMap<IpAddr, u32>> {
        // Nothing panics while holding the lock, so the counts stay right.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for ClientPlace {
    fn drop(&mut self) {
        // An idle client is removed, so that the table does not grow for good.
        if let Entry::Occupied(mut count) = self.clients.held().entry(self.client) {
            *count.get_mut() -= 1;
            if *count.get() == 0 {
                count.remove();
            }
        }
    }
}

/// A connection's share of [`Limits::max_connections`] and of its client's
/// [`Limits::max_connections_per_client`], held until the connection and
/// whatever is handling its requests are all done with.
type Slot = Arc<Share>;

struct Share {
    // Declared first to be dropped first: once the permit is free, the next
    // connection is accepted, and it must find this place given back.
    _place: ClientPlace,
    _permit: OwnedSemaphorePermit,
}

/// Accepts connections until `stop` is signaled. Idle connections are then
/// closed, and requests in progress get [`Limits::shutdown_grace`] to finish.
async fn serve(
    listener: tokio::net::TcpListener,
    handler: Arc<impl Handler>,
    limits: Limits,
    stop: StopFlag,
) {
    // Every connection holds a permit, so all of them being free means that
    // nothing is in progress.
    let permits = Arc::new(Semaphore::new(limits.max_connections as usize));
    let (shutdown, _) = watch::channel(false);
    let clients = Arc::new(Clients::new(limits.max_connections_per_client));

    let accept = async {
        // So that a run of failures is reported once.
        let mut failing = false;
        loop {
            let Ok(permit) = permits.clone().acquire_owned().await else {
                return;
            };
            let (stream, place) = loop {
                match listener.accept().await {
                    Ok((stream, peer)) => {
                        failing = false;
                        if let Some(place) = clients.admit(peer.ip()) {
                            break (stream, place);
                        }
                        // Dropping the stream closes it. The permit is kept for
                        // the next connection.
                        debug!("API connection refused, too many of its client: {peer}");
                    }
                    Err(e) => {
                        if !failing {
                            warn!("Failed to accept an API connection, will keep trying: {e}");
                        }
                        failing = true;
                        sleep(ACCEPT_RETRY).await;
                    }
                }
            };
            let slot = Arc::new(Share {
                _place: place,
                _permit: permit,
            });
            tokio::spawn(connection(
                stream,
                handler.clone(),
                limits,
                slot,
                shutdown.subscribe(),
            ));
        }
    };
    tokio::select! {
        () = accept => {}
        () = stopped(&stop) => {}
    }

    drop(listener);
    shutdown.send_replace(true);
    let idle = permits.acquire_many(limits.max_connections);
    if tokio::time::timeout(limits.shutdown_grace, idle)
        .await
        .is_err()
    {
        // Connection tasks never touch DPDK, so leaving them behind is safe.
        warn!("Abandoning API requests still in progress.");
    }
}

async fn stopped(stop: &StopFlag) {
    while !stop.is_signaled() {
        tokio::time::sleep(STOP_CHECK_INTERVAL).await;
    }
}

/// A connection's socket, guarded against its client: a read takes at most
/// [`READ_CAP`] bytes, and writes fail once sending has made no progress for
/// `timeout`.
///
/// A pending write alone does not say that nothing progresses: Linux reports a
/// full socket writable again only after about a third of its send buffer has
/// drained, which can take a slow reader far longer than `timeout`. So the send
/// queue is looked at, too, and often: progress is timed from when it is seen.
struct GuardedStream {
    stream: TcpStream,
    timeout: Duration,
    /// Set while a write is pending.
    stall: Option<Stall>,
    /// Set once a stalled write has been given up on, and what was not sent
    /// is to be discarded.
    gave_up: bool,
}

struct Stall {
    /// Fires for the next look at the send queue.
    timer: Pin<Box<Sleep>>,
    progress: Progress,
}

impl GuardedStream {
    fn new(stream: TcpStream, timeout: Duration) -> Self {
        Self {
            stream,
            timeout,
            stall: None,
            gave_up: false,
        }
    }

    /// Times the outcome of a write.
    fn watch(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if written.is_ready() {
            self.stall = None;
            return written;
        }
        let mut stall = match self.stall.take() {
            Some(stall) => stall,
            None => Stall {
                timer: Box::pin(sleep(STALL_CHECK_INTERVAL)),
                progress: Progress::new(send_queue_len(&self.stream)?, Instant::now()),
            },
        };
        // Until the timer is pending, which registers the waker.
        while stall.timer.as_mut().poll(cx).is_ready() {
            let queued = send_queue_len(&self.stream)?;
            let Some(progress) = stall.progress.next(queued, Instant::now(), self.timeout) else {
                discard_unsent(&self.stream);
                self.gave_up = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    UNREAD_RESPONSE,
                )));
            };
            stall.progress = progress;
            let next_look = tokio::time::Instant::now() + STALL_CHECK_INTERVAL;
            stall.timer.as_mut().reset(next_look);
        }
        self.stall = Some(stall);
        Poll::Pending
    }
}

/// How far a send queue has drained, to tell a slow client from one that has
/// stopped reading. Both waits for a client to take a response, a pending write
/// and [`deliver`], go by this, so that the rule is in one place.
#[derive(Debug, Clone, Copy)]
struct Progress {
    /// The shortest the send queue has been.
    shortest: usize,
    /// Since when it has been that short.
    since: Instant,
}

impl Progress {
    fn new(queued: usize, now: Instant) -> Self {
        Self {
            shortest: queued,
            since: now,
        }
    }

    /// Takes in a look at the queue: `None` once it has not become shorter than
    /// ever before for `timeout`.
    fn next(self, queued: usize, now: Instant, timeout: Duration) -> Option<Self> {
        if queued < self.shortest {
            return Some(Self::new(queued, now));
        }
        (now.duration_since(self.since) < timeout).then_some(self)
    }
}

/// Has `stream` reset when it is closed: after an orderly close the kernel
/// would hold on to the unsent data, for as long as the client takes none.
fn discard_unsent(stream: &TcpStream) {
    if let Err(e) = stream.set_zero_linger() {
        warn!("Failed to discard the unsent data of a stalled connection: {e}");
    }
}

/// Bytes written to the socket that the peer has not acknowledged yet.
fn send_queue_len(stream: &TcpStream) -> io::Result<usize> {
    let mut queued: libc::c_int = 0;
    // SAFETY: the descriptor is open for as long as `stream` is borrowed, and
    // TIOCOUTQ (SIOCOUTQ) writes one int to the pointer it is given.
    if unsafe { libc::ioctl(stream.as_raw_fd(), libc::TIOCOUTQ, &mut queued) } != 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(queued).map_err(io::Error::other)
}

/// The state of the TCP connection, as `linux/tcp_states.h` numbers them.
fn tcp_state(stream: &TcpStream) -> io::Result<u8> {
    // SAFETY: all of its fields are integers, for which zero is a value.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: the descriptor is open for as long as `stream` is borrowed, and
    // at most `len` bytes are written to `info`, which is that long.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.tcpi_state)
}

impl AsyncRead for GuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut chunk = [0; READ_CAP];
        let len = buf.remaining().min(READ_CAP);
        let mut capped = ReadBuf::new(&mut chunk[..len]);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut capped))?;
        buf.put_slice(capped.filled());
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, data);
        self.watch(cx, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, data);
        self.watch(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Serves one connection, one request at a time and in order.
async fn connection(
    stream: TcpStream,
    handler: Arc<impl Handler>,
    limits: Limits,
    slot: Slot,
    mut shutdown: watch::Receiver<bool>,
) {
    // The service's clone goes with hyper's connection, before the response is
    // delivered. `slot` itself stays here for as long as the socket is open.
    let service_slot = Arc::clone(&slot);
    let service = service_fn(move |request| {
        answer(request, handler.clone(), limits, Arc::clone(&service_slot))
    });
    let mut connection = http1::Builder::new()
        // A client that shuts down its sending side still gets its answer.
        .half_close(true)
        .title_case_headers(true)
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .max_headers(limits.max_headers)
        // hyper answers 431 itself beyond either of these.
        .max_header_size(limits.max_head_len)
        .max_buf_size(limits.max_head_len)
        .serve_connection(
            TokioIo::new(GuardedStream::new(stream, limits.write_stall_timeout)),
            service,
        );
    // Polled by reference, to take the socket back afterwards.
    let served = tokio::select! {
        served = &mut connection => served,
        () = stopping(&mut shutdown) => {
            Pin::new(&mut connection).graceful_shutdown();
            (&mut connection).await
        }
    };
    if let Err(e) = served {
        // What a client can bring about at will must not flood the log; a
        // failure of our own (a capture file that ended early, say) is worth
        // a warning.
        if e.is_user() {
            warn!("API connection failed: {}", with_causes(e));
        } else {
            debug!("API connection closed: {}", with_causes(e));
        }
    }
    // Also after an error, where hyper leaves the socket open. The rest of
    // the parts, the service and hyper's buffer, is dropped before waiting.
    let stream = connection.into_parts().io.into_inner();
    deliver(stream, &mut shutdown).await;
    // `deliver` has closed the socket, so the connection no longer counts.
    drop(slot);
}

/// Returns once the server is stopping.
async fn stopping(shutdown: &mut watch::Receiver<bool>) {
    // A closed channel means that the server is gone, too.
    let _ = shutdown.wait_for(|&stopping| stopping).await;
}

/// Whether a response has been delivered, going by the send queue and the state
/// of a connection whose sending side has been shut down.
///
/// The FIN counts as one byte and is last, so with no more than that queued all
/// data has been acknowledged. Waiting for the FIN's own acknowledgement would
/// slow down every short connection. A connection that is gone, after a reset
/// by the peer, keeps reporting the length it had.
fn is_delivered(queued: usize, state: u8) -> bool {
    queued <= 1 || state == TCP_STATE_CLOSE
}

/// The pause before the next look at a draining send queue, after `pause`.
fn next_pause(pause: Duration) -> Duration {
    (pause * 2).min(MAX_DRAIN_PAUSE)
}

/// Shuts down the sending side and waits until what was sent has been
/// delivered, so that the connection counts for as long as the kernel holds
/// data for it.
///
/// If the server is stopping, the kernel is left to deliver it. The exception
/// is a client whose input arrives after that: the kernel answers it with a
/// reset, and the rest of the response is lost. Only waiting for the client
/// would avoid this, and stopping does not wait for clients.
async fn deliver(mut stream: GuardedStream, shutdown: &mut watch::Receiver<bool>) {
    if stream.gave_up {
        return;
    }
    let shut_down = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_shutdown(cx)).await;
    if let Err(e) = shut_down {
        // A client that has reset the connection causes this.
        debug!("Failed to shut down an API connection: {e}");
    }
    // Longer than any queue, so that the first look counts as progress.
    let mut progress = Progress::new(usize::MAX, Instant::now());
    let mut pause = FIRST_DRAIN_PAUSE;
    loop {
        let looked = send_queue_len(&stream.stream)
            .and_then(|queued| Ok((queued, tcp_state(&stream.stream)?)));
        let (queued, state) = match looked {
            Ok(looked) => looked,
            Err(e) => {
                warn!("Failed to see whether an API response was delivered: {e}");
                return;
            }
        };
        if is_delivered(queued, state) {
            return;
        }
        let Some(next) = progress.next(queued, Instant::now(), stream.timeout) else {
            debug!("API connection closed: {UNREAD_RESPONSE}");
            discard_unsent(&stream.stream);
            return;
        };
        progress = next;
        tokio::select! {
            () = sleep(pause) => {}
            () = stopping(shutdown) => return leave_to_kernel(stream.stream),
        }
        pause = next_pause(pause);
    }
}

/// Closes `stream`, with the kernel left to deliver what has not been sent yet.
///
/// Closing a socket with unread input would reset the connection and discard
/// the unsent data, so the input received so far is discarded first.
fn leave_to_kernel(stream: TcpStream) {
    // Tokio's own reads may report that there is no input until its driver has
    // run again. The socket stays non-blocking.
    let discarded = stream
        .into_std()
        .and_then(|stream| discard_input(stream, MAX_DISCARDED_INPUT));
    if let Err(e) = discarded {
        // A client that has reset the connection causes this.
        debug!("Failed to discard the unread input of an API connection: {e}");
    }
}

/// Reads from a non-blocking `input` until there is nothing left for now, or
/// `limit` bytes have been read.
fn discard_input(input: impl Read, limit: usize) -> io::Result<()> {
    match io::copy(&mut input.take(limit as u64), &mut io::sink()) {
        Err(e) if e.kind() != io::ErrorKind::WouldBlock => Err(e),
        _ => Ok(()),
    }
}

async fn answer<B: HttpBody<Data = Bytes, Error = hyper::Error> + Unpin>(
    request: Request<B>,
    handler: Arc<impl Handler>,
    limits: Limits,
    slot: Slot,
) -> Result<Response<Either<Full<Bytes>, FileBody>>, Infallible> {
    let (parts, incoming) = request.into_parts();
    debug!("API request: {} {}", parts.method, parts.uri);
    // Before the body is touched: reading it would ask a client that sent
    // `Expect: 100-continue` for it.
    if let Err(refused) = handler.admit(&parts.headers) {
        return Ok(response(refused));
    }
    let read = read_body(incoming, limits.max_body_len);
    let body = body_within(limits.body_timeout, read).await;
    let reply = match body {
        Ok(body) => handle(handler, slot, parts.method, parts.uri, body).await,
        Err(failure) => handler.failure(failure),
    };
    Ok(response(reply))
}

/// The outcome of `read`, or [`Failure::BodyTimeout`] after `timeout`.
///
/// Outside of tokio's cooperative budget: a client can send fast enough (an
/// endless chunk size line, say) for hyper to use all of it up in every poll of
/// the connection, and the timer would then never be seen to have fired. `read`
/// only receives what hyper hands over, so it cannot starve other tasks.
async fn body_within<T>(
    timeout: Duration,
    read: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    tokio::task::unconstrained(tokio::time::timeout(timeout, read))
        .await
        .unwrap_or(Err(Failure::BodyTimeout))
}

/// Runs the handler in a task of its own: a panic in it becomes a reply
/// instead of taking the connection down, and it keeps the connection's slot
/// for as long as it runs, even if the connection gives up on it.
async fn handle<H: Handler>(
    handler: Arc<H>,
    slot: Slot,
    method: Method,
    uri: Uri,
    body: String,
) -> HttpReply {
    let task_handler = handler.clone();
    let request = format!("{method} {uri}");
    let task = tokio::spawn(async move {
        // Held by the task, which lives on if this future is dropped.
        let _slot = slot;
        task_handler.handle(method, uri, body).await
    });
    task.await.unwrap_or_else(|e| {
        error!("Failed to handle the API request {request}: {e}");
        handler.failure(Failure::Panic)
    })
}

/// The error and what caused it, which hyper's own message leaves out.
fn with_causes(error: hyper::Error) -> String {
    format!("{:#}", anyhow::Error::new(error))
}

async fn read_body<B: HttpBody<Data = Bytes, Error = hyper::Error> + Unpin>(
    mut incoming: B,
    limit: usize,
) -> Result<String, Failure> {
    let too_large = Failure::BodyTooLarge { limit };
    // The announced length: refused without reading, and so without asking a
    // client that sent `Expect: 100-continue` for the body.
    if incoming.size_hint().lower() > limit as u64 {
        return Err(too_large);
    }
    // Copied frame by frame: keeping the frames would keep their read buffers,
    // which can be far larger than the few bytes a client trickles into each.
    let mut body = Vec::new();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.map_err(|e| Failure::BodyUnreadable(with_causes(e)))?;
        let Some(data) = frame.data_ref() else {
            continue;
        };
        if data.len() > limit - body.len() {
            return Err(too_large);
        }
        body.extend_from_slice(data);
    }
    String::from_utf8(body).map_err(|e| Failure::BodyUnreadable(e.to_string()))
}

fn response(reply: HttpReply) -> Response<Either<Full<Bytes>, FileBody>> {
    let body = match reply.body {
        Body::Bytes(data) => Either::Left(Full::new(Bytes::from(data))),
        Body::File { head, file, len } => Either::Right(FileBody {
            head: head.into(),
            file: tokio::fs::File::from_std(file),
            remaining: len,
        }),
    };
    let mut response = Response::new(body);
    *response.status_mut() = reply.status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(reply.content_type));
    response
}

/// Sends `head` and then `remaining` bytes of a file, reading it as the client
/// takes them.
struct FileBody {
    head: Bytes,
    file: tokio::fs::File,
    remaining: u64,
}

impl HttpBody for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if !self.head.is_empty() {
            let head = std::mem::take(&mut self.head);
            return Poll::Ready(Some(Ok(Frame::data(head))));
        }
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let mut chunk = vec![0; self.remaining.min(FILE_CHUNK_LEN) as usize];
        let mut buf = ReadBuf::new(&mut chunk);
        ready!(Pin::new(&mut self.file).poll_read(cx, &mut buf))?;
        let read = buf.filled().len();
        if read == 0 {
            // Fails the response, which closes the connection.
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("the file ended {} bytes early", self.remaining),
            ))));
        }
        chunk.truncate(read);
        self.remaining -= read as u64;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(chunk)))))
    }

    fn is_end_stream(&self) -> bool {
        self.head.is_empty() && self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.head.len() as u64 + self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::CString,
        io::{Read, Seek, SeekFrom, Write},
        net::{Shutdown, SocketAddr, TcpStream},
        os::unix::ffi::OsStrExt,
        sync::mpsc,
    };

    use tokio::{
        sync::oneshot,
        task::{consume_budget, coop::has_budget_remaining},
    };

    use super::*;

    /// Generous bound for anything that must not block.
    const TIMEOUT: Duration = Duration::from_secs(5);
    const GET: &str = "GET /a HTTP/1.1\r\nHost: pktflow\r\n\r\n";
    /// The length of a response body left unread. The server's send buffer
    /// holds all of one, and it is below the usual `net.core.wmem_max`.
    const UNREAD_LEN: usize = 128 << 10;

    /// A request the handler waits on: answered through `reply`, and the
    /// handler panics if that is dropped instead.
    struct Call {
        body: String,
        reply: oneshot::Sender<HttpReply>,
    }

    struct Test(mpsc::Sender<Call>);

    /// A request with this header is not admitted.
    const REFUSE: &str = "x-refuse";

    impl Handler for Test {
        fn admit(&self, headers: &HeaderMap) -> Result<(), HttpReply> {
            if headers.contains_key(REFUSE) {
                Err(HttpReply {
                    status: StatusCode::FORBIDDEN,
                    ..text("refused")
                })
            } else {
                Ok(())
            }
        }

        async fn handle(&self, _method: Method, _uri: Uri, body: String) -> HttpReply {
            let (reply, answered) = oneshot::channel();
            let _ = self.0.send(Call { body, reply });
            answered.await.expect("test handler told to panic")
        }

        fn failure(&self, failure: Failure) -> HttpReply {
            let status = match failure {
                Failure::BodyTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                Failure::BodyUnreadable(_) => StatusCode::BAD_REQUEST,
                Failure::BodyTimeout => StatusCode::REQUEST_TIMEOUT,
                Failure::Panic => StatusCode::INTERNAL_SERVER_ERROR,
            };
            HttpReply {
                status,
                content_type: "text/plain",
                body: Body::Bytes(format!("{failure:?}").into_bytes()),
            }
        }
    }

    struct TestServer {
        addr: SocketAddr,
        stop: StopFlag,
        /// Receives once the server thread has ended.
        ended: mpsc::Receiver<()>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.stop.signal();
        }
    }

    /// A server whose requests the test answers itself. It can write a response
    /// of [`UNREAD_LEN`] at once, whatever the client reads.
    fn start(limits: Limits) -> (TestServer, mpsc::Receiver<Call>) {
        let (calls_tx, calls) = mpsc::channel();
        let listener = new_runtime().unwrap().block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            // Accepted sockets inherit it, and are not autotuned within
            // `net.ipv4.tcp_wmem`.
            socket.set_send_buffer_size(UNREAD_LEN as u32).unwrap();
            // Linux reports twice what it grants, to cover its bookkeeping,
            // and silently grants no more than `net.core.wmem_max`.
            let len = socket.send_buffer_size().unwrap() as usize;
            assert!(
                len >= 2 * UNREAD_LEN,
                "send buffer of {len} bytes, net.core.wmem_max must be at least {UNREAD_LEN}"
            );
            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            socket.listen(128).unwrap().into_std().unwrap()
        });
        let addr = listener.local_addr().unwrap();
        let stop = StopFlag::new();
        let server = spawn(listener, Arc::new(Test(calls_tx)), limits, stop.clone()).unwrap();
        let (ended_tx, ended) = mpsc::channel();
        thread::spawn(move || {
            server.join().unwrap();
            let _ = ended_tx.send(());
        });
        (TestServer { addr, stop, ended }, calls)
    }

    fn text(content: impl Into<Vec<u8>>) -> HttpReply {
        HttpReply {
            status: StatusCode::OK,
            content_type: "text/plain",
            body: Body::Bytes(content.into()),
        }
    }

    /// A server answering every request with the length of its body.
    fn start_echo(limits: Limits) -> TestServer {
        let (server, calls) = start(limits);
        thread::spawn(move || {
            for call in calls {
                let _ = call.reply.send(text(call.body.len().to_string()));
            }
        });
        server
    }

    fn connect(addr: SocketAddr) -> TcpStream {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        stream
    }

    /// A connection from `source`, a loopback address, to stand for another
    /// client.
    fn connect_from(source: &str, addr: SocketAddr) -> TcpStream {
        let stream = new_runtime().unwrap().block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(SocketAddr::new(ip(source), 0)).unwrap();
            socket.connect(addr).await.unwrap().into_std().unwrap()
        });
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        stream
    }

    fn send(addr: SocketAddr, data: &[u8]) -> TcpStream {
        let mut stream = connect(addr);
        stream.write_all(data).unwrap();
        stream
    }

    /// Everything the server sends until it closes the connection.
    fn read_to_close(mut stream: &TcpStream) -> String {
        let mut received = Vec::new();
        stream
            .read_to_end(&mut received)
            .expect("the connection was not closed cleanly in time");
        String::from_utf8_lossy(&received).into_owned()
    }

    /// The head of the next response, up to and including the blank line.
    fn read_head(mut stream: &TcpStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).expect("no response in time");
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    }

    fn status(stream: &TcpStream) -> String {
        read_head(stream).lines().next().unwrap().to_string()
    }

    /// An open temporary file holding `content`, already unlinked.
    fn temp_file(name: &str, content: &[u8]) -> File {
        let path = std::env::temp_dir().join(format!("pktflow-test-{}-{name}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        let file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }

    fn file_reply(file: File, len: u64) -> HttpReply {
        HttpReply {
            status: StatusCode::OK,
            content_type: "application/octet-stream",
            body: Body::File {
                head: Vec::new(),
                file,
                len,
            },
        }
    }

    fn ip(addr: &str) -> IpAddr {
        addr.parse().unwrap()
    }

    #[test]
    fn a_client_is_its_address_with_ipv4_mapped_ones_as_ipv4() {
        assert_eq!(
            client_of(ip("::ffff:192.0.2.1")),
            client_of(ip("192.0.2.1"))
        );
        // Hosts of one LAN share a /64.
        assert_ne!(client_of(ip("2001:db8::1")), client_of(ip("2001:db8::2")));
    }

    #[test]
    fn a_client_is_refused_places_above_its_limit_but_others_are_not() {
        let clients = Arc::new(Clients::new(2));
        let _first = clients.admit(ip("192.0.2.1")).unwrap();
        // The same client.
        let _second = clients.admit(ip("::ffff:192.0.2.1")).unwrap();

        assert!(clients.admit(ip("192.0.2.1")).is_none());
        assert!(clients.admit(ip("192.0.2.2")).is_some());
    }

    #[test]
    fn a_place_given_back_can_be_taken_again_and_an_idle_client_is_forgotten() {
        let clients = Arc::new(Clients::new(2));
        let held = || clients.held.lock().unwrap().clone();
        let first = clients.admit(ip("192.0.2.1")).unwrap();
        let second = clients.admit(ip("192.0.2.1")).unwrap();

        drop(first);
        let third = clients.admit(ip("192.0.2.1")).expect("not given back");
        assert!(clients.admit(ip("192.0.2.1")).is_none());

        drop(second);
        assert_eq!(held(), HashMap::from([(ip("192.0.2.1"), 1)]));
        drop(third);
        assert_eq!(held(), HashMap::new());
    }

    #[test]
    fn a_file_is_sent_whole_with_its_length() {
        let (server, calls) = start(Limits::PRODUCTION);
        // Both within one chunk and across several.
        for len in [100, 100_000] {
            let content: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let mut client = send(server.addr, GET.as_bytes());
            let call = calls.recv_timeout(TIMEOUT).unwrap();
            let file = temp_file(&format!("whole-{len}"), &content);
            assert!(call.reply.send(file_reply(file, len as u64)).is_ok());

            let head = read_head(&client);
            let mut received = vec![0; len];
            client.read_exact(&mut received).unwrap();

            assert!(
                head.contains(&format!("\r\nContent-Length: {len}\r\n")),
                "{head}"
            );
            assert!(received == content, "{len}: wrong content");
        }
    }

    #[test]
    fn a_file_shorter_than_announced_aborts_the_connection() {
        let (server, calls) = start(Limits::PRODUCTION);
        let client = send(server.addr, GET.as_bytes());
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        let file = temp_file("short", b"0123456789");
        assert!(call.reply.send(file_reply(file, 100)).is_ok());

        let received = read_to_close(&client);

        assert!(!received.contains("0123456789\0"), "padded: {received:?}");
        assert!(received.len() < 200, "{received:?}");
    }

    #[test]
    fn a_file_body_with_a_head_sends_the_head_and_then_the_file() {
        let (server, calls) = start(Limits::PRODUCTION);
        // From the middle of the file, within one chunk and across several.
        for (head, len) in [(&b"HEAD"[..], 100), (b"HEAD", 100_000), (b"HEAD", 0)] {
            let content: Vec<u8> = (0..len + 20).map(|i| b'a' + (i % 26) as u8).collect();
            let mut file = temp_file(&format!("headed-{len}"), &content);
            file.seek(SeekFrom::Start(10)).unwrap();
            let mut client = send(server.addr, GET.as_bytes());
            let call = calls.recv_timeout(TIMEOUT).unwrap();
            let mut reply = file_reply(file, len as u64);
            let Body::File { head: sent, .. } = &mut reply.body else {
                unreachable!();
            };
            *sent = head.to_vec();
            assert!(call.reply.send(reply).is_ok());

            let response = read_head(&client);
            let mut received = vec![0; head.len() + len];
            client.read_exact(&mut received).unwrap();

            assert!(
                response.contains(&format!("\r\nContent-Length: {}\r\n", head.len() + len)),
                "{response}"
            );
            assert_eq!(&received[..head.len()], head);
            assert!(received[head.len()..] == content[10..10 + len], "{len}");
        }
    }

    const MIB: usize = 1 << 20;

    fn post_head(extra: &str) -> Vec<u8> {
        format!("POST /a HTTP/1.1\r\nHost: pktflow\r\n{extra}\r\n").into_bytes()
    }

    #[test]
    fn a_request_that_is_not_admitted_is_answered_without_asking_for_its_body() {
        let (server, calls) = start(Limits::PRODUCTION);
        // Nothing but the head is sent.
        let client = send(
            server.addr,
            &post_head("X-Refuse: 1\r\nContent-Length: 3\r\nExpect: 100-continue\r\n"),
        );

        let head = read_head(&client);

        assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{head}");
        let mut body = [0; 7];
        (&client).read_exact(&mut body).unwrap();
        assert_eq!(&body, b"refused");
        assert!(calls.recv_timeout(QUIET).is_err(), "it was handled");

        let mut admitted = send(server.addr, &post_head("Content-Length: 3\r\n"));
        admitted.write_all(b"abc").unwrap();
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(call.body, "abc");
        assert!(call.reply.send(text("")).is_ok());
        assert_eq!(status(&admitted), "HTTP/1.1 200 OK");
    }

    #[test]
    fn the_unread_body_of_a_request_that_is_not_admitted_is_not_taken_for_another_request() {
        let (server, calls) = start(Limits::PRODUCTION);
        let refused = |extra: &str| {
            let mut request = post_head(&format!("X-Refuse: 1\r\n{extra}"));
            request.extend_from_slice(GET.as_bytes());
            send(server.addr, &request)
        };
        let read_refusal = |mut client: &TcpStream| {
            let head = read_head(client);
            assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{head}");
            let mut body = [0; 7];
            client.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"refused");
        };

        let client = refused(&format!("Content-Length: {}\r\n", GET.len()));
        read_refusal(&client);
        assert!(calls.recv_timeout(QUIET).is_err(), "it was handled");
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_to_close(&client), "");

        // The same bytes are a request where no body is announced.
        let client = refused("");
        read_refusal(&client);
        let call = calls.recv_timeout(TIMEOUT).expect("not handled");
        assert!(call.reply.send(text("")).is_ok());
        assert_eq!(status(&client), "HTTP/1.1 200 OK");
    }

    #[test]
    fn a_body_of_exactly_the_limit_is_accepted() {
        let server = start_echo(Limits::PRODUCTION);
        let mut request = post_head(&format!("Content-Length: {MIB}\r\n"));
        request.resize(request.len() + MIB, b'x');
        let mut client = send(server.addr, &request);

        let head = read_head(&client);
        let mut body = [0; 7];
        client.read_exact(&mut body).unwrap();

        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert_eq!(&body, MIB.to_string().as_bytes());
    }

    #[test]
    fn an_announced_body_above_the_limit_is_refused_unread() {
        let server = start_echo(Limits::PRODUCTION);
        for length in [MIB as u64 + 1, 1_000_000_000_000_000, u64::MAX - 2] {
            // Nothing but the head is sent.
            let client = send(
                server.addr,
                &post_head(&format!(
                    "Content-Length: {length}\r\nExpect: 100-continue\r\n"
                )),
            );

            assert_eq!(
                status(&client),
                "HTTP/1.1 413 Payload Too Large",
                "{length}"
            );
        }
        assert_eq!(
            status(&send(server.addr, GET.as_bytes())),
            "HTTP/1.1 200 OK"
        );
    }

    /// hyper refuses a length it cannot represent while parsing the head, so
    /// the server does not get to choose the answer.
    #[test]
    fn an_unrepresentable_body_length_is_refused_by_the_parser() {
        let server = start_echo(Limits::PRODUCTION);
        let client = send(
            server.addr,
            &post_head(&format!("Content-Length: {}\r\n", u64::MAX)),
        );

        assert_eq!(
            status(&client),
            "HTTP/1.1 431 Request Header Fields Too Large"
        );
        assert_eq!(
            status(&send(server.addr, GET.as_bytes())),
            "HTTP/1.1 200 OK"
        );
    }

    #[test]
    fn a_chunked_body_above_the_limit_is_refused() {
        let server = start_echo(Limits::PRODUCTION);
        let mut request = post_head("Transfer-Encoding: chunked\r\n");
        // One byte too many, and nothing after it that would be left unread.
        request.extend(format!("{:x}\r\n", MIB + 1).into_bytes());
        request.resize(request.len() + MIB + 1, b'x');
        let client = send(server.addr, &request);

        assert_eq!(status(&client), "HTTP/1.1 413 Payload Too Large");
        assert_eq!(
            status(&send(server.addr, GET.as_bytes())),
            "HTTP/1.1 200 OK"
        );
    }

    #[test]
    fn a_body_that_is_not_utf8_is_unreadable() {
        let server = start_echo(Limits::PRODUCTION);
        let mut request = post_head("Content-Length: 2\r\n");
        request.extend([0xff, 0xfe]);

        let client = send(server.addr, &request);

        assert_eq!(status(&client), "HTTP/1.1 400 Bad Request");
    }

    #[test]
    fn a_body_that_ends_early_is_unreadable() {
        let server = start_echo(Limits::PRODUCTION);
        for head_and_start in [
            "Content-Length: 10\r\n\r\nabc",
            "Transfer-Encoding: chunked\r\n\r\na\r\nabc",
        ] {
            let client = send(
                server.addr,
                format!("POST /a HTTP/1.1\r\nHost: pktflow\r\n{head_and_start}").as_bytes(),
            );
            client.shutdown(Shutdown::Write).unwrap();

            assert_eq!(status(&client), "HTTP/1.1 400 Bad Request");
        }
    }

    /// A request head of exactly `len` bytes, without the blank line that would
    /// end it if `complete` is false.
    fn head_of_len(len: usize, complete: bool) -> Vec<u8> {
        let end: &[u8] = if complete { b"\r\n\r\n" } else { b"" };
        let mut head = b"GET /a HTTP/1.1\r\nHost: pktflow\r\nX-Fill: ".to_vec();
        head.resize(len - end.len(), b'x');
        head.extend(end);
        head
    }

    #[test]
    fn a_head_above_the_limit_is_refused() {
        let server = start_echo(Limits::PRODUCTION);
        let fitting = send(server.addr, &head_of_len(64 * 1024, true));
        assert_eq!(status(&fitting), "HTTP/1.1 200 OK");

        // A head that arrives complete is measured, too.
        let over = send(server.addr, &head_of_len(64 * 1024 + 1, true));
        assert_eq!(
            status(&over),
            "HTTP/1.1 431 Request Header Fields Too Large"
        );

        // Unfinished, so that the server has read all of it when it gives up.
        let client = send(server.addr, &head_of_len(64 * 1024, false));

        assert_eq!(
            status(&client),
            "HTTP/1.1 431 Request Header Fields Too Large"
        );
    }

    #[test]
    fn more_headers_than_the_limit_are_refused() {
        let server = start_echo(Limits::PRODUCTION);
        for (count, expected) in [
            (100, "HTTP/1.1 200 OK"),
            (101, "HTTP/1.1 431 Request Header Fields Too Large"),
        ] {
            let headers = "X-Fill: x\r\n".repeat(count);
            let client = send(
                server.addr,
                format!("GET /a HTTP/1.1\r\n{headers}\r\n").as_bytes(),
            );
            assert_eq!(status(&client), expected, "{count} headers");
        }
    }

    #[test]
    fn overlong_chunk_extensions_are_refused_and_the_connection_closed() {
        let server = start_echo(Limits::PRODUCTION);
        let mut request = post_head("Transfer-Encoding: chunked\r\n");
        request.extend(b"1;");
        request.resize(request.len() + 16 * 1024 + 1, b'x');

        let client = send(server.addr, &request);

        assert!(read_to_close(&client).starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }

    const SHORT: Duration = Duration::from_millis(200);

    #[test]
    fn connections_without_a_whole_head_are_closed_after_the_timeout() {
        let server = start_echo(Limits {
            header_timeout: SHORT,
            ..Limits::PRODUCTION
        });
        let started_at = Instant::now();
        let silent = connect(server.addr);
        let unfinished = send(server.addr, b"GET /a HTTP/1.1\r\nHost: pkt");

        assert_eq!(read_to_close(&silent), "");
        assert_eq!(read_to_close(&unfinished), "");
        assert!(started_at.elapsed() >= SHORT);
    }

    #[test]
    fn an_idle_connection_is_closed_after_the_timeout() {
        let server = start_echo(Limits {
            // Long enough to cover a delayed test thread sending the request.
            header_timeout: Duration::from_secs(1),
            ..Limits::PRODUCTION
        });
        let client = send(server.addr, GET.as_bytes());
        assert_eq!(status(&client), "HTTP/1.1 200 OK");

        // Nothing but the body of the response follows.
        assert_eq!(read_to_close(&client), "0");
    }

    #[test]
    fn an_unfinished_body_times_out() {
        let server = start_echo(Limits {
            body_timeout: SHORT,
            ..Limits::PRODUCTION
        });
        let client = send(
            server.addr,
            &[post_head("Content-Length: 10\r\n"), b"abc".to_vec()].concat(),
        );

        assert_eq!(status(&client), "HTTP/1.1 408 Request Timeout");
    }

    /// Nothing arrives for long enough to say that it is being held back.
    const QUIET: Duration = Duration::from_millis(200);

    #[test]
    fn a_connection_above_the_limit_of_its_client_is_closed_without_a_response() {
        let server = start_echo(Limits::PRODUCTION);
        // A literal, so that changing the limit does not pass unnoticed.
        let mut held: Vec<TcpStream> = (0..16).map(|_| connect(server.addr)).collect();
        // Accepted in the order of connecting, so an answer on the last one
        // shows that all of them count by now.
        held[15].write_all(GET.as_bytes()).unwrap();
        assert_eq!(status(&held[15]), "HTTP/1.1 200 OK");

        assert_eq!(read_to_close(&connect(server.addr)), "");

        let mut other = connect_from("127.0.0.2", server.addr);
        other.write_all(GET.as_bytes()).unwrap();
        assert_eq!(status(&other), "HTTP/1.1 200 OK");
        for client in &mut held[..15] {
            client.write_all(GET.as_bytes()).unwrap();
            assert_eq!(status(client), "HTTP/1.1 200 OK");
        }
    }

    #[test]
    fn a_connection_refused_for_its_client_takes_no_slot() {
        let server = start_echo(Limits {
            max_connections: 2,
            max_connections_per_client: 1,
            ..Limits::PRODUCTION
        });
        let _held = connect(server.addr);
        assert_eq!(read_to_close(&connect(server.addr)), "");

        let mut other = connect_from("127.0.0.2", server.addr);
        other.write_all(GET.as_bytes()).unwrap();

        assert_eq!(status(&other), "HTTP/1.1 200 OK");
    }

    #[test]
    fn a_connection_above_the_limit_waits_for_a_free_slot() {
        let (server, calls) = start(Limits {
            max_connections: 2,
            ..Limits::PRODUCTION
        });
        let first = send(server.addr, GET.as_bytes());
        calls
            .recv_timeout(TIMEOUT)
            .unwrap()
            .reply
            .send(text(""))
            .ok();
        assert_eq!(status(&first), "HTTP/1.1 200 OK");
        let _second = connect(server.addr);
        let third = send(server.addr, GET.as_bytes());
        assert!(calls.recv_timeout(QUIET).is_err(), "served above the limit");

        drop(first);

        let call = calls.recv_timeout(TIMEOUT).unwrap();
        assert!(call.reply.send(text("")).is_ok());
        assert_eq!(status(&third), "HTTP/1.1 200 OK");
    }

    /// Far more than the kernel buffers for a connection.
    const HUGE_LEN: u64 = 64 << 20;

    /// A sparse file of [`HUGE_LEN`] zeros, already unlinked.
    fn huge_file(name: &str) -> File {
        let path = std::env::temp_dir().join(format!("pktflow-test-{}-{name}", std::process::id()));
        File::create(&path).unwrap().set_len(HUGE_LEN).unwrap();
        let file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }

    #[test]
    fn a_client_that_does_not_read_is_dropped_and_frees_its_slot() {
        let (server, calls) = start(Limits {
            write_stall_timeout: SHORT,
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let mut stuck = send(server.addr, GET.as_bytes());
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        let reply = file_reply(huge_file("stuck"), HUGE_LEN);
        assert!(call.reply.send(reply).is_ok());

        let _next = send(server.addr, GET.as_bytes());

        calls.recv_timeout(TIMEOUT).expect("the slot was not freed");
        // What had been sent may still be read, but not the whole response.
        let mut received = Vec::new();
        let _ = stuck.read_to_end(&mut received);
        assert!((received.len() as u64) < HUGE_LEN);
    }

    /// Reading `len` bytes of body slowly at first, `slow_chunk` bytes per
    /// `pause` for `slow_for`, and then as fast as possible.
    #[derive(Clone, Copy)]
    struct SlowReading {
        len: u64,
        pause: Duration,
        slow_for: Duration,
        slow_chunk: usize,
    }

    /// Returns how much of the body came.
    fn read_slowly_at_first(mut client: &TcpStream, reading: SlowReading) -> u64 {
        assert_eq!(status(client), "HTTP/1.1 200 OK");
        let mut chunk = vec![0; reading.slow_chunk.max(128 * 1024)];
        let mut received = 0;
        let started_at = Instant::now();
        while received < reading.len {
            let len = if started_at.elapsed() < reading.slow_for {
                thread::sleep(reading.pause);
                reading.slow_chunk
            } else {
                chunk.len()
            };
            match client.read(&mut chunk[..len]) {
                Ok(0) | Err(_) => break,
                Ok(read) => received += read as u64,
            }
        }
        received
    }

    fn assert_not_cut_off_while_reading(
        limits: Limits,
        connect: fn(SocketAddr) -> TcpStream,
        reply: HttpReply,
        reading: SlowReading,
    ) {
        let (server, calls) = start(limits);
        let mut client = connect(server.addr);
        client.write_all(GET.as_bytes()).unwrap();
        assert!(
            calls
                .recv_timeout(TIMEOUT)
                .unwrap()
                .reply
                .send(reply)
                .is_ok()
        );

        assert_eq!(read_slowly_at_first(&client, reading), reading.len);
    }

    #[test]
    fn a_client_that_reads_a_file_slowly_is_not_cut_off() {
        // Long enough that a delayed test thread is not mistaken for a stalled
        // client.
        let stall = Duration::from_secs(1);
        let limits = Limits {
            write_stall_timeout: stall,
            ..Limits::PRODUCTION
        };
        // Long enough to outlast `stall`, and slow enough that less than a
        // third of the server's send buffer, which is at least `UNREAD_LEN`,
        // is read within any `stall`: the socket does not become writable
        // again, and the write stays pending. The small receive buffer makes
        // each read shorten the send queue. The body is well beyond what the
        // kernel buffers plus what is read slowly.
        let reading = SlowReading {
            len: 24 << 20,
            pause: stall / 5,
            slow_for: stall * 3 / 2,
            slow_chunk: 4 * 1024,
        };
        let reads_per_stall = (stall.as_nanos() / reading.pause.as_nanos()) as usize + 1;
        let read_per_stall = reads_per_stall * reading.slow_chunk;
        assert!(
            read_per_stall < UNREAD_LEN / 3,
            "up to {read_per_stall} bytes are read within {stall:?}, which must be less than \
             {} for the server's write to stay pending",
            UNREAD_LEN / 3
        );
        assert!(
            reading.slow_for > stall,
            "slow reading for {:?} must outlast the stall timeout of {stall:?}",
            reading.slow_for
        );
        let reply = file_reply(huge_file("slow"), reading.len);
        assert_not_cut_off_while_reading(limits, connect_with_small_buffer, reply, reading);
    }

    /// The server has the whole response buffered and is already waiting for
    /// the next request; that wait must not end the connection.
    #[test]
    fn the_wait_for_the_next_request_does_not_cut_off_a_response() {
        // Long enough to cover a delayed test thread sending the request.
        let header_timeout = Duration::from_secs(1);
        let limits = Limits {
            header_timeout,
            ..Limits::PRODUCTION
        };
        let reading = SlowReading {
            len: HUGE_LEN,
            pause: header_timeout / 10,
            slow_for: header_timeout * 5 / 4,
            slow_chunk: 128 * 1024,
        };
        let reply = text(vec![b'x'; HUGE_LEN as usize]);
        assert_not_cut_off_while_reading(limits, connect, reply, reading);
    }

    #[test]
    fn a_panic_while_handling_a_request_is_answered_500() {
        let (server, calls) = start(Limits::PRODUCTION);
        let other = send(server.addr, GET.as_bytes());
        let pending = calls.recv_timeout(TIMEOUT).unwrap();
        let client = send(server.addr, GET.as_bytes());

        // Dropping the reply makes the handler panic.
        drop(calls.recv_timeout(TIMEOUT).unwrap());

        let head = read_head(&client);
        assert!(
            head.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "{head}"
        );
        assert!(pending.reply.send(text("")).is_ok());
        assert_eq!(status(&other), "HTTP/1.1 200 OK");
        let next = send(server.addr, GET.as_bytes());
        assert!(
            calls
                .recv_timeout(TIMEOUT)
                .unwrap()
                .reply
                .send(text(""))
                .is_ok()
        );
        assert_eq!(status(&next), "HTTP/1.1 200 OK");
    }

    fn slot_of(clients: &Arc<Clients>, permit: OwnedSemaphorePermit) -> Slot {
        Arc::new(Share {
            _place: clients.admit(ip("192.0.2.1")).unwrap(),
            _permit: permit,
        })
    }

    /// hyper drops a request being handled if, say, its connection fails to
    /// take the `100 Continue`. The command may still wait for the daemon.
    #[test]
    fn a_request_dropped_by_its_connection_keeps_the_slot_until_handled() {
        let (calls_tx, calls) = mpsc::channel();
        let permits = Arc::new(Semaphore::new(1));
        let clients = Arc::new(Clients::new(1));
        let slot = slot_of(&clients, Arc::clone(&permits).try_acquire_owned().unwrap());
        let uri = Uri::from_static("/a");
        let runtime = new_runtime().unwrap();
        runtime.block_on(async {
            let handler = Arc::new(Test(calls_tx));
            let request = handle(handler, slot, Method::GET, uri, String::new());
            assert!(tokio::time::timeout(QUIET, request).await.is_err());

            assert_eq!(permits.available_permits(), 0, "freed while handling");
            let client = ip("192.0.2.1");
            assert!(
                clients.admit(client).is_none(),
                "place freed while handling"
            );

            let call = calls.try_recv().unwrap();
            assert!(call.reply.send(text("")).is_ok());
            let freed = tokio::time::timeout(TIMEOUT, permits.acquire()).await;
            assert!(freed.is_ok(), "not freed after handling");
            assert!(clients.admit(client).is_some(), "place not freed");
        });
    }

    /// Closes the connection with a reset instead of an orderly shutdown.
    fn reset(stream: TcpStream) {
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: the descriptor is open, and the option value is a `linger`
        // of the length passed.
        let result = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const linger).cast(),
                size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0);
    }

    #[test]
    fn disconnecting_at_once_does_not_let_requests_pile_up() {
        let (server, calls) = start(Limits {
            max_connections: 3,
            ..Limits::PRODUCTION
        });
        for attempt in 0..30 {
            let client = send(server.addr, GET.as_bytes());
            if attempt % 2 == 0 {
                reset(client);
            }
        }

        // Unanswered, as if the daemon loop were busy. Those that were not
        // reset are enough to fill every slot.
        let _waiting: Vec<Call> = (0..3)
            .map(|_| calls.recv_timeout(TIMEOUT).expect("too few requests"))
            .collect();
        assert!(calls.recv_timeout(QUIET).is_err(), "too many requests");
    }

    #[test]
    fn stopping_closes_idle_connections_at_once() {
        // Far longer than stopping takes even on an overloaded machine.
        let shutdown_grace = Duration::from_secs(10);
        let (server, calls) = start(Limits {
            shutdown_grace,
            ..Limits::PRODUCTION
        });
        // First, so that it has been accepted once the next one is answered.
        let silent = connect(server.addr);
        let kept_alive = send(server.addr, GET.as_bytes());
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        assert!(call.reply.send(text("")).is_ok());
        assert_eq!(status(&kept_alive), "HTTP/1.1 200 OK");

        let stopped_at = Instant::now();
        server.stop.signal();
        server.ended.recv_timeout(TIMEOUT).unwrap();

        assert!(stopped_at.elapsed() < shutdown_grace / 2);
        assert_eq!(read_to_close(&kept_alive), "");
        assert_eq!(read_to_close(&silent), "");
    }

    #[test]
    fn stopping_is_prompt_while_waiting_for_a_free_slot() {
        // Far longer than stopping takes even on an overloaded machine.
        let shutdown_grace = Duration::from_secs(10);
        let (server, calls) = start(Limits {
            shutdown_grace,
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let _served = send(server.addr, GET.as_bytes());
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        assert!(call.reply.send(text("")).is_ok());
        let _waiting = send(server.addr, GET.as_bytes());

        let stopped_at = Instant::now();
        server.stop.signal();
        server.ended.recv_timeout(TIMEOUT).unwrap();

        assert!(stopped_at.elapsed() < shutdown_grace / 2);
    }

    /// A named pipe, already unlinked, and a handle to write to it. Reading it
    /// blocks until something is written.
    fn stuck_file(name: &str) -> (File, File) {
        let path = std::env::temp_dir().join(format!("pktflow-test-{}-{name}", std::process::id()));
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        // Open for both, so that neither opening waits for a peer.
        let file = File::options().read(true).write(true).open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let writer = file.try_clone().unwrap();
        (file, writer)
    }

    #[test]
    fn a_file_read_that_hangs_does_not_hold_up_shutdown() {
        let (server, calls) = start(Limits {
            shutdown_grace: SHORT,
            ..Limits::PRODUCTION
        });
        let client = send(server.addr, GET.as_bytes());
        let (file, mut writer) = stuck_file("fifo");
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        assert!(call.reply.send(file_reply(file, 10)).is_ok());
        assert_eq!(status(&client), "HTTP/1.1 200 OK");

        let stopped_at = Instant::now();
        server.stop.signal();
        let ended = server.ended.recv_timeout(TIMEOUT);
        let took = stopped_at.elapsed();
        // Releases the blocked thread either way.
        writer.write_all(b"0123456789").unwrap();

        ended.expect("shutdown waited for the read");
        // Little more than the grace period: nothing waits for the read.
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    /// A capture may still be growing when it is downloaded. hyper would cut
    /// a longer body off at the announced length, so this asks the body itself.
    #[test]
    fn a_file_body_ends_at_its_announced_length() {
        const CHUNK: usize = FILE_CHUNK_LEN as usize;
        let len = 2 * CHUNK + 100;
        let content: Vec<u8> = (0..len + CHUNK).map(|i| (i % 251) as u8).collect();
        let file = temp_file("growing", &content);
        new_runtime().unwrap().block_on(async {
            let mut body = FileBody {
                head: Bytes::new(),
                file: tokio::fs::File::from_std(file),
                remaining: len as u64,
            };
            let mut received = Vec::new();
            while received.len() < len {
                assert_eq!(
                    body.size_hint().exact(),
                    Some((len - received.len()) as u64)
                );
                let frame = body.frame().await.expect("ended early").unwrap();
                received.extend_from_slice(frame.data_ref().unwrap());
                assert!(received.len() <= len, "more than announced");
            }

            assert!(received == content[..len], "wrong content");
            assert_eq!(body.size_hint().exact(), Some(0));
            assert!(body.is_end_stream());
            assert!(body.frame().await.is_none());
        });
    }

    /// A request body of which nothing ever arrives.
    struct Endless;

    impl HttpBody for Endless {
        type Data = Bytes;
        type Error = hyper::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<hyper::Result<Frame<Bytes>>>> {
            Poll::Pending
        }
    }

    /// A client can send fast enough for hyper to use up the task's
    /// cooperative budget in every poll, before the timeout is looked at.
    #[test]
    fn the_body_timeout_fires_without_any_cooperative_budget_left() {
        let (calls_tx, _calls) = mpsc::channel();
        let permits = Arc::new(Semaphore::new(1));
        let clients = Arc::new(Clients::new(1));
        let slot = slot_of(&clients, permits.try_acquire_owned().unwrap());
        let limits = Limits {
            body_timeout: SHORT,
            ..Limits::PRODUCTION
        };
        new_runtime().unwrap().block_on(async {
            let handler = Arc::new(Test(calls_tx));
            let request = Request::new(Endless);
            let mut answered = std::pin::pin!(answer(request, handler, limits, slot));
            let starved = std::future::poll_fn(|cx| {
                while has_budget_remaining() {
                    let _ = std::pin::pin!(consume_budget()).poll(cx);
                }
                cx.waker().wake_by_ref();
                answered.as_mut().poll(cx)
            });

            // This one still fires: the budget is there when it is polled first.
            let outcome = tokio::time::timeout(TIMEOUT, starved).await;

            let Ok(Ok(response)) = outcome else {
                panic!("the request was not given up on");
            };
            assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        });
    }

    #[test]
    fn a_body_trickling_in_times_out_as_a_whole() {
        let server = start_echo(Limits {
            body_timeout: SHORT,
            ..Limits::PRODUCTION
        });
        let client = send(server.addr, &post_head("Content-Length: 1000\r\n"));
        let mut writer = client.try_clone().unwrap();
        // Never silent for as long as the timeout; ends once the server has
        // closed the connection.
        thread::spawn(move || {
            while writer.write_all(b"x").is_ok() {
                thread::sleep(SHORT / 4);
            }
        });

        assert_eq!(status(&client), "HTTP/1.1 408 Request Timeout");
        let _ = client.shutdown(Shutdown::Both);
    }

    #[test]
    fn a_client_that_stops_reading_part_way_is_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect(listener.local_addr().unwrap());
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        // Reads a part while a write is pending, and then nothing more.
        let reading = thread::spawn(move || {
            thread::sleep(SHORT / 2);
            peer.read_exact(&mut vec![0; MIB]).unwrap();
            peer
        });

        // The deadline is kept off the runtime: waking the task for it would
        // poll the guard, and hide a timer nothing else would wake.
        let (failed_tx, failed) = mpsc::channel();
        thread::spawn(move || {
            let error = new_runtime().unwrap().block_on(async {
                let stream = tokio::net::TcpStream::from_std(stream).unwrap();
                // Not SHORT: a reader delayed beyond the limit would find the
                // connection reset before it has read its part.
                let mut guard = GuardedStream::new(stream, Duration::from_secs(1));
                let chunk = vec![0; 64 * 1024];
                loop {
                    let write = |cx: &mut Context<'_>| Pin::new(&mut guard).poll_write(cx, &chunk);
                    if let Err(e) = std::future::poll_fn(write).await {
                        break e;
                    }
                }
            });
            let _ = failed_tx.send(error);
        });
        let peer = reading.join().unwrap();

        let error = failed
            .recv_timeout(TIMEOUT)
            .expect("the stalled write was not given up on");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(peer);
    }

    #[test]
    fn a_shorter_send_queue_restarts_the_stall_time() {
        let start = Instant::now();
        let at = |after| start + Duration::from_millis(after);
        let timeout = Duration::from_millis(1000);

        let progress = Progress::new(100, at(0))
            .next(99, at(900), timeout)
            .expect("given up on early");

        assert!(progress.next(99, at(1899), timeout).is_some());
        assert!(progress.next(99, at(1900), timeout).is_none());
    }

    /// A look may come late, on a delayed runtime.
    #[test]
    fn a_shorter_send_queue_is_progress_however_late_it_is_seen() {
        let start = Instant::now();
        let timeout = Duration::from_millis(1000);

        let progress = Progress::new(100, start).next(99, start + timeout * 2, timeout);

        assert!(progress.is_some());
    }

    #[test]
    fn a_send_queue_is_given_up_on_exactly_after_the_timeout() {
        let start = Instant::now();
        let at = |after| start + Duration::from_millis(after);
        let timeout = Duration::from_millis(1000);
        let progress = Progress::new(100, at(0));

        assert!(progress.next(100, at(999), timeout).is_some());
        assert!(progress.next(100, at(1000), timeout).is_none());
    }

    #[test]
    fn a_send_queue_that_has_not_become_shorter_does_not_restart_the_stall_time() {
        let start = Instant::now();
        let at = |after| start + Duration::from_millis(after);
        let timeout = Duration::from_millis(1000);

        for queued in [100, 101] {
            let progress = Progress::new(100, at(0))
                .next(queued, at(900), timeout)
                .expect("given up on early");

            assert!(progress.next(queued, at(1000), timeout).is_none());
        }
    }

    #[test]
    fn a_send_queue_that_only_shrinks_back_has_made_no_progress() {
        let start = Instant::now();
        let at = |after| start + Duration::from_millis(after);
        let timeout = Duration::from_millis(1000);

        let progress = Progress::new(100, at(0))
            .next(200, at(300), timeout)
            .and_then(|progress| progress.next(100, at(600), timeout))
            .expect("given up on early");

        assert!(progress.next(100, at(1000), timeout).is_none());
    }

    fn set_send_buffer(stream: &tokio::net::TcpStream, len: libc::c_int) {
        // SAFETY: the descriptor is open, and the option value is an int of the
        // length passed.
        let result = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const len).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0);
    }

    /// Writes until the socket takes no more for now.
    async fn fill(guarded: &mut GuardedStream) -> io::Result<()> {
        let chunk = vec![0; 64 * 1024];
        std::future::poll_fn(|cx| {
            loop {
                match Pin::new(&mut *guarded).poll_write(cx, &chunk) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Ready(Ok(())),
                }
            }
        })
        .await
    }

    /// Writes past any guard until the socket stays full: its send queue is
    /// then long and no longer changing.
    async fn fill_until_stuck(stream: &tokio::net::TcpStream) {
        let chunk = vec![0; 64 * 1024];
        loop {
            while stream.try_write(&chunk).is_ok() {}
            sleep(Duration::from_millis(20)).await;
            if stream.try_write(&chunk).is_err() {
                break;
            }
        }
    }

    /// A stall ends with the next write: a later one is timed and measured
    /// anew.
    #[test]
    fn a_write_that_succeeds_ends_the_stall() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect(listener.local_addr().unwrap());
        peer.set_nonblocking(true).unwrap();
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();

        new_runtime().unwrap().block_on(async {
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            // A short send queue during the first stall and a long one during
            // the second, so that comparing across them would show no progress.
            set_send_buffer(&stream, 16 * 1024);
            let mut guarded = GuardedStream::new(stream, SHORT);
            fill(&mut guarded).await.unwrap();
            let mut drained = vec![0; 64 * 1024];
            let deadline = Instant::now() + TIMEOUT;
            loop {
                while matches!(peer.read(&mut drained), Ok(1..)) {}
                sleep(Duration::from_millis(1)).await;
                let written = std::future::poll_fn(|cx| {
                    Poll::Ready(Pin::new(&mut guarded).poll_write(cx, &[0]))
                })
                .await;
                if let Poll::Ready(written) = written {
                    written.unwrap();
                    break;
                }
                assert!(Instant::now() < deadline, "never writable again");
            }
            sleep(SHORT * 2).await;
            set_send_buffer(&guarded.stream, 4 << 20);
            // So that the guard measures a queue that is no longer changing.
            fill_until_stuck(&guarded.stream).await;
            let chunk = vec![0; 64 * 1024];

            let written = std::future::poll_fn(|cx| {
                Poll::Ready(Pin::new(&mut guarded).poll_write(cx, &chunk))
            })
            .await;

            assert!(
                written.is_pending(),
                "the earlier stall was still being timed: {written:?}"
            );
        });
    }

    /// Checks that a client was given up on a `timeout` after `stalled_since`,
    /// the earliest instant from which its stall can be timed. The client may
    /// have stopped reading before that.
    ///
    /// Giving up any earlier fails, even before `stalled_since`. So does giving
    /// up half a `timeout` late or more. That slack is for a loaded machine, so
    /// `timeout` must be long enough for it.
    fn assert_given_up_on_in_time(stalled_since: Instant, given_up_at: Instant, timeout: Duration) {
        let after = given_up_at.duration_since(stalled_since);
        assert!(after >= timeout, "given up on early: {after:?}");
        assert!(after < timeout * 3 / 2, "given up on late: {after:?}");
    }

    /// The timeout counts from about when the progress was made. Looking at the
    /// queue only once per timeout would give up on a stall up to twice as late.
    #[test]
    fn a_stalled_write_is_given_up_on_the_timeout_after_the_last_progress() {
        let timeout = Duration::from_secs(2);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect_with_small_buffer(listener.local_addr().unwrap());
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        // Early in the stall reads enough for the send queue to shrink, but far
        // less than the third of the send buffer that would have to drain for
        // the socket to be writable again.
        let (measured_tx, measured) = mpsc::channel();
        let reading = thread::spawn(move || {
            // Not before the queue has been measured, however long that takes.
            measured.recv_timeout(TIMEOUT).unwrap();
            thread::sleep(timeout / 4);
            let read_at = Instant::now();
            peer.read_exact(&mut [0; 32 * 1024]).unwrap();
            (peer, read_at)
        });

        // Off the runtime for the deadline, so that nothing but the guard's
        // timer wakes the task.
        let (failed_tx, failed) = mpsc::channel();
        thread::spawn(move || {
            new_runtime().unwrap().block_on(async {
                let stream = tokio::net::TcpStream::from_std(stream).unwrap();
                set_send_buffer(&stream, 128 * 1024);
                // So that the next write is pending from the start and none
                // succeeds later.
                fill_until_stuck(&stream).await;
                let chunk = vec![0; 64 * 1024];
                let queued_at_first = send_queue_len(&stream).unwrap();
                measured_tx.send(()).unwrap();
                let mut guard = GuardedStream::new(stream, timeout);
                let mut polls = 0;
                let write = |cx: &mut Context<'_>| {
                    polls += 1;
                    Pin::new(&mut guard).poll_write(cx, &chunk)
                };
                let written = std::future::poll_fn(write).await;
                let failed_at = Instant::now();
                let queued_at_last = send_queue_len(&guard.stream).unwrap();
                let queued = (queued_at_first, queued_at_last);
                let _ = failed_tx.send((written, failed_at, queued, polls));
            });
        });
        let (_peer, read_at) = reading.join().unwrap();

        let (written, failed_at, (queued_at_first, queued_at_last), polls) = failed
            .recv_timeout(TIMEOUT)
            .expect("the stalled write was not given up on");
        let error = written.expect_err("the socket became writable");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            queued_at_last < queued_at_first,
            "no progress: {queued_at_first} to {queued_at_last}"
        );
        assert_given_up_on_in_time(read_at, failed_at, timeout);
        // Woken about once per look at the queue: often enough to give up soon
        // after the timeout, and not all the time, which would keep the only
        // runtime thread of the server busy.
        let looks = timeout.as_millis() / STALL_CHECK_INTERVAL.as_millis();
        assert!(
            (looks / 2..=looks * 2).contains(&polls),
            "polled {polls} times"
        );
    }

    /// What a client given up on has not taken must not stay in the kernel,
    /// which after an orderly close would go on trying to deliver it.
    #[test]
    fn a_client_given_up_on_is_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect(listener.local_addr().unwrap());
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();

        new_runtime().unwrap().block_on(async {
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            let mut guarded = GuardedStream::new(stream, SHORT);
            let chunk = vec![0; 64 * 1024];
            let writing = async {
                loop {
                    let write =
                        |cx: &mut Context<'_>| Pin::new(&mut guarded).poll_write(cx, &chunk);
                    if let Err(e) = std::future::poll_fn(write).await {
                        break e;
                    }
                }
            };
            let error = tokio::time::timeout(TIMEOUT, writing)
                .await
                .expect("the stalled write was not given up on");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        });

        let end = peer.read_to_end(&mut Vec::new()).map_err(|e| e.kind());

        assert_eq!(end.err(), Some(io::ErrorKind::ConnectionReset));
    }

    #[test]
    fn a_connection_given_up_on_while_writing_is_not_waited_for_again() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = connect(listener.local_addr().unwrap());
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();

        new_runtime().unwrap().block_on(async {
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            let mut guarded = GuardedStream::new(stream, SHORT);
            let writing = async {
                loop {
                    if let Err(e) = fill(&mut guarded).await {
                        break e;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            };
            let error = tokio::time::timeout(TIMEOUT, writing)
                .await
                .expect("the stalled write was not given up on");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            // Far longer than the test waits.
            guarded.timeout = TIMEOUT * 10;
            let (_running, mut shutdown) = watch::channel(false);

            let delivery = deliver(guarded, &mut shutdown);
            let delivered = tokio::time::timeout(TIMEOUT, delivery).await;

            assert!(delivered.is_ok(), "waited a second time");
        });
    }

    #[test]
    fn a_response_is_delivered_once_only_the_fin_is_left_or_the_connection_is_gone() {
        const FIN_WAIT1: u8 = 4;
        const LAST_ACK: u8 = 9;

        assert!(is_delivered(0, FIN_WAIT1));
        assert!(is_delivered(1, FIN_WAIT1));
        assert!(is_delivered(1, LAST_ACK));
        assert!(!is_delivered(2, FIN_WAIT1));
        assert!(!is_delivered(2, LAST_ACK));
        assert!(is_delivered(MIB, TCP_STATE_CLOSE));
    }

    #[test]
    fn the_pause_between_looks_doubles_up_to_the_longest_one() {
        let millis = Duration::from_millis;

        assert_eq!(next_pause(millis(1)), millis(2));
        assert_eq!(next_pause(millis(64)), millis(100));
        assert_eq!(next_pause(millis(100)), millis(100));
    }

    /// Closing a socket with unread input resets the connection, unless the
    /// sending side was shut down first.
    #[test]
    fn unread_input_does_not_turn_the_end_of_a_response_into_a_reset() {
        let server = start_echo(Limits::PRODUCTION);
        let mut request = post_head(&format!("Content-Length: {}\r\n", MIB + 1));
        request.resize(request.len() + 200_000, b'x');
        let mut client = connect(server.addr);
        // The server may answer and close before it has all been taken.
        let _ = client.write_all(&request);

        assert!(read_to_close(&client).starts_with("HTTP/1.1 413 Payload Too Large\r\n"));
    }

    #[test]
    fn the_reason_a_body_is_unreadable_includes_its_cause() {
        let server = start_echo(Limits::PRODUCTION);
        let client = send(
            server.addr,
            &[post_head("Content-Length: 10\r\n"), b"abc".to_vec()].concat(),
        );
        client.shutdown(Shutdown::Write).unwrap();

        let response = read_to_close(&client);

        assert!(
            response.contains("end of file before message length reached"),
            "{response}"
        );
    }

    #[test]
    fn one_read_takes_no_more_than_the_cap_and_loses_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect(listener.local_addr().unwrap());
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        let sent: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
        // Queued in full, and then the end of the stream.
        peer.write_all(&sent).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();

        new_runtime().unwrap().block_on(async {
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            let mut guarded = GuardedStream::new(stream, TIMEOUT);
            let mut received = Vec::new();
            // Room for far more than the cap, and for less.
            for space in [sent.len(), 100].into_iter().cycle() {
                let mut chunk = vec![0; space];
                let mut buf = ReadBuf::new(&mut chunk);
                let read = |cx: &mut Context<'_>| Pin::new(&mut guarded).poll_read(cx, &mut buf);
                std::future::poll_fn(read).await.unwrap();
                if buf.filled().is_empty() {
                    break;
                }
                // A literal, so that raising [`READ_CAP`] does not pass unnoticed.
                assert!(buf.filled().len() <= 4096, "{}", buf.filled().len());
                received.extend_from_slice(buf.filled());
            }
            assert!(received == sent, "lost or reordered");
        });
    }

    #[test]
    fn a_file_read_that_hangs_does_not_stall_other_downloads() {
        let (server, calls) = start(Limits::PRODUCTION);
        let stuck = send(server.addr, GET.as_bytes());
        let (file, mut writer) = stuck_file("fifo-beside");
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        assert!(call.reply.send(file_reply(file, 10)).is_ok());
        assert_eq!(status(&stuck), "HTTP/1.1 200 OK");

        let mut other = send(server.addr, GET.as_bytes());
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        let file = temp_file("beside", b"0123456789");
        assert!(call.reply.send(file_reply(file, 10)).is_ok());
        assert_eq!(status(&other), "HTTP/1.1 200 OK");
        let mut body = [0; 10];
        let received = other.read_exact(&mut body);
        // Releases the blocked thread either way.
        writer.write_all(b"0123456789").unwrap();

        received.expect("the other download waited for the stuck one");
        assert_eq!(&body, b"0123456789");
    }

    const CLOSING_GET: &str = "GET /a HTTP/1.1\r\nHost: pktflow\r\nConnection: close\r\n\r\n";

    /// A client whose receive buffer is far smaller than a response of
    /// [`UNREAD_LEN`], so that most of one stays with the server until it is
    /// read.
    fn connect_with_small_buffer(addr: SocketAddr) -> TcpStream {
        let stream = new_runtime().unwrap().block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            // Only takes effect fully when set before connecting.
            socket.set_recv_buffer_size(4096).unwrap();
            socket.connect(addr).await.unwrap().into_std().unwrap()
        });
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        stream
    }

    /// A client that has sent `request` and been answered with [`UNREAD_LEN`]
    /// bytes, none of which it has read yet. The server can write all of them at
    /// once (see [`start`]), so that no write is left pending.
    fn leave_response_unread(
        server: &TestServer,
        calls: &mpsc::Receiver<Call>,
        request: &str,
    ) -> TcpStream {
        leave_response_unread_after(server, calls, request, |_| {})
    }

    /// [`leave_response_unread`], with `before_answer` run on the client while
    /// the request is being handled.
    fn leave_response_unread_after(
        server: &TestServer,
        calls: &mpsc::Receiver<Call>,
        request: &str,
        before_answer: impl FnOnce(&TcpStream),
    ) -> TcpStream {
        let mut client = connect_with_small_buffer(server.addr);
        client.write_all(request.as_bytes()).unwrap();
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        before_answer(&client);
        assert!(call.reply.send(text(vec![b'x'; UNREAD_LEN])).is_ok());
        client
    }

    /// A further client, which is not served for now.
    fn assert_next_waits(server: &TestServer, calls: &mpsc::Receiver<Call>) -> TcpStream {
        let next = send(server.addr, GET.as_bytes());
        assert!(calls.recv_timeout(QUIET).is_err(), "served above the limit");
        next
    }

    fn assert_served(calls: &mpsc::Receiver<Call>, client: &TcpStream) {
        let call = calls.recv_timeout(TIMEOUT).expect("the slot was not freed");
        assert!(call.reply.send(text("")).is_ok());
        assert_eq!(status(client), "HTTP/1.1 200 OK");
    }

    #[test]
    fn a_connection_keeps_its_slot_until_the_response_is_delivered() {
        let (server, calls) = start(Limits {
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread(&server, &calls, CLOSING_GET);
        let next = assert_next_waits(&server, &calls);

        let response = read_to_close(&client);

        assert!(response.ends_with(&format!("\r\n\r\n{}", "x".repeat(UNREAD_LEN))));
        assert_served(&calls, &next);
    }

    /// Whether a new connection gets its request answered, rather than being
    /// closed.
    fn is_answered(addr: SocketAddr) -> bool {
        let mut client = connect(addr);
        // Fails if the connection has been closed already.
        let _ = client.write_all(GET.as_bytes());
        let mut start = [0; 15];
        client.read_exact(&mut start).is_ok() && &start == b"HTTP/1.1 200 OK"
    }

    /// Waits for a client at its limit to be served again.
    fn assert_answered_again(addr: SocketAddr) {
        let deadline = Instant::now() + TIMEOUT;
        while !is_answered(addr) {
            assert!(Instant::now() < deadline, "the place was not given back");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_connection_counts_for_its_client_until_the_response_is_delivered() {
        let (server, calls) = start(Limits {
            max_connections_per_client: 1,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread(&server, &calls, CLOSING_GET);
        thread::spawn(move || {
            for call in calls {
                let _ = call.reply.send(text(""));
            }
        });
        // Time for the server to finish writing and to wait for the delivery.
        thread::sleep(QUIET);
        assert_eq!(read_to_close(&connect(server.addr)), "");

        let response = read_to_close(&client);

        assert!(response.ends_with(&format!("\r\n\r\n{}", "x".repeat(UNREAD_LEN))));
        // The server notices the delivery a little later than the client.
        assert_answered_again(server.addr);
    }

    /// With `half_close(true)`, hyper reads nothing while a request is handled,
    /// so the server does not see the reset before the call is answered. This
    /// fails if it comes to see it and gives the place back with the connection.
    #[test]
    fn a_reset_connection_counts_for_its_client_until_its_handler_ends() {
        let (server, calls) = start(Limits {
            max_connections_per_client: 1,
            ..Limits::PRODUCTION
        });
        let client = send(server.addr, GET.as_bytes());
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        reset(client);
        // Time for the reset to arrive.
        thread::sleep(QUIET);
        assert_eq!(read_to_close(&connect(server.addr)), "");

        assert!(call.reply.send(text("")).is_ok());
        thread::spawn(move || {
            for call in calls {
                let _ = call.reply.send(text(""));
            }
        });

        assert_answered_again(server.addr);
    }

    /// The connection was given up on: a reset, with the response incomplete.
    fn assert_reset(mut client: &TcpStream) {
        let mut received = Vec::new();
        let end = client.read_to_end(&mut received).map_err(|e| e.kind());

        assert_eq!(end.err(), Some(io::ErrorKind::ConnectionReset));
        assert!(received.len() < UNREAD_LEN, "{}", received.len());
    }

    #[test]
    fn a_response_left_unread_is_discarded_after_the_stall_timeout() {
        let stall = Duration::from_secs(2);
        let (server, calls) = start(Limits {
            write_stall_timeout: stall,
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let stalled_since = Instant::now();
        let client = leave_response_unread(&server, &calls, CLOSING_GET);
        let next = send(server.addr, GET.as_bytes());

        assert_served(&calls, &next);

        assert_given_up_on_in_time(stalled_since, Instant::now(), stall);
        assert_reset(&client);
    }

    /// The server has the client's FIN by the time it sends its own, so its
    /// socket goes through other states than when the client only closes later.
    fn half_close(client: &TcpStream) {
        client.shutdown(Shutdown::Write).unwrap();
    }

    #[test]
    fn a_half_closed_client_keeps_its_slot_until_the_response_is_delivered() {
        let (server, calls) = start(Limits {
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread_after(&server, &calls, CLOSING_GET, half_close);
        let next = assert_next_waits(&server, &calls);

        let response = read_to_close(&client);

        assert!(response.ends_with(&format!("\r\n\r\n{}", "x".repeat(UNREAD_LEN))));
        assert_served(&calls, &next);
    }

    #[test]
    fn a_response_left_unread_by_a_half_closed_client_is_discarded() {
        let (server, calls) = start(Limits {
            write_stall_timeout: SHORT,
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread_after(&server, &calls, CLOSING_GET, half_close);
        let next = send(server.addr, GET.as_bytes());

        assert_served(&calls, &next);

        assert_reset(&client);
    }

    #[test]
    fn a_slowly_delivered_response_is_not_discarded() {
        // Long enough that a delayed test thread is not mistaken for a stalled
        // client.
        let stall = Duration::from_secs(1);
        let (server, calls) = start(Limits {
            write_stall_timeout: stall,
            ..Limits::PRODUCTION
        });
        let mut client = leave_response_unread(&server, &calls, CLOSING_GET);
        let started_at = Instant::now();
        assert_eq!(status(&client), "HTTP/1.1 200 OK");

        // Each step is large enough for the send queue to shrink, and all of
        // them together take twice the timeout.
        let mut chunk = vec![0; UNREAD_LEN / 16];
        for _ in 0..16 {
            thread::sleep(stall / 8);
            client.read_exact(&mut chunk).expect("cut off");
        }

        assert!(started_at.elapsed() > stall);
    }

    #[test]
    fn a_response_left_unread_for_less_than_the_stall_timeout_is_delivered() {
        // A quarter of it is left for a delayed test thread.
        let stall = Duration::from_secs(2);
        let (server, calls) = start(Limits {
            write_stall_timeout: stall,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread(&server, &calls, CLOSING_GET);

        thread::sleep(stall * 3 / 4);
        let response = read_to_close(&client);

        assert!(response.ends_with(&format!("\r\n\r\n{}", "x".repeat(UNREAD_LEN))));
    }

    /// The kernel goes on reporting a send queue for a connection that the
    /// peer has reset.
    #[test]
    fn a_reset_by_the_client_frees_the_slot_of_an_unread_response() {
        // The stall timeout is far longer than the test waits for anything.
        let (server, calls) = start(Limits {
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread(&server, &calls, CLOSING_GET);
        let next = assert_next_waits(&server, &calls);

        reset(client);

        assert_served(&calls, &next);
    }

    /// hyper gives up on a kept-alive connection without shutting it down.
    #[test]
    fn an_unread_response_counts_after_the_header_timeout() {
        // Long enough to cover a delayed test thread sending the request.
        let header_timeout = Duration::from_secs(1);
        let (server, calls) = start(Limits {
            header_timeout,
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread(&server, &calls, GET);
        let next = send(server.addr, GET.as_bytes());
        assert!(
            calls.recv_timeout(header_timeout + QUIET).is_err(),
            "served above the limit"
        );

        let response = read_to_close(&client);

        assert!(response.ends_with(&format!("\r\n\r\n{}", "x".repeat(UNREAD_LEN))));
        assert_served(&calls, &next);
    }

    /// hyper gives up on a kept-alive connection without shutting it down, and
    /// closing a socket with unread input then sends a reset and no end of the
    /// stream.
    #[test]
    fn input_after_the_header_timeout_does_not_turn_the_end_of_a_response_into_a_reset() {
        // Long enough to cover a delayed test thread sending the request.
        let header_timeout = Duration::from_secs(1);
        let (server, calls) = start(Limits {
            header_timeout,
            ..Limits::PRODUCTION
        });
        let mut client = leave_response_unread(&server, &calls, GET);
        // hyper no longer reads by then, so this stays unread.
        thread::sleep(header_timeout + QUIET);
        client.write_all(b"G").unwrap();

        let response = read_to_close(&client);

        assert!(response.ends_with(&format!("\r\n\r\n{}", "x".repeat(UNREAD_LEN))));
    }

    #[test]
    fn an_unread_response_is_discarded_after_the_header_timeout_and_the_stall() {
        // Long enough to cover a delayed test thread sending the request.
        let header_timeout = Duration::from_secs(1);
        let stall = Duration::from_secs(2);
        let (server, calls) = start(Limits {
            header_timeout,
            write_stall_timeout: stall,
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let started_at = Instant::now();
        let client = leave_response_unread(&server, &calls, GET);
        let next = send(server.addr, GET.as_bytes());

        assert_served(&calls, &next);

        // The stall is timed from when hyper gives up on the connection.
        assert_given_up_on_in_time(started_at + header_timeout, Instant::now(), stall);
        assert_reset(&client);
    }

    #[test]
    fn stopping_leaves_an_unread_response_to_the_kernel() {
        // Far longer than stopping takes even on an overloaded machine.
        let shutdown_grace = Duration::from_secs(10);
        let (server, calls) = start(Limits {
            shutdown_grace,
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread(&server, &calls, CLOSING_GET);
        // So that the response is being waited for when stop is signaled.
        let _next = assert_next_waits(&server, &calls);

        let stopped_at = Instant::now();
        server.stop.signal();
        server.ended.recv_timeout(TIMEOUT).unwrap();

        assert!(stopped_at.elapsed() < shutdown_grace / 2);
        let response = read_to_close(&client);
        assert!(response.ends_with(&format!("\r\n\r\n{}", "x".repeat(UNREAD_LEN))));
    }

    #[test]
    fn discarding_input_ends_at_the_limit_or_when_there_is_none_for_now() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect(listener.local_addr().unwrap());
        let (mut stream, _) = listener.accept().unwrap();
        peer.write_all(b"0123456789").unwrap();
        // Until all of it has arrived.
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        while stream.peek(&mut [0; 10]).unwrap() < 10 {}
        stream.set_nonblocking(true).unwrap();

        discard_input(&stream, 4).unwrap();
        let mut next = [0];
        stream.read_exact(&mut next).unwrap();
        assert_eq!(&next, b"4");

        discard_input(&stream, 100).unwrap();
        let left = stream.read(&mut next).map_err(|e| e.kind());
        assert_eq!(left, Err(io::ErrorKind::WouldBlock));
    }

    #[test]
    fn discarding_input_reports_a_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = connect(listener.local_addr().unwrap());
        let (stream, _) = listener.accept().unwrap();
        reset(peer);

        let discarded = discard_input(&stream, 100).map_err(|e| e.kind());

        assert_eq!(discarded, Err(io::ErrorKind::ConnectionReset));
    }

    /// Closing a socket with unread input resets the connection, which
    /// discards what the kernel has not sent yet.
    #[test]
    fn stopping_leaves_an_unread_response_to_the_kernel_despite_unread_input() {
        // More than one read takes, but little enough for all of it to have
        // arrived when the server stops.
        let pipelined = |mut client: &TcpStream| client.write_all(&[b'x'; 32 * 1024]).unwrap();
        let (server, calls) = start(Limits {
            max_connections: 1,
            ..Limits::PRODUCTION
        });
        let client = leave_response_unread_after(&server, &calls, CLOSING_GET, pipelined);
        // So that the response is being waited for when stop is signaled.
        let _next = assert_next_waits(&server, &calls);

        server.stop.signal();
        server.ended.recv_timeout(TIMEOUT).unwrap();

        let response = read_to_close(&client);
        assert!(response.ends_with(&format!("\r\n\r\n{}", "x".repeat(UNREAD_LEN))));
    }

    #[test]
    fn a_client_that_closed_its_sending_side_still_gets_the_answer() {
        let (server, calls) = start(Limits::PRODUCTION);
        let client = send(server.addr, GET.as_bytes());
        let call = calls.recv_timeout(TIMEOUT).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        // Lets the server see the end of the stream while the request is
        // being handled.
        thread::sleep(Duration::from_millis(100));

        assert!(
            call.reply.send(text("done")).is_ok(),
            "handling was aborted"
        );

        assert!(read_to_close(&client).ends_with("\r\n\r\ndone"));
    }
}
