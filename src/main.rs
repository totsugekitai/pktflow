use std::{
    env,
    ffi::OsString,
    mem,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::{Path, PathBuf},
    process::exit,
    sync::{Arc, RwLock},
};

use anyhow::{Context as _, Result, ensure};
use tracing::{error, info, warn};

use crate::{
    backend::{
        Backend, CaptureSettings, Port, Worker,
        dpdk::{DpdkBackend, tsc::Tsc},
    },
    capture_format::CaptureFormat,
    config::Config,
    log::LogShutdown,
    proto::filter::FrameFilter,
    worker::{
        StopFlag,
        log::LogWorker,
        pcap::PcapWorker,
        rx::RxWorker,
        rx_flows::RxFlows,
        stats::PortCounters,
        tx::{PatternQueue, TxCount, TxPattern, TxWorker},
    },
};

mod backend;
mod capture_file;
mod capture_format;
mod config;
mod daemon;
mod log;
mod proto;
mod signal;
mod worker;

#[derive(Debug, PartialEq)]
struct CommandLine {
    daemon_mode: bool,
    config_path: PathBuf,
}

impl CommandLine {
    /// `pktflow <config>` runs the one-shot mode; `pktflow daemon <config>`
    /// starts idle and is driven through the REST API. Returns `None` if the
    /// config file is missing. The first of `args` is the program name.
    fn parse(args: impl IntoIterator<Item = OsString>) -> Option<Self> {
        let mut args = args.into_iter().skip(1);
        let first = args.next()?;
        let daemon_mode = first == "daemon";
        let config_path = if daemon_mode { args.next()? } else { first };
        Some(Self {
            daemon_mode,
            config_path: config_path.into(),
        })
    }
}

fn main() -> Result<()> {
    // Not `args()`, which panics on an argument that is not valid UTF-8.
    let Some(CommandLine {
        daemon_mode,
        config_path,
    }) = CommandLine::parse(env::args_os())
    else {
        eprintln!("Usage: pktflow [daemon] <config.toml>");
        exit(1);
    };
    let config = Config::parse(&config_path)?;

    // The TSC timer used by the logger requires an initialized EAL.
    let builder = DpdkBackend::builder(&config.eal_args, &config.lcores)?;

    // Records are only formatted and queued on the emitting cores; a
    // dedicated worker spawned below drains them onto stdout.
    let (log_rx, log_shutdown) = log::init_forwarding(Tsc::new());

    // A shutdown signal must request a graceful stop: the Rx worker polls
    // until the flag is set, and the default handlers would kill the process
    // without releasing DPDK resources.
    signal::install_shutdown_handlers()?;

    // The daemon does nothing at startup: its ports come from the API.
    let port_configs = if daemon_mode {
        &[]
    } else {
        config.port_configs.as_slice()
    };
    // No lcore is running yet, so an early return here cannot leave
    // rte_eal_cleanup() waiting on a worker (the hazard noted below).
    let mut backend = builder.build(port_configs)?;
    info!("Init backend.");
    let log_handle = backend.spawn(LogWorker::new(log_rx, log_shutdown.clone()))?;

    run_until_shutdown(backend, log_handle, log_shutdown, |backend| {
        if daemon_mode {
            daemon::run(backend, &config)
        } else {
            run(backend, &config)
        }
    })
}

/// Runs the selected mode, then stops the log worker and drops the backend.
/// A panic in the mode is passed on after the log worker has stopped, but
/// without dropping the backend.
fn run_until_shutdown<B: Backend>(
    mut backend: B,
    log_handle: B::Handle,
    log_shutdown: LogShutdown,
    mode: impl FnOnce(&mut B) -> Result<()>,
) -> Result<()> {
    // Neither an error nor a panic may leave before the shutdown sequence
    // below: dropping the backend while the log worker still occupies its
    // lcore leaves rte_eal_cleanup() spinning forever (and the error never
    // shown). Nothing the mode has touched is used after a panic, except to
    // wait for the log worker.
    let result = catch_unwind(AssertUnwindSafe(|| mode(&mut backend)));
    match &result {
        Ok(Ok(())) => info!("Exit."),
        Ok(Err(e)) => error!("Fatal: {e:#}"),
        // The panic hook has already printed the message to stderr.
        Err(_) => error!("Fatal: the main thread panicked."),
    }

    // The log worker drains queued records (including the one above)
    // before it stops, so signal only after the last log statement.
    log_shutdown.signal();
    backend.wait(log_handle);

    result.unwrap_or_else(|panic| {
        // The handles of the workers that the mode had started are lost, so
        // they cannot be waited for and may still be running. The end of the
        // process stops them.
        mem::forget(backend);
        resume_unwind(panic)
    })
}

fn run(backend: &mut DpdkBackend, config: &Config) -> Result<()> {
    ensure!(
        config.port_configs.len() >= 2,
        "one-shot mode requires two [[dpdk.ports]] entries (tx and rx)"
    );
    let tx_port = backend.port(config.port_configs[0].pci().as_str()).unwrap();
    let rx_port = backend.port(config.port_configs[1].pci().as_str()).unwrap();

    info!("Init Tx/Rx port.");
    tx_port.write().unwrap().start()?;
    rx_port.write().unwrap().start()?;

    tx_port.read().unwrap().wait_linkup()?;
    rx_port.read().unwrap().wait_linkup()?;

    info!("All interface are linkup.");
    // The capture must be attached before the Rx worker starts
    // polling so that no received frame is missed.
    let capture = match &config.capture_file {
        Some(path) => {
            let file = capture_file::open(Path::new(path))?;
            let session = backend.setup_capture(
                config.port_configs[1].pci().as_str(),
                file,
                CaptureSettings {
                    format: CaptureFormat::Pcapng,
                    filter: FrameFilter::default(),
                },
            )?;
            info!("Capture to {path}.");
            Some(PcapWorker::new(session))
        }
        None => None,
    };
    let tx_counters = Arc::new(PortCounters::new());
    let rx_counters = Arc::new(PortCounters::new());
    let tx_patterns = config
        .tx_streams
        .iter()
        .map(|s| TxPattern::single(s.build_frame(), TxCount::Fixed(s.count), s.rate))
        .collect();
    run_workers(
        backend,
        capture,
        |stop| {
            // One-shot mode never changes the queue.
            TxWorker::new(
                tx_port.clone(),
                PatternQueue::new(tx_patterns),
                stop,
                tx_counters.clone(),
            )
        },
        |stop| {
            // One-shot mode counts received frames per port only.
            RxWorker::new(
                rx_port.clone(),
                stop,
                rx_counters.clone(),
                RxFlows::default(),
            )
        },
        || rx_port.write().unwrap().disable_capture(),
    )?;
    let tx = tx_counters.snapshot();
    let rx = rx_counters.snapshot();
    info!(
        "Stats: tx {} frames ({} bytes), rx {} frames ({} bytes).",
        tx.tx_frames, tx.tx_bytes, rx.rx_frames, rx.rx_bytes
    );
    log_hw_stats("tx", &tx_port);
    log_hw_stats("rx", &rx_port);
    info!("All workers are completed!");
    Ok(())
}

/// Runs the one-shot workers until all of them have finished. If one fails
/// to start, those already running are stopped and waited for before the
/// error is returned: an lcore still occupied when the backend is dropped
/// leaves rte_eal_cleanup() spinning forever.
fn run_workers<B: Backend, T: Worker + 'static, R: Worker + 'static>(
    backend: &mut B,
    capture: Option<impl Worker + 'static>,
    tx: impl FnOnce(StopFlag) -> T,
    rx: impl FnOnce(StopFlag) -> R,
    detach_capture: impl FnOnce(),
) -> Result<()> {
    // Tx and Rx share one flag. It is signaled only when a worker fails to
    // start; otherwise they run until they finish or a shutdown signal arrives.
    let stop = StopFlag::new();
    let tx = tx(stop.clone());
    let rx = rx(stop.clone());
    let mut handles = WorkerHandles::default();
    let started = start_workers(backend, capture, tx, rx, &mut handles);
    match &started {
        Ok(()) => info!("Launched."),
        // Tx and Rx would otherwise keep running until a shutdown signal.
        Err(_) => stop.signal(),
    }

    if let Some(tx) = handles.tx {
        backend.wait(tx);
    }
    if let Some(rx) = handles.rx {
        backend.wait(rx);
    }
    // Detaching the capture drops the sender side, letting the pcap worker
    // drain the queue and finish the file. It comes after Rx has finished so
    // that no received frame is lost.
    detach_capture();
    if let Some(capture) = handles.capture {
        backend.wait(capture);
    }
    started
}

/// Workers that have been started, and so must be waited for.
struct WorkerHandles<H> {
    capture: Option<H>,
    tx: Option<H>,
    rx: Option<H>,
}

impl<H> Default for WorkerHandles<H> {
    fn default() -> Self {
        Self {
            capture: None,
            tx: None,
            rx: None,
        }
    }
}

/// Starts the workers in order up to the first one that fails to start,
/// recording in `handles` those that are running.
fn start_workers<B: Backend>(
    backend: &mut B,
    capture: Option<impl Worker + 'static>,
    tx: impl Worker + 'static,
    rx: impl Worker + 'static,
    handles: &mut WorkerHandles<B::Handle>,
) -> Result<()> {
    handles.capture = capture
        .map(|w| backend.spawn(w))
        .transpose()
        .context("failed to start the capture worker")?;
    handles.tx = Some(backend.spawn(tx).context("failed to start the Tx worker")?);
    handles.rx = Some(backend.spawn(rx).context("failed to start the Rx worker")?);
    Ok(())
}

fn log_hw_stats<P: Port>(label: &str, port: &Arc<RwLock<P>>) {
    match port.read().unwrap().stats() {
        Ok(s) => info!(
            "HW stats ({label}): rx {} pkts / {} bytes (missed {}, errors {}, nombuf {}), \
             tx {} pkts / {} bytes (errors {}).",
            s.rx_packets,
            s.rx_bytes,
            s.rx_missed,
            s.rx_errors,
            s.rx_nombuf,
            s.tx_packets,
            s.tx_bytes,
            s.tx_errors
        ),
        Err(e) => warn!("Failed to read {label} port stats: {e:#}"),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::OsStr,
        os::unix::ffi::OsStrExt,
        sync::{
            Mutex,
            mpsc::{Receiver, RecvTimeoutError, Sender, channel},
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };

    use anyhow::bail;

    use super::*;
    use crate::backend::PortStats;

    fn command_line_of(args: &[&[u8]]) -> Option<CommandLine> {
        CommandLine::parse(args.iter().map(|arg| OsStr::from_bytes(arg).to_owned()))
    }

    #[test]
    fn a_command_line_selects_the_mode_and_the_config_file() {
        for (args, daemon_mode, config_path) in [
            (
                &[b"pktflow".as_slice(), b"a.toml"] as &[&[u8]],
                false,
                "a.toml",
            ),
            (&[b"pktflow", b"daemon", b"a.toml"], true, "a.toml"),
            (&[b"pktflow", b"daemon", b"daemon"], true, "daemon"),
        ] {
            let expected = CommandLine {
                daemon_mode,
                config_path: config_path.into(),
            };
            assert_eq!(command_line_of(args), Some(expected), "{args:?}");
        }
    }

    #[test]
    fn a_command_line_without_a_config_file_is_rejected() {
        assert_eq!(command_line_of(&[]), None);
        assert_eq!(command_line_of(&[b"pktflow"]), None);
        assert_eq!(command_line_of(&[b"pktflow", b"daemon"]), None);
    }

    #[test]
    fn a_config_path_that_is_not_utf8_is_kept_as_it_is() {
        let path = b"/x\xff.toml".as_slice();
        for (args, daemon_mode) in [
            (&[b"pktflow".as_slice(), path] as &[&[u8]], false),
            (&[b"pktflow", b"daemon", path], true),
        ] {
            let command_line = command_line_of(args).unwrap();

            assert_eq!(command_line.daemon_mode, daemon_mode);
            assert_eq!(command_line.config_path.as_os_str().as_bytes(), path);
        }
    }

    /// How long a stub waits for what should end it before giving up, so
    /// that broken code fails an assertion instead of hanging the tests.
    const STUB_TIMEOUT: Duration = Duration::from_secs(5);

    /// What the code under test did, in order.
    type Calls = Arc<Mutex<Vec<String>>>;

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Exit {
        Stopped,
        Completed,
        Detached,
        TimedOut,
    }

    /// How a worker ended, or `None` if it has not (or never started).
    #[derive(Clone, Default)]
    struct Outcome(Arc<Mutex<Option<Exit>>>);

    impl Outcome {
        fn get(&self) -> Option<Exit> {
            *self.0.lock().unwrap()
        }
    }

    enum Behavior {
        /// Runs until the closure returns true.
        UntilStopped(Box<dyn Fn() -> bool + Send>),
        UntilDetached(Receiver<()>),
        /// Finishes by itself, like Tx streams that have sent their count.
        Completes,
    }

    struct Stub {
        behavior: Behavior,
        outcome: Outcome,
    }

    impl Worker for Stub {
        fn run(&self) {
            let exit = match &self.behavior {
                Behavior::UntilStopped(stopped) => {
                    let deadline = Instant::now() + STUB_TIMEOUT;
                    loop {
                        if stopped() {
                            break Exit::Stopped;
                        }
                        if Instant::now() >= deadline {
                            break Exit::TimedOut;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                }
                Behavior::UntilDetached(packets) => match packets.recv_timeout(STUB_TIMEOUT) {
                    Err(RecvTimeoutError::Disconnected) => Exit::Detached,
                    _ => Exit::TimedOut,
                },
                Behavior::Completes => {
                    // Long enough that returning without waiting would show.
                    thread::sleep(Duration::from_millis(20));
                    Exit::Completed
                }
            };
            *self.outcome.0.lock().unwrap() = Some(exit);
        }
    }

    /// A Tx or Rx stub that runs until the flag it is built with is signaled.
    fn stoppable() -> (impl FnOnce(StopFlag) -> Stub, Outcome) {
        let outcome = Outcome::default();
        let shared = outcome.clone();
        let build = move |stop: StopFlag| Stub {
            behavior: Behavior::UntilStopped(Box::new(move || stop.is_signaled())),
            outcome: shared,
        };
        (build, outcome)
    }

    fn stub(behavior: Behavior) -> (Stub, Outcome) {
        let outcome = Outcome::default();
        let worker = Stub {
            behavior,
            outcome: outcome.clone(),
        };
        (worker, outcome)
    }

    struct FakePort;

    impl Port for FakePort {
        fn start(&mut self) -> Result<()> {
            unimplemented!()
        }
        fn wait_linkup(&self) -> Result<()> {
            unimplemented!()
        }
        fn link_up(&self) -> Result<bool> {
            unimplemented!()
        }
        fn link_speed(&self) -> Result<Option<u32>> {
            unimplemented!()
        }
        fn set_link(&mut self, _up: bool) -> Result<()> {
            unimplemented!()
        }
        fn send_frames(&mut self, _frames: &[&[u8]]) -> Result<usize> {
            unimplemented!()
        }
        fn recv_frames(&mut self, _on_frame: &mut dyn FnMut(&[u8])) -> Result<usize> {
            unimplemented!()
        }
        fn stats(&self) -> Result<PortStats> {
            unimplemented!()
        }
    }

    /// Runs workers on OS threads, at most `slots` of them. A handle is the
    /// position of the worker among those started.
    struct FakeBackend {
        slots: usize,
        /// The one call to `spawn`, counted from 0, that fails although a
        /// slot is free.
        failing_spawn: Option<usize>,
        spawns: usize,
        threads: Mutex<Vec<Option<JoinHandle<()>>>>,
        calls: Calls,
    }

    impl FakeBackend {
        fn new(slots: usize, calls: &Calls) -> Self {
            Self {
                slots,
                failing_spawn: None,
                spawns: 0,
                threads: Mutex::default(),
                calls: calls.clone(),
            }
        }
    }

    impl FakeBackend {
        fn failing_only(spawn: usize, calls: &Calls) -> Self {
            let mut backend = Self::new(3, calls);
            backend.failing_spawn = Some(spawn);
            backend
        }
    }

    impl Backend for FakeBackend {
        type Port = FakePort;
        type Handle = usize;

        fn port(&self, _name: &str) -> Option<Arc<RwLock<Self::Port>>> {
            unimplemented!()
        }

        fn spawn<W: Worker + 'static>(&mut self, worker: W) -> Result<Self::Handle> {
            let spawn = self.spawns;
            self.spawns += 1;
            let threads = self.threads.get_mut().unwrap();
            if threads.len() == self.slots || self.failing_spawn == Some(spawn) {
                bail!("No available lcore");
            }
            let handle = threads.len();
            self.calls.lock().unwrap().push(format!("spawn {handle}"));
            threads.push(Some(thread::spawn(move || worker.run())));
            Ok(handle)
        }

        fn wait(&self, handle: Self::Handle) {
            let thread = self.threads.lock().unwrap()[handle]
                .take()
                .expect("worker waited for twice");
            thread.join().unwrap();
            self.calls.lock().unwrap().push(format!("wait {handle}"));
        }
    }

    impl Drop for FakeBackend {
        fn drop(&mut self) {
            self.calls.lock().unwrap().push("drop backend".to_string());
        }
    }

    /// Stands for `disable_capture`: drops the sender of the capture queue.
    fn detach(sender: Sender<()>, calls: &Calls) -> impl FnOnce() {
        let calls = calls.clone();
        move || {
            drop(sender);
            calls.lock().unwrap().push("detach".to_string());
        }
    }

    fn recorded(calls: &Calls) -> Vec<String> {
        calls.lock().unwrap().clone()
    }

    #[test]
    fn a_failed_rx_start_stops_and_waits_for_the_tx_worker() {
        let calls = Calls::default();
        let mut backend = FakeBackend::new(1, &calls);
        let (tx, tx_outcome) = stoppable();
        let (rx, rx_outcome) = stoppable();
        let (sender, _) = channel();

        let result = run_workers(&mut backend, None::<Stub>, tx, rx, detach(sender, &calls));

        assert_eq!(
            format!("{:#}", result.unwrap_err()),
            "failed to start the Rx worker: No available lcore"
        );
        assert_eq!(recorded(&calls), ["spawn 0", "wait 0", "detach"]);
        assert_eq!(tx_outcome.get(), Some(Exit::Stopped));
        assert_eq!(rx_outcome.get(), None);
    }

    #[test]
    fn a_failed_rx_start_also_detaches_and_waits_for_the_capture_worker() {
        let calls = Calls::default();
        let mut backend = FakeBackend::new(2, &calls);
        let (sender, packets) = channel();
        let (capture, capture_outcome) = stub(Behavior::UntilDetached(packets));
        let (tx, tx_outcome) = stoppable();
        let (rx, rx_outcome) = stoppable();

        let result = run_workers(&mut backend, Some(capture), tx, rx, detach(sender, &calls));

        assert_eq!(
            format!("{:#}", result.unwrap_err()),
            "failed to start the Rx worker: No available lcore"
        );
        // Worker 0 is the capture worker and worker 1 the Tx worker.
        assert_eq!(
            recorded(&calls),
            ["spawn 0", "spawn 1", "wait 1", "detach", "wait 0"]
        );
        assert_eq!(tx_outcome.get(), Some(Exit::Stopped));
        assert_eq!(rx_outcome.get(), None);
        assert_eq!(capture_outcome.get(), Some(Exit::Detached));
    }

    #[test]
    fn a_failed_tx_start_skips_rx_and_detaches_and_waits_for_the_capture_worker() {
        let calls = Calls::default();
        let mut backend = FakeBackend::new(1, &calls);
        let (sender, packets) = channel();
        let (capture, capture_outcome) = stub(Behavior::UntilDetached(packets));
        let (tx, tx_outcome) = stoppable();
        let (rx, rx_outcome) = stoppable();

        let result = run_workers(&mut backend, Some(capture), tx, rx, detach(sender, &calls));

        assert_eq!(
            format!("{:#}", result.unwrap_err()),
            "failed to start the Tx worker: No available lcore"
        );
        assert_eq!(recorded(&calls), ["spawn 0", "detach", "wait 0"]);
        assert_eq!(tx_outcome.get(), None);
        assert_eq!(rx_outcome.get(), None);
        assert_eq!(capture_outcome.get(), Some(Exit::Detached));
    }

    #[test]
    fn nothing_is_started_when_the_first_worker_fails_to_start() {
        for with_capture in [false, true] {
            let calls = Calls::default();
            let mut backend = FakeBackend::new(0, &calls);
            let (sender, packets) = channel();
            let (capture, capture_outcome) = stub(Behavior::UntilDetached(packets));
            let (tx, tx_outcome) = stoppable();
            let (rx, rx_outcome) = stoppable();

            let result = run_workers(
                &mut backend,
                with_capture.then_some(capture),
                tx,
                rx,
                detach(sender, &calls),
            );

            // The first worker to be started is the one named.
            let first = if with_capture { "capture" } else { "Tx" };
            assert_eq!(
                format!("{:#}", result.unwrap_err()),
                format!("failed to start the {first} worker: No available lcore")
            );
            // Detaching without a capture does nothing on a real port.
            assert_eq!(recorded(&calls), ["detach"]);
            assert_eq!(tx_outcome.get(), None);
            assert_eq!(rx_outcome.get(), None);
            assert_eq!(capture_outcome.get(), None);
        }
    }

    #[test]
    fn started_workers_are_left_to_finish_and_the_capture_is_detached_after_rx() {
        let calls = Calls::default();
        let mut backend = FakeBackend::new(3, &calls);
        let (mut tx_flag, mut rx_flag) = (None, None);
        let (sender, packets) = channel();
        let (capture, capture_outcome) = stub(Behavior::UntilDetached(packets));
        let (tx, tx_outcome) = stub(Behavior::Completes);
        let (rx, rx_outcome) = stub(Behavior::Completes);

        let result = run_workers(
            &mut backend,
            Some(capture),
            |stop| {
                tx_flag = Some(stop);
                tx
            },
            |stop| {
                rx_flag = Some(stop);
                rx
            },
            detach(sender, &calls),
        );

        result.unwrap();
        assert!(!tx_flag.unwrap().is_signaled());
        assert!(!rx_flag.unwrap().is_signaled());
        // Workers 0, 1 and 2 are the capture, Tx and Rx workers.
        assert_eq!(
            recorded(&calls),
            [
                "spawn 0", "spawn 1", "spawn 2", "wait 1", "wait 2", "detach", "wait 0"
            ]
        );
        assert_eq!(tx_outcome.get(), Some(Exit::Completed));
        assert_eq!(rx_outcome.get(), Some(Exit::Completed));
        assert_eq!(capture_outcome.get(), Some(Exit::Detached));
    }

    #[test]
    fn a_failed_capture_start_is_returned_even_if_later_workers_could_start() {
        let calls = Calls::default();
        let mut backend = FakeBackend::failing_only(0, &calls);
        let (sender, packets) = channel();
        let (capture, capture_outcome) = stub(Behavior::UntilDetached(packets));
        let (tx, tx_outcome) = stoppable();
        let (rx, rx_outcome) = stoppable();

        let result = run_workers(&mut backend, Some(capture), tx, rx, detach(sender, &calls));

        assert_eq!(
            format!("{:#}", result.unwrap_err()),
            "failed to start the capture worker: No available lcore"
        );
        assert_eq!(recorded(&calls), ["detach"]);
        assert_eq!(tx_outcome.get(), None);
        assert_eq!(rx_outcome.get(), None);
        assert_eq!(capture_outcome.get(), None);
    }

    #[test]
    fn a_failed_tx_start_is_returned_even_if_rx_could_start() {
        let calls = Calls::default();
        let mut backend = FakeBackend::failing_only(1, &calls);
        let (sender, packets) = channel();
        let (capture, capture_outcome) = stub(Behavior::UntilDetached(packets));
        let (tx, tx_outcome) = stoppable();
        let (rx, rx_outcome) = stoppable();

        let result = run_workers(&mut backend, Some(capture), tx, rx, detach(sender, &calls));

        assert_eq!(
            format!("{:#}", result.unwrap_err()),
            "failed to start the Tx worker: No available lcore"
        );
        assert_eq!(recorded(&calls), ["spawn 0", "detach", "wait 0"]);
        assert_eq!(tx_outcome.get(), None);
        assert_eq!(rx_outcome.get(), None);
        assert_eq!(capture_outcome.get(), Some(Exit::Detached));
    }

    #[test]
    fn workers_without_a_capture_are_all_waited_for() {
        let calls = Calls::default();
        let mut backend = FakeBackend::new(2, &calls);
        let (mut tx_flag, mut rx_flag) = (None, None);
        let (sender, _) = channel();
        let (tx, tx_outcome) = stub(Behavior::Completes);
        let (rx, rx_outcome) = stub(Behavior::Completes);

        let result = run_workers(
            &mut backend,
            None::<Stub>,
            |stop| {
                tx_flag = Some(stop);
                tx
            },
            |stop| {
                rx_flag = Some(stop);
                rx
            },
            detach(sender, &calls),
        );

        result.unwrap();
        assert!(!tx_flag.unwrap().is_signaled());
        assert!(!rx_flag.unwrap().is_signaled());
        assert_eq!(
            recorded(&calls),
            ["spawn 0", "spawn 1", "wait 0", "wait 1", "detach"]
        );
        assert_eq!(tx_outcome.get(), Some(Exit::Completed));
        assert_eq!(rx_outcome.get(), Some(Exit::Completed));
    }

    struct ModeRun {
        result: thread::Result<Result<()>>,
        log_outcome: Outcome,
        /// The records that reached the queue of the log worker.
        records: Vec<String>,
    }

    /// Runs `mode` with a log worker, which is worker 0, already started.
    fn run_mode(calls: &Calls, mode: impl FnOnce(&mut FakeBackend) -> Result<()>) -> ModeRun {
        let mut backend = FakeBackend::new(2, calls);
        let (subscriber, log_rx, shutdown) = log::forwarding(log::ZeroTimer, "info".into());
        let stopped = {
            let shutdown = shutdown.clone();
            Box::new(move || shutdown.is_signaled())
        };
        let (log, log_outcome) = stub(Behavior::UntilStopped(stopped));
        let handle = backend.spawn(log).unwrap();
        let result = tracing::subscriber::with_default(subscriber, || {
            catch_unwind(AssertUnwindSafe(|| {
                run_until_shutdown(backend, handle, shutdown, mode)
            }))
        });
        ModeRun {
            result,
            log_outcome,
            records: log_rx
                .try_iter()
                .map(|r| String::from_utf8(r).unwrap())
                .collect(),
        }
    }

    #[test]
    fn the_backend_is_dropped_after_the_log_worker_has_stopped() {
        for (error, last_record) in [(None, "Exit."), (Some("no link"), "Fatal: no link")] {
            let calls = Calls::default();

            let run = run_mode(&calls, |_| match error {
                Some(e) => bail!(e),
                None => Ok(()),
            });

            let result = run.result.expect("no panic");
            assert_eq!(result.err().map(|e| e.to_string()).as_deref(), error);
            assert_eq!(recorded(&calls), ["spawn 0", "wait 0", "drop backend"]);
            assert_eq!(run.log_outcome.get(), Some(Exit::Stopped));
            assert_eq!(run.records.len(), 1, "{:?}", run.records);
            assert!(run.records[0].contains(last_record), "{:?}", run.records);
        }
    }

    #[test]
    fn a_panic_stops_the_log_worker_and_goes_on_without_dropping_the_backend() {
        let calls = Calls::default();
        let (rx, _) = stub(Behavior::Completes);

        // The mode never gets to wait for the worker it has started.
        let run = run_mode(&calls, |backend| {
            backend.spawn(rx)?;
            panic!("poisoned port")
        });

        let payload = run.result.expect_err("the panic is passed on");
        assert_eq!(payload.downcast_ref(), Some(&"poisoned port"));
        assert_eq!(recorded(&calls), ["spawn 0", "spawn 1", "wait 0"]);
        assert_eq!(run.log_outcome.get(), Some(Exit::Stopped));
        assert_eq!(run.records.len(), 1, "{:?}", run.records);
        assert!(
            run.records[0].contains("Fatal: the main thread panicked."),
            "{:?}",
            run.records
        );
    }
}
