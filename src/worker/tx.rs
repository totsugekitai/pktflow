use std::{
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use anyhow::Result;
use tracing::{debug, error, info, trace, warn};

use crate::{
    backend::{Port, Worker},
    proto::stream::Rate,
    signal,
    worker::{PauseFlag, StopFlag, stats::PortCounters},
};

const BURST_LEN: usize = 16;

/// Frames allowed beyond the `sent` total after `elapsed_secs` at
/// `rate_pps` frames per second (the credit accrued so far).
fn credit(elapsed_secs: f64, rate_pps: f64, sent: u64) -> u64 {
    ((elapsed_secs * rate_pps) as u64).saturating_sub(sent)
}

/// Credit-based pacer: frames become sendable as wall-clock time
/// accrues, so bursts never run ahead of the target rate.
struct Pacer {
    /// Target rate in frames per second; `None` disables pacing.
    rate_pps: Option<f64>,
    start: Instant,
    sent: u64,
}

impl Pacer {
    fn new(rate_pps: Option<f64>) -> Self {
        Self {
            rate_pps,
            start: Instant::now(),
            sent: 0,
        }
    }

    /// Returns how many of `want` frames may be sent now, counting them
    /// as sent; `0` means the caller should poll again later.
    fn grant(&mut self, want: u64) -> u64 {
        let granted = match self.rate_pps {
            Some(rate) => want.min(credit(self.start.elapsed().as_secs_f64(), rate, self.sent)),
            None => want,
        };
        self.sent += granted;
        granted
    }

    /// Takes `paused` out of the time that accrues credit.
    fn skip(&mut self, paused: Duration) {
        self.start += paused;
    }
}

/// The pacer for `pattern`'s rate.
fn pacer_for(pattern: &TxPattern) -> Pacer {
    Pacer::new(pattern.rate.map(|r| r.to_pps(pattern.frame_len)))
}

/// How many frames a [`TxPattern`] sends before stopping on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxCount {
    Fixed(u64),
    /// Runs until the pattern is stopped ([`PatternStop`]) or the worker is
    /// (SIGINT or its `StopFlag`).
    Continuous,
}

/// The frames of a pattern: locked by the worker for as long as it is on the
/// pattern, `None` once they are freed.
type FrameTable = Arc<Mutex<Option<Vec<Vec<u8>>>>>;

/// The handle through which another thread stops one pattern of a worker.
/// It shares the frame table of the pattern.
#[derive(Debug, Clone)]
pub struct PatternStop {
    requested: StopFlag,
    frames: FrameTable,
}

impl PatternStop {
    /// Requests the stop, without waiting for the worker.
    pub fn signal(&self) -> SignaledStop {
        self.requested.signal();
        SignaledStop {
            frames: self.frames.clone(),
        }
    }

    #[cfg(test)]
    pub fn is_signaled(&self) -> bool {
        self.requested.is_signaled()
    }

    /// Locks the frame table as the worker does while on the pattern.
    #[cfg(test)]
    pub fn hold(&self) -> impl Drop + '_ {
        self.frames.lock().unwrap()
    }
}

/// A pattern whose stop has been requested with [`PatternStop::signal`].
pub struct SignaledStop {
    frames: FrameTable,
}

impl SignaledStop {
    /// Waits until the worker has left the pattern, then frees its frames.
    /// Afterwards no frame of the pattern is sent and none of its counters
    /// change.
    pub fn wait_and_free(self) {
        let frames = self.frames.lock().unwrap().take();
        // Freeing a large table takes time, so not under the lock.
        drop(frames);
    }
}

/// A precomputed cycle of on-wire frames sent at a target rate for a
/// fixed count or continuously. One `TxPattern` corresponds to one
/// `[[tx.streams]]` entry in one-shot mode, or one OTG `Flow` in
/// daemon mode; every frame of its table has the same length.
#[derive(Debug)]
pub struct TxPattern {
    /// Number of frames in the cycle. Kept for the log in `run`, which can
    /// read it without the lock of the frame table and after the frames are
    /// freed.
    period: usize,
    /// Length of every frame.
    frame_len: usize,
    count: TxCount,
    rate: Option<Rate>,
    /// Per-flow counters, kept alongside the port-wide counters the
    /// `TxWorker` already updates. Only used in daemon mode, where OTG
    /// flow metrics must be reported separately from port metrics.
    flow_counters: Option<Arc<PortCounters>>,
    stop: PatternStop,
}

impl TxPattern {
    /// A pattern that always sends the same, single frame (the
    /// one-shot mode case: `StreamSpec::build_frame()` is called once
    /// per `[[tx.streams]]` entry).
    pub fn single(frame: Vec<u8>, count: TxCount, rate: Option<Rate>) -> Self {
        Self::new(vec![frame], count, rate, None)
    }

    /// A pattern that cycles through several precomputed frame
    /// variants (daemon mode: an OTG Flow whose header fields vary
    /// across packets). All `frames` must have the same length.
    pub fn cycle(
        frames: Vec<Vec<u8>>,
        count: TxCount,
        rate: Option<Rate>,
        flow_counters: Arc<PortCounters>,
    ) -> Self {
        Self::new(frames, count, rate, Some(flow_counters))
    }

    fn new(
        frames: Vec<Vec<u8>>,
        count: TxCount,
        rate: Option<Rate>,
        flow_counters: Option<Arc<PortCounters>>,
    ) -> Self {
        Self {
            period: frames.len(),
            frame_len: frames.first().map_or(0, Vec::len),
            count,
            rate,
            flow_counters,
            stop: PatternStop {
                requested: StopFlag::new(),
                frames: Arc::new(Mutex::new(Some(frames))),
            },
        }
    }

    pub fn stop_handle(&self) -> PatternStop {
        self.stop.clone()
    }

    #[cfg(test)]
    pub fn frame_count(&self) -> usize {
        self.stop
            .frames
            .lock()
            .unwrap()
            .as_ref()
            .map_or(0, Vec::len)
    }

    #[cfg(test)]
    pub fn frame_at(&self, i: usize) -> Vec<u8> {
        self.stop.frames.lock().unwrap().as_ref().unwrap()[i].clone()
    }
}

/// How far a [`TxWorker`] has got through one pattern. Every frame handed to
/// the port advances it, whether the port sent or discarded it.
struct Progress {
    handed_over: u64,
    /// Frames still to hand over; `None` for a continuous pattern.
    remaining: Option<u64>,
}

impl Progress {
    fn new(count: TxCount) -> Self {
        Self {
            handed_over: 0,
            remaining: match count {
                TxCount::Fixed(n) => Some(n),
                TxCount::Continuous => None,
            },
        }
    }

    /// Size of the next burst to ask the pacer for.
    fn want(&self) -> u64 {
        self.remaining
            .map_or(BURST_LEN as u64, |r| r.min(BURST_LEN as u64))
    }

    fn advance(&mut self, n: u64) {
        self.handed_over += n;
        if let Some(r) = self.remaining.as_mut() {
            *r -= n;
        }
    }
}

/// Why [`TxWorker::send_pattern`] returned.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Every frame of a fixed count was handed to the port.
    Completed,
    Interrupted,
    /// The pattern's own stop was requested.
    Stopped,
}

pub struct TxWorker<P: Port> {
    port: Arc<RwLock<P>>,
    patterns: Vec<TxPattern>,
    stop: StopFlag,
    pause: PauseFlag,
    counters: Arc<PortCounters>,
}

impl<P: Port> TxWorker<P> {
    pub fn new(
        port: Arc<RwLock<P>>,
        patterns: Vec<TxPattern>,
        stop: StopFlag,
        pause: PauseFlag,
        counters: Arc<PortCounters>,
    ) -> Self {
        Self {
            port,
            patterns,
            stop,
            pause,
            counters,
        }
    }

    /// Sends one pattern at its rate until its count is used up, `interrupted`
    /// returns `true` or the pattern is stopped (returning at once if that
    /// happened before), holding back while paused. Adds the frames really sent
    /// to `total` (also when it fails part way).
    fn send_pattern(
        &self,
        pattern: &TxPattern,
        total: &mut u64,
        interrupted: impl Fn() -> bool,
    ) -> Result<Outcome> {
        // Held until this returns, which `PatternStop::wait_and_free` waits
        // for.
        let table = pattern.stop.frames.lock().unwrap();
        let Some(frames) = table.as_deref() else {
            return Ok(Outcome::Stopped);
        };
        let mut pacer = pacer_for(pattern);
        let mut progress = Progress::new(pattern.count);
        // When the pause now in progress was first seen.
        let mut paused_since: Option<Instant> = None;
        loop {
            if progress.remaining == Some(0) {
                return Ok(Outcome::Completed);
            }
            if interrupted() {
                return Ok(Outcome::Interrupted);
            }
            if pattern.stop.requested.is_signaled() {
                return Ok(Outcome::Stopped);
            }
            if self.pause.is_paused() {
                paused_since.get_or_insert_with(Instant::now);
                std::hint::spin_loop();
                continue;
            }
            // Or the frames of the time spent paused would go out in a burst.
            if let Some(since) = paused_since.take() {
                pacer.skip(since.elapsed());
            }
            let n = pacer.grant(progress.want()) as usize;
            if n == 0 {
                std::hint::spin_loop();
                continue;
            }
            *total += self.send_next_burst(pattern, frames, n, &mut progress)?;
        }
    }

    /// Hands the next `n` of `frames`, the table of `pattern`, to the port and
    /// counts those it really sent, returning their number.
    fn send_next_burst(
        &self,
        pattern: &TxPattern,
        frames: &[Vec<u8>],
        n: usize,
        progress: &mut Progress,
    ) -> Result<u64> {
        let start = progress.handed_over as usize;
        let burst: Vec<&[u8]> = (0..n)
            .map(|j| frames[(start + j) % frames.len()].as_slice())
            .collect();
        let sent = self.port.write().unwrap().send_frames(&burst)? as u64;
        progress.advance(n as u64);
        let bytes = sent * pattern.frame_len as u64;
        self.counters.add_tx(sent, bytes);
        if let Some(flow_counters) = &pattern.flow_counters {
            flow_counters.add_tx(sent, bytes);
        }
        Ok(sent)
    }
}

impl<P: Port> Worker for TxWorker<P> {
    fn run(&self) {
        debug!("Tx worker running.");
        if self.patterns.is_empty() {
            warn!("No streams/flows configured, nothing to send.");
            return;
        }
        let mut total: u64 = 0;
        for (i, pattern) in self.patterns.iter().enumerate() {
            trace!(
                "Tx pattern #{i}: {:?}, period {}.",
                pattern.count, pattern.period
            );
            let interrupted = || signal::sigint_received() || self.stop.is_signaled();
            match self.send_pattern(pattern, &mut total, interrupted) {
                Ok(Outcome::Completed | Outcome::Stopped) => {}
                Ok(Outcome::Interrupted) => {
                    info!("Tx interrupted, {total} frames sent.");
                    return;
                }
                Err(e) => {
                    error!("Tx pattern #{i} failed after {total} frames total: {e:#}");
                    return;
                }
            }
        }
        info!("Tx succeed, {total} frames sent.");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, mpsc};

    use super::*;
    use crate::backend::PortStats;

    /// Sends at most `accepts` frames of every burst and discards the rest.
    #[derive(Default)]
    struct FakePort {
        accepts: usize,
        offered: Vec<Vec<u8>>,
        /// Signaled while a burst is being sent, like a stop requested
        /// during a run.
        stop_on_send: Option<StopFlag>,
        /// Set while a burst is being sent, like a pause requested during a
        /// run.
        pause_on_send: Option<PauseFlag>,
        /// Signaled while a burst is being sent, like a stop of one pattern.
        stop_pattern_on_send: Option<PatternStop>,
        /// The next burst reports on the sender that it is being sent, then
        /// lasts until the receiver gets a message or loses its sender. The
        /// `Mutex` only makes the port `Sync`.
        hold_next_send: Option<(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>)>,
    }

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
        fn set_link(&mut self, _up: bool) -> Result<()> {
            unimplemented!()
        }
        fn send_frames(&mut self, frames: &[&[u8]]) -> Result<usize> {
            self.offered.extend(frames.iter().map(|f| f.to_vec()));
            if let Some((started, release)) = self.hold_next_send.take() {
                // Errors mean that the test has given up, so the port goes on.
                let _ = started.send(());
                let _ = release.lock().unwrap().recv();
            }
            if let Some(stop) = &self.stop_on_send {
                stop.signal();
            }
            if let Some(pause) = &self.pause_on_send {
                pause.pause();
            }
            if let Some(pattern) = &self.stop_pattern_on_send {
                pattern.signal();
            }
            Ok(frames.len().min(self.accepts))
        }
        fn recv_frames(&mut self, _on_frame: &mut dyn FnMut(&[u8])) -> Result<usize> {
            unimplemented!()
        }
        fn stats(&self) -> Result<PortStats> {
            unimplemented!()
        }
    }

    fn worker(accepts: usize) -> TxWorker<FakePort> {
        let port = FakePort {
            accepts,
            ..FakePort::default()
        };
        TxWorker::new(
            Arc::new(RwLock::new(port)),
            Vec::new(),
            StopFlag::new(),
            PauseFlag::new(),
            Arc::new(PortCounters::new()),
        )
    }

    /// A cycle of three distinct 60-byte frames.
    fn three_frames(count: TxCount, flow_counters: Arc<PortCounters>) -> TxPattern {
        let frames = (0..3).map(|i| vec![i; 60]).collect();
        TxPattern::cycle(frames, count, None, flow_counters)
    }

    fn frames_of(pattern: &TxPattern) -> Vec<Vec<u8>> {
        pattern.stop.frames.lock().unwrap().clone().unwrap()
    }

    /// An interrupted check that turns true after `calls` calls, so that a
    /// loop that would not end returns anyway.
    fn interrupted_after(calls: u32) -> impl Fn() -> bool {
        let left = std::cell::Cell::new(calls);
        move || match left.get() {
            0 => true,
            n => {
                left.set(n - 1);
                false
            }
        }
    }

    fn offered_frames(worker: &TxWorker<FakePort>) -> Vec<u8> {
        let port = worker.port.read().unwrap();
        port.offered.iter().map(|f| f[0]).collect()
    }

    fn cycle_of(frames: u8) -> Vec<u8> {
        (0..frames).map(|i| i % 3).collect()
    }

    #[test]
    fn a_fixed_pattern_completes_after_handing_over_its_count() {
        for (accepts, expected_total) in [(BURST_LEN, 20), (0, 0)] {
            let worker = worker(accepts);
            let pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
            let mut total = 7;

            let outcome = worker
                .send_pattern(&pattern, &mut total, interrupted_after(100))
                .unwrap();

            assert_eq!(outcome, Outcome::Completed, "accepts {accepts}");
            assert_eq!(total, 7 + expected_total, "accepts {accepts}");
            assert_eq!(offered_frames(&worker), cycle_of(20), "accepts {accepts}");
        }
    }

    #[test]
    fn a_continuous_pattern_runs_until_interrupted() {
        let worker = worker(BURST_LEN);
        let pattern = three_frames(TxCount::Continuous, Arc::new(PortCounters::new()));
        let mut total = 0;

        let outcome = worker
            .send_pattern(&pattern, &mut total, interrupted_after(3))
            .unwrap();

        assert_eq!(outcome, Outcome::Interrupted);
        assert_eq!(total, 48);
        assert_eq!(offered_frames(&worker), cycle_of(48));
    }

    #[test]
    fn nothing_is_handed_over_before_the_rate_allows_it() {
        let worker = worker(BURST_LEN);
        let mut pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        pattern.rate = Some(Rate::Pps(1));
        let mut total = 0;

        let outcome = worker
            .send_pattern(&pattern, &mut total, interrupted_after(3))
            .unwrap();

        assert_eq!(outcome, Outcome::Interrupted);
        assert_eq!(total, 0);
        assert_eq!(offered_frames(&worker), Vec::<u8>::new());
    }

    #[test]
    fn a_bit_rate_is_paced_by_the_length_of_one_frame() {
        // Three frames of 60 bytes: 480 bits each.
        let mut pattern = three_frames(TxCount::Continuous, Arc::new(PortCounters::new()));
        pattern.rate = Some(Rate::Bps(48_000));

        assert_eq!(pacer_for(&pattern).rate_pps, Some(100.0));
    }

    #[test]
    fn counts_only_the_frames_the_port_really_sent() {
        let worker = worker(5);
        let flow_counters = Arc::new(PortCounters::new());
        let pattern = three_frames(TxCount::Fixed(20), flow_counters.clone());
        let mut progress = Progress::new(pattern.count);

        let frames = frames_of(&pattern);

        let sent = worker
            .send_next_burst(&pattern, &frames, 16, &mut progress)
            .unwrap();

        assert_eq!(sent, 5);
        for counters in [&worker.counters, &flow_counters] {
            let s = counters.snapshot();
            assert_eq!((s.tx_frames, s.tx_bytes), (5, 300));
        }
    }

    #[test]
    fn discarded_frames_still_use_up_a_fixed_count() {
        let worker = worker(0);
        let pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        let mut progress = Progress::new(pattern.count);
        let frames = frames_of(&pattern);

        for expected_want in [16, 4] {
            assert_eq!(progress.want(), expected_want);
            let n = progress.want() as usize;
            let sent = worker
                .send_next_burst(&pattern, &frames, n, &mut progress)
                .unwrap();
            assert_eq!(sent, 0);
        }

        assert_eq!(progress.remaining, Some(0));
        // The cycle position moved on by the whole first burst.
        assert_eq!(offered_frames(&worker), cycle_of(20));
    }

    /// Returns `true` in a process that runs only the test `name` of this
    /// module. Otherwise runs the test in such a process, asserts that it
    /// passed and returns `false`.
    ///
    /// `signal::tests` raises SIGINT, which from then on interrupts every Tx
    /// worker of the test process.
    fn in_own_process(name: &str) -> bool {
        const MARKER: &str = "PKTFLOW_TEST_IN_OWN_PROCESS";
        // Miri cannot start processes.
        if cfg!(miri) || std::env::var_os(MARKER).is_some() {
            return true;
        }
        let (_, module) = module_path!().split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::{name}")])
            .env(MARKER, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        // A wrong name would run nothing and still succeed.
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}"
        );
        false
    }

    /// Runs the worker on a thread and returns it once it has ended, failing
    /// instead of hanging if it does not.
    fn run_to_end(worker: TxWorker<FakePort>) -> TxWorker<FakePort> {
        let (ended, end) = mpsc::channel();
        // Not joined: a worker that does not end never returns.
        std::thread::spawn(move || {
            worker.run();
            // The receiver is gone only if the test has already failed.
            let _ = ended.send(worker);
        });
        end.recv_timeout(Duration::from_secs(5))
            .expect("the worker did not end")
    }

    /// A worker with one pattern of 20 frames.
    fn worker_with_20_frames() -> TxWorker<FakePort> {
        let mut worker = worker(BURST_LEN);
        worker.patterns = vec![three_frames(
            TxCount::Fixed(20),
            Arc::new(PortCounters::new()),
        )];
        worker
    }

    #[test]
    fn a_worker_whose_stop_flag_is_already_signaled_hands_nothing_to_the_port() {
        if !in_own_process("a_worker_whose_stop_flag_is_already_signaled_hands_nothing_to_the_port")
        {
            return;
        }
        let worker = worker_with_20_frames();
        worker.stop.signal();

        worker.run();

        assert_eq!(offered_frames(&worker), Vec::<u8>::new());
    }

    #[test]
    fn a_worker_whose_stop_flag_is_not_signaled_sends_its_count() {
        if !in_own_process("a_worker_whose_stop_flag_is_not_signaled_sends_its_count") {
            return;
        }
        let worker = worker_with_20_frames();

        worker.run();

        assert_eq!(offered_frames(&worker), cycle_of(20));
    }

    #[test]
    fn a_stop_flag_signaled_during_a_run_stops_the_worker_after_that_burst() {
        if !in_own_process("a_stop_flag_signaled_during_a_run_stops_the_worker_after_that_burst") {
            return;
        }
        let mut worker = worker(BURST_LEN);
        worker.patterns = vec![three_frames(
            TxCount::Fixed(100),
            Arc::new(PortCounters::new()),
        )];
        worker.port.write().unwrap().stop_on_send = Some(worker.stop.clone());

        worker.run();

        assert_eq!(offered_frames(&worker), cycle_of(BURST_LEN as u8));
    }

    /// Like [`three_frames`], with frames that differ from its ones.
    fn three_other_frames(count: TxCount) -> TxPattern {
        let frames = (10..13).map(|i| vec![i; 60]).collect();
        TxPattern::cycle(frames, count, None, Arc::new(PortCounters::new()))
    }

    fn other_cycle_of(frames: u8) -> Vec<u8> {
        cycle_of(frames).into_iter().map(|i| i + 10).collect()
    }

    #[test]
    fn a_pattern_stopped_during_its_run_gives_way_to_the_next_one() {
        if !in_own_process("a_pattern_stopped_during_its_run_gives_way_to_the_next_one") {
            return;
        }
        let mut worker = worker(BURST_LEN);
        worker.patterns = vec![
            three_frames(TxCount::Fixed(100), Arc::new(PortCounters::new())),
            three_other_frames(TxCount::Fixed(20)),
        ];
        worker.port.write().unwrap().stop_pattern_on_send = Some(worker.patterns[0].stop_handle());

        let worker = run_to_end(worker);

        let expected = [cycle_of(BURST_LEN as u8), other_cycle_of(20)].concat();
        assert_eq!(offered_frames(&worker), expected);
    }

    #[test]
    fn a_pattern_stopped_before_the_worker_reaches_it_is_skipped() {
        if !in_own_process("a_pattern_stopped_before_the_worker_reaches_it_is_skipped") {
            return;
        }
        for freed in [false, true] {
            let mut worker = worker(BURST_LEN);
            let flow_counters = Arc::new(PortCounters::new());
            worker.patterns = vec![
                three_frames(TxCount::Fixed(40), flow_counters.clone()),
                three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new())),
                three_other_frames(TxCount::Fixed(20)),
            ];
            let skipped = worker.patterns[1].stop_handle();
            if freed {
                skipped.signal().wait_and_free();
                assert_eq!(worker.patterns[1].frame_count(), 0);
            } else {
                // Signaled during the first burst of the first pattern.
                worker.port.write().unwrap().stop_pattern_on_send = Some(skipped);
            }

            let worker = run_to_end(worker);

            let expected = [cycle_of(40), other_cycle_of(20)].concat();
            assert_eq!(offered_frames(&worker), expected, "freed: {freed}");
            assert_eq!(flow_counters.snapshot().tx_frames, 40, "freed: {freed}");
        }
    }

    #[test]
    fn waiting_for_a_stopped_pattern_outlasts_the_burst_in_progress() {
        if !in_own_process("waiting_for_a_stopped_pattern_outlasts_the_burst_in_progress") {
            return;
        }
        let mut worker = worker(BURST_LEN);
        let flow_counters = Arc::new(PortCounters::new());
        let mut pattern = three_frames(TxCount::Continuous, flow_counters.clone());
        // Keeps a worker that ignores the stop from filling the memory.
        pattern.rate = Some(Rate::Pps(10_000));
        let stop = pattern.stop_handle();
        worker.patterns = vec![pattern];
        let (started, start) = mpsc::channel();
        let (release, released) = mpsc::channel();
        worker.port.write().unwrap().hold_next_send = Some((started, Mutex::new(released)));
        let port = worker.port.clone();
        // Neither thread is joined: in a broken implementation they never end.
        std::thread::spawn(move || worker.run());
        start
            .recv_timeout(Duration::from_secs(5))
            .expect("the worker did not send a burst");

        let (returned, at_return) = mpsc::channel();
        let (waiter, counters) = (stop.clone(), flow_counters.clone());
        std::thread::spawn(move || {
            waiter.signal().wait_and_free();
            // The receiver is gone only if the test has already failed.
            let _ = returned.send(counters.snapshot().tx_frames);
        });
        assert!(
            at_return.recv_timeout(Duration::from_millis(100)).is_err(),
            "returned while the worker was on the pattern"
        );
        release
            .send(())
            .expect("the port no longer holds the burst");
        let counted = at_return
            .recv_timeout(Duration::from_secs(5))
            .expect("the worker did not leave the pattern");

        assert!(stop.frames.lock().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(50));
        let offered = port.read().unwrap().offered.len() as u64;
        assert!(offered > 0);
        assert_eq!(counted, offered);
        assert_eq!(flow_counters.snapshot().tx_frames, offered);
    }

    #[test]
    fn a_paused_worker_resumes_with_the_next_frame_of_the_cycle() {
        let worker = worker(BURST_LEN);
        worker.port.write().unwrap().pause_on_send = Some(worker.pause.clone());
        let flow_counters = Arc::new(PortCounters::new());
        let pattern = three_frames(TxCount::Fixed(20), flow_counters.clone());
        let calls = std::cell::Cell::new(0);
        // Resumes on the fifth check, and gives up if the loop does not end.
        let interrupted = || {
            calls.set(calls.get() + 1);
            if calls.get() == 5 {
                assert_eq!(offered_frames(&worker), cycle_of(BURST_LEN as u8));
                worker.pause.resume();
            }
            calls.get() > 100
        };
        let mut total = 0;

        let outcome = worker
            .send_pattern(&pattern, &mut total, interrupted)
            .unwrap();

        assert_eq!(outcome, Outcome::Completed);
        assert!(calls.get() >= 5, "completed while paused");
        assert_eq!(total, 20);
        assert_eq!(offered_frames(&worker), cycle_of(20));
        assert_eq!(flow_counters.snapshot().tx_frames, 20);
    }

    #[test]
    fn a_resumed_rate_limited_pattern_goes_on_at_its_rate_without_a_burst() {
        let worker = worker(BURST_LEN);
        worker.port.write().unwrap().pause_on_send = Some(worker.pause.clone());
        let mut pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        pattern.rate = Some(Rate::Pps(10));
        let calls = std::cell::Cell::new(0);
        // When the pause ended, and the frames sent until then.
        let resumed = std::cell::Cell::new(None);
        let deadline = Instant::now() + Duration::from_secs(5);
        // The port pauses the worker at its first burst. Stops at the first
        // burst after the resume.
        let interrupted = || {
            calls.set(calls.get() + 1);
            let sent = offered_frames(&worker).len();
            match calls.get() {
                // Five frame intervals, so that five frames go out first.
                1 => std::thread::sleep(Duration::from_millis(500)),
                // Four intervals, several checks into the pause.
                4 => std::thread::sleep(Duration::from_millis(400)),
                6 => {
                    resumed.set(Some((Instant::now(), sent)));
                    worker.pause.resume();
                }
                _ => {}
            }
            resumed.get().is_some_and(|(_, before)| sent > before) || Instant::now() > deadline
        };
        let mut total = 0;

        let outcome = worker
            .send_pattern(&pattern, &mut total, interrupted)
            .unwrap();

        assert_eq!(outcome, Outcome::Interrupted);
        let (resumed_at, before) = resumed.get().expect("never resumed");
        let waited = resumed_at.elapsed();
        let next = offered_frames(&worker).len() - before;
        assert!(before >= 5, "sent {before} frames before the pause");
        // The frames of the four paused intervals must not go out at once.
        assert!((1..=2).contains(&next), "sent {next} frames after resuming");
        // The next frame is due within one interval of 100 ms. Counting the
        // rate from the resume would hold it back for over 500 ms.
        assert!(waited < Duration::from_millis(400), "waited {waited:?}");
    }

    #[test]
    fn a_paused_pattern_is_interrupted_without_handing_over_more() {
        let worker = worker(BURST_LEN);
        worker.pause.pause();
        let pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        let mut total = 0;

        let outcome = worker
            .send_pattern(&pattern, &mut total, interrupted_after(3))
            .unwrap();

        assert_eq!(outcome, Outcome::Interrupted);
        assert_eq!(total, 0);
        assert_eq!(offered_frames(&worker), Vec::<u8>::new());
    }

    #[test]
    fn a_paused_worker_leaves_a_stopped_pattern_and_stays_paused() {
        let worker = worker(BURST_LEN);
        worker.port.write().unwrap().pause_on_send = Some(worker.pause.clone());
        let stopped = three_frames(TxCount::Fixed(100), Arc::new(PortCounters::new()));
        let next = three_other_frames(TxCount::Fixed(20));
        let mut total = 0;
        // Stops the pattern once the worker is paused on it, and gives up if
        // the loop does not end.
        let handle = stopped.stop_handle();
        let calls = std::cell::Cell::new(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            if calls.get() == 5 {
                handle.signal();
            }
            calls.get() > 100
        };

        let outcome = worker
            .send_pattern(&stopped, &mut total, interrupted)
            .unwrap();

        assert_eq!(outcome, Outcome::Stopped);
        assert_eq!(offered_frames(&worker), cycle_of(BURST_LEN as u8));

        worker.port.write().unwrap().pause_on_send = None;
        calls.set(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            if calls.get() == 5 {
                assert_eq!(offered_frames(&worker), cycle_of(BURST_LEN as u8));
                worker.pause.resume();
            }
            calls.get() > 100
        };

        let outcome = worker.send_pattern(&next, &mut total, interrupted).unwrap();

        assert_eq!(outcome, Outcome::Completed);
        assert!(calls.get() >= 5, "completed while paused");
        let expected = [cycle_of(BURST_LEN as u8), other_cycle_of(20)].concat();
        assert_eq!(offered_frames(&worker), expected);
    }

    #[test]
    fn a_stop_flag_ends_a_paused_worker() {
        if !in_own_process("a_stop_flag_ends_a_paused_worker") {
            return;
        }
        let worker = worker_with_20_frames();
        worker.pause.pause();
        let (port, stop) = (worker.port.clone(), worker.stop.clone());
        let (ended, end) = std::sync::mpsc::channel();
        // Not joined: a worker that ignores the stop flag never returns.
        std::thread::spawn(move || {
            worker.run();
            // The receiver is gone only if the test has already failed.
            let _ = ended.send(());
        });
        std::thread::sleep(Duration::from_millis(100));
        stop.signal();

        end.recv_timeout(Duration::from_secs(5))
            .expect("the paused worker did not end");

        assert!(port.read().unwrap().offered.is_empty());
    }

    #[test]
    fn credit_accrues_with_time() {
        assert_eq!(credit(0.0, 100.0, 0), 0);
        assert_eq!(credit(1.0, 100.0, 0), 100);
        assert_eq!(credit(0.5, 100.0, 40), 10);
    }

    #[test]
    fn credit_never_underflows_when_ahead_of_schedule() {
        assert_eq!(credit(0.1, 100.0, 50), 0);
    }

    #[test]
    fn credit_handles_fractional_pps() {
        assert_eq!(credit(1.0, 0.5, 0), 0);
        assert_eq!(credit(10.0, 0.5, 0), 5);
    }

    #[test]
    fn unpaced_grant_passes_want_through() {
        let mut pacer = Pacer::new(None);
        assert_eq!(pacer.grant(16), 16);
        assert_eq!(pacer.grant(16), 16);
    }

    /// A pacer at 1 pps that started 10 s ago and has sent 4 frames.
    fn pacer_10_s_old() -> Pacer {
        Pacer {
            start: Instant::now().checked_sub(Duration::from_secs(10)).unwrap(),
            sent: 4,
            ..Pacer::new(Some(1.0))
        }
    }

    #[test]
    fn a_pause_accrues_no_credit() {
        for paused in [Duration::ZERO, Duration::from_secs(60)] {
            let mut pacer = Pacer::new(Some(1.0));
            pacer.start = pacer.start.checked_sub(paused).unwrap();
            pacer.skip(paused);
            assert_eq!(pacer.grant(16), 0, "paused {paused:?}");
        }
        let mut pacer = Pacer::new(Some(1.0));
        pacer.skip(Duration::from_secs(60));
        assert_eq!(pacer.grant(16), 0);
    }

    #[test]
    fn credit_outstanding_at_a_pause_is_kept() {
        let mut pacer = pacer_10_s_old();
        pacer.skip(Duration::from_secs(4));
        assert_eq!(pacer.grant(16), 2);
    }

    #[test]
    fn several_pauses_add_up() {
        let mut pacer = pacer_10_s_old();
        pacer.skip(Duration::from_secs(3));
        pacer.skip(Duration::from_secs(2));
        assert_eq!(pacer.grant(16), 1);
    }

    #[test]
    fn a_pause_does_not_limit_an_unpaced_pacer() {
        let mut pacer = Pacer::new(None);
        pacer.skip(Duration::from_secs(60));
        assert_eq!(pacer.grant(16), 16);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // One step from any state a fixed count can be in, so by induction these
    // hold for a whole run. `Pacer::grant` never returns more than `want`.

    #[kani::proof]
    fn a_fixed_count_is_never_overrun() {
        let count: u64 = kani::any();
        let handed_over: u64 = kani::any_where(|h| *h <= count);
        let mut progress = Progress {
            handed_over,
            remaining: Some(count - handed_over),
        };
        let want = progress.want();
        assert!(want <= BURST_LEN as u64);
        // A pattern that is not complete always asks for more frames.
        assert_eq!(want == 0, handed_over == count);

        progress.advance(kani::any_where(|n| *n <= want));
        assert!(progress.handed_over <= count);
        assert_eq!(progress.remaining, Some(count - progress.handed_over));
    }

    #[kani::proof]
    fn a_new_fixed_count_starts_with_everything_remaining() {
        let count: u64 = kani::any();
        let progress = Progress::new(TxCount::Fixed(count));
        assert_eq!(progress.handed_over, 0);
        assert_eq!(progress.remaining, Some(count));
    }
}
