use std::{
    num::{NonZeroU32, NonZeroU64},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use tracing::{debug, error, info, trace, warn};

use crate::{
    backend::{Port, Worker, tx_frame::TxFrame},
    proto::stream::Rate,
    signal,
    worker::{PauseFlag, StopFlag, stats::PortCounters},
};

const BURST_LEN: usize = 16;

/// Units of a rate allowed beyond the `sent` ones after `elapsed` at
/// `units_per_second` (the credit accrued so far).
fn credit(elapsed: Duration, units_per_second: u64, sent: u128) -> u128 {
    // Integers, so that what is due at a time limit is not lost to rounding.
    // The product overflows only after centuries at the highest rate.
    let accrued = elapsed.as_nanos().saturating_mul(units_per_second.into()) / 1_000_000_000;
    accrued.saturating_sub(sent)
}

/// Credit-based pacer: frames become sendable as wall-clock time
/// accrues, so bursts never run ahead of the target rate.
struct Pacer {
    /// Target rate; `None` disables pacing.
    rate: Option<Rate>,
    start: Instant,
    /// Units of the rate that no longer count as credit: those of the frames
    /// granted and, after a rate change, what had accrued by then.
    sent: u128,
    /// Nothing is granted before this, the end of a gap between bursts.
    held_until: Option<Instant>,
}

impl Pacer {
    fn new(rate: Option<Rate>) -> Self {
        Self {
            rate,
            start: Instant::now(),
            sent: 0,
            held_until: None,
        }
    }

    /// Returns how many of the next frames, of the lengths `lens` in the order
    /// they will be sent, may be sent now, counting them as sent; `0` means
    /// the caller should poll again later.
    fn grant(&mut self, lens: impl Iterator<Item = usize>) -> usize {
        // An unpaced pattern that is not held does not read the clock.
        if self.rate.is_none() && self.held_until.is_none() {
            return lens.count();
        }
        self.grant_now(Instant::now(), lens)
    }

    /// [`Self::grant`] at `now`.
    fn grant_now(&mut self, now: Instant, lens: impl Iterator<Item = usize>) -> usize {
        if self.is_held(now) {
            return 0;
        }
        self.grant_at(now.saturating_duration_since(self.start), lens)
    }

    /// Holds every frame back until `gap` after `now`, a time during which no
    /// credit accrues.
    fn hold(&mut self, now: Instant, gap: Duration) {
        // Neither can overflow with a gap of at most `u32::MAX` seconds.
        self.held_until = now.checked_add(gap);
        self.start = self.start.checked_add(gap).unwrap_or(self.start);
    }

    fn is_held(&mut self, now: Instant) -> bool {
        self.held_until = self.held_until.filter(|&until| now < until);
        self.held_until.is_some()
    }

    /// [`Self::grant`] when `elapsed` has accrued credit since the start.
    fn grant_at(&mut self, elapsed: Duration, lens: impl Iterator<Item = usize>) -> usize {
        let Some(rate) = self.rate else {
            return lens.count();
        };
        let mut credit = credit(elapsed, rate.units_per_second(), self.sent);
        let mut granted = 0;
        for len in lens {
            let cost = u128::from(rate.frame_cost(len));
            let Some(left) = credit.checked_sub(cost) else {
                break;
            };
            credit = left;
            self.sent += cost;
            granted += 1;
        }
        granted
    }

    /// [`Self::grant`] for a pattern that is sent for `limit` only, if any.
    /// Once that has passed, grants what was due by then and returns `true`
    /// with it.
    fn grant_until(
        &mut self,
        limit: Option<Duration>,
        lens: impl Iterator<Item = usize>,
    ) -> (usize, bool) {
        let Some(limit) = limit else {
            return (self.grant(lens), false);
        };
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.start);
        let over = elapsed >= limit;
        // An unpaced pattern has nothing left that is due at the end.
        let granted = if self.is_held(now) || (over && self.rate.is_none()) {
            0
        } else {
            self.grant_at(elapsed.min(limit), lens)
        };
        (granted, over)
    }

    /// Changes the rate at `now`, without a backlog or a debt at the new one,
    /// which starts after a gap if the pattern is held in one. The start stays,
    /// because the time limit and the gap depend on it.
    fn set_rate(&mut self, rate: Option<Rate>, now: Instant) {
        if rate == self.rate {
            return;
        }
        self.rate = rate;
        let from = self.held_until.map_or(now, |until| now.max(until));
        let elapsed = from.saturating_duration_since(self.start);
        self.sent = rate.map_or(0, |rate| credit(elapsed, rate.units_per_second(), 0));
    }

    /// Takes `away`, time the pattern was not being sent, out of the time that
    /// accrues credit.
    fn skip(&mut self, away: Duration) {
        self.start += away;
        self.held_until = self
            .held_until
            .map(|until| until.checked_add(away).unwrap_or(until));
    }
}

/// What ends a [`TxPattern`] on its own: a number of frames handed to the
/// port, a time for which it has been sent, or nothing. Bursts do not end a
/// pattern; a number of bursts is a [`TxCount::Fixed`] of their frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxCount {
    Fixed(u64),
    /// Runs until it has been sent for this long, not counting any time during
    /// which it is paused or waiting for its turn.
    Time(Duration),
    /// Runs until the pattern is stopped ([`QueueChange::stop`]) or the worker
    /// is (a shutdown signal or its `StopFlag`).
    Continuous,
}

/// What a pattern sends.
#[derive(Debug)]
struct PatternTable {
    frames: Vec<TxFrame>,
    rate: Option<Rate>,
}

/// The table of a pattern: locked by the worker for as long as it is on the
/// pattern, `None` once it is freed.
type SharedTable = Arc<Mutex<Option<PatternTable>>>;

/// The handle through which another thread controls one pattern of a worker.
/// It shares the table of the pattern.
#[derive(Debug, Clone)]
pub struct PatternHandle {
    stop: StopFlag,
    pause: PauseFlag,
    table: SharedTable,
}

impl PatternHandle {
    pub fn is_paused(&self) -> bool {
        self.pause.is_paused()
    }

    /// Requests the stop, without waiting for the worker.
    fn signal(&self) -> SignaledStop {
        self.stop.signal();
        SignaledStop {
            table: self.table.clone(),
        }
    }

    #[cfg(test)]
    pub fn frame_count(&self) -> usize {
        let table = self.table.lock().unwrap();
        table.as_ref().map_or(0, |table| table.frames.len())
    }

    #[cfg(test)]
    pub fn rate(&self) -> Option<Rate> {
        self.table.lock().unwrap().as_ref().unwrap().rate
    }

    #[cfg(test)]
    pub fn is_signaled(&self) -> bool {
        self.stop.is_signaled()
    }

    /// Locks the table as the worker does while on the pattern.
    #[cfg(test)]
    pub fn hold(&self) -> impl Drop + '_ {
        self.table.lock().unwrap()
    }
}

/// The patterns of one worker, shared by the worker and its controller.
#[derive(Clone)]
pub struct PatternQueue(Arc<QueueShared>);

struct QueueShared {
    state: Mutex<QueueState>,
    /// Set after a change, and by [`QueueChange::update`] already before it
    /// changes anything, telling the worker to select again. The worker
    /// reads it while sending without taking the lock: locking for every
    /// burst could starve the controller.
    changed: AtomicBool,
    /// Changes made so far.
    #[cfg(test)]
    change_count: std::sync::atomic::AtomicUsize,
}

struct QueueState {
    /// Patterns the worker has not taken yet, in sending order.
    added: Vec<TxPattern>,
    /// The worker has ended, or is about to.
    closed: bool,
}

impl PatternQueue {
    pub fn new(patterns: Vec<TxPattern>) -> Self {
        Self(Arc::new(QueueShared {
            state: Mutex::new(QueueState {
                added: patterns,
                closed: false,
            }),
            changed: AtomicBool::new(false),
            #[cfg(test)]
            change_count: Default::default(),
        }))
    }

    /// Starts a change of the patterns, which the worker cannot see a part of.
    pub fn change(&self) -> QueueChange<'_> {
        QueueChange {
            state: self.0.state.lock().unwrap(),
            changed: &self.0.changed,
            #[cfg(test)]
            change_count: &self.0.change_count,
            replaced: Vec::new(),
        }
    }

    /// Whether a change or a selection holds the lock.
    #[cfg(test)]
    pub fn is_locked(&self) -> bool {
        self.0.state.try_lock().is_err()
    }

    #[cfg(test)]
    pub fn close_as_the_worker(&self) {
        self.close();
    }

    #[cfg(test)]
    pub fn change_count(&self) -> usize {
        self.0.change_count.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn has_changed(&self) -> bool {
        self.changed()
    }

    fn changed(&self) -> bool {
        self.0.changed.load(Ordering::Acquire)
    }

    /// Takes the added patterns into `entries`, counting them in `taken`,
    /// drops the stopped ones and selects from the others. All under the lock,
    /// so that no part of a change is seen.
    fn select(&self, entries: &mut Vec<Entry>, taken: &mut usize) -> Selection {
        let mut state = self.0.state.lock().unwrap();
        self.0.changed.store(false, Ordering::Release);
        for pattern in state.added.drain(..) {
            entries.push(Entry::new(*taken, pattern));
            *taken += 1;
        }
        entries.retain(|e| !e.pattern.handle.stop.is_signaled());
        let selection = select(entries.iter().map(Entry::state));
        // Under the same lock, or a pattern could be added and never be sent.
        state.closed |= selection == Selection::Finished;
        selection
    }

    /// Refuses further changes and drops the patterns not taken yet.
    fn close(&self) {
        // Also runs while a panic unwinds, where a second panic would abort.
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        state.added.clear();
    }
}

/// What [`QueueChange::update`] changes of a pattern; `None` stays as it is.
#[derive(Debug)]
pub struct PatternUpdate {
    pub frames: Option<Vec<TxFrame>>,
    pub rate: Option<Option<Rate>>,
}

/// A change in progress, which ends when this is dropped.
pub struct QueueChange<'a> {
    state: MutexGuard<'a, QueueState>,
    changed: &'a AtomicBool,
    #[cfg(test)]
    change_count: &'a std::sync::atomic::AtomicUsize,
    /// Frames that updates replaced. Freeing them takes time, so they are kept
    /// until after `state`, and with it the lock, is dropped.
    replaced: Vec<Vec<TxFrame>>,
}

impl Drop for QueueChange<'_> {
    fn drop(&mut self) {
        // Still under the lock, which the fields release afterwards.
        self.changed.store(true, Ordering::Release);
        #[cfg(test)]
        self.change_count.fetch_add(1, Ordering::AcqRel);
    }
}

impl QueueChange<'_> {
    /// Requests the stop of `pattern`, without waiting for the worker.
    pub fn stop(&mut self, pattern: &PatternHandle) -> SignaledStop {
        pattern.signal()
    }

    /// Changes what `pattern` sends, keeping its position in the cycle, and
    /// waits until the worker has left it to do so. A pattern whose table is
    /// freed is left alone.
    pub fn update(&mut self, pattern: &PatternHandle, update: PatternUpdate) {
        // First, or a worker on the pattern would not leave it, and the lock of
        // the table would never be free.
        self.changed.store(true, Ordering::Release);
        let mut table = pattern.table.lock().unwrap();
        let Some(table) = table.as_mut() else {
            return;
        };
        if let Some(frames) = update.frames {
            self.replaced
                .push(std::mem::replace(&mut table.frames, frames));
        }
        if let Some(rate) = update.rate {
            table.rate = rate;
        }
    }

    /// Adds `patterns` last in the sending order. Hands them back if the
    /// worker has ended.
    pub fn add(&mut self, patterns: Vec<TxPattern>) -> Result<(), Vec<TxPattern>> {
        if self.state.closed {
            return Err(patterns);
        }
        self.state.added.extend(patterns);
        Ok(())
    }

    /// Returns whether this changed the state, which it does not once the
    /// worker has ended.
    pub fn pause(&mut self, pattern: &PatternHandle) -> bool {
        !self.state.closed && pattern.pause.pause()
    }

    /// Returns whether this changed the state, which it does not once the
    /// worker has ended.
    pub fn resume(&mut self, pattern: &PatternHandle) -> bool {
        !self.state.closed && pattern.pause.resume()
    }
}

/// A pattern whose stop has been requested with [`QueueChange::stop`].
pub struct SignaledStop {
    table: SharedTable,
}

impl SignaledStop {
    /// Waits until the worker has left the pattern, then frees its frames.
    /// Afterwards no frame of the pattern is sent and none of its counters
    /// change.
    pub fn wait_and_free(self) {
        let table = self.table.lock().unwrap().take();
        // Freeing a large table takes time, so not under the lock.
        drop(table);
    }
}

/// Frames sent together, at the rate of their pattern, and the time that
/// passes after them. This is a burst of an OTG flow, not one of the at most
/// [`BURST_LEN`] frames handed to the port in one call.
#[derive(Debug, Clone, Copy)]
struct Burst {
    packets: NonZeroU32,
    gap: Duration,
}

impl Burst {
    /// Frames left of the current burst once `handed_over` frames are out; all
    /// of them when it has just ended.
    fn room(&self, handed_over: u64) -> u64 {
        let packets = NonZeroU64::from(self.packets);
        packets.get() - handed_over % packets
    }
}

/// The next `n` frames of the cycle `frames` once `handed_over` frames are out.
fn next_frames(frames: &[TxFrame], handed_over: u64, n: usize) -> impl Iterator<Item = &TxFrame> {
    // One division for the burst, not one for each frame of it.
    let mut at = handed_over.checked_rem(frames.len() as u64).unwrap_or(0) as usize;
    (0..n).map(move |_| {
        let frame = &frames[at];
        at += 1;
        if at == frames.len() {
            at = 0;
        }
        frame
    })
}

/// A precomputed cycle of on-wire frames sent at a target rate, optionally in
/// bursts with a gap after each, for a fixed count, for a time limit or
/// continuously (see [`TxCount`]). One `TxPattern` corresponds to one
/// `[[tx.streams]]` entry in one-shot mode, or one OTG `Flow` in
/// daemon mode; the frames of its table may differ in length.
#[derive(Debug)]
pub struct TxPattern {
    count: TxCount,
    burst: Option<Burst>,
    /// Per-flow counters, kept alongside the port-wide counters the
    /// `TxWorker` already updates. Only used in daemon mode, where OTG
    /// flow metrics must be reported separately from port metrics.
    flow_counters: Option<Arc<PortCounters>>,
    handle: PatternHandle,
}

impl TxPattern {
    /// A pattern that always sends the same, single frame (the
    /// one-shot mode case: `StreamSpec::build_frame()` is called once
    /// per `[[tx.streams]]` entry).
    pub fn single(frame: impl Into<TxFrame>, count: TxCount, rate: Option<Rate>) -> Self {
        Self::new(vec![frame.into()], count, rate, None)
    }

    /// A pattern that cycles through several precomputed frame
    /// variants (daemon mode: an OTG Flow whose header fields vary
    /// across packets).
    pub fn cycle(
        frames: Vec<impl Into<TxFrame>>,
        count: TxCount,
        rate: Option<Rate>,
        flow_counters: Arc<PortCounters>,
    ) -> Self {
        let frames = frames.into_iter().map(Into::into).collect();
        Self::new(frames, count, rate, Some(flow_counters))
    }

    fn new(
        frames: Vec<TxFrame>,
        count: TxCount,
        rate: Option<Rate>,
        flow_counters: Option<Arc<PortCounters>>,
    ) -> Self {
        Self {
            count,
            burst: None,
            flow_counters,
            handle: PatternHandle {
                stop: StopFlag::new(),
                pause: PauseFlag::new(),
                table: Arc::new(Mutex::new(Some(PatternTable { frames, rate }))),
            },
        }
    }

    /// Sends the pattern in bursts of `packets` frames, waiting `gap` after
    /// each.
    pub fn with_burst(self, packets: NonZeroU32, gap: Duration) -> Self {
        Self {
            burst: Some(Burst { packets, gap }),
            ..self
        }
    }

    pub fn handle(&self) -> PatternHandle {
        self.handle.clone()
    }

    #[cfg(test)]
    pub fn frame_count(&self) -> usize {
        self.handle.frame_count()
    }

    #[cfg(test)]
    pub fn rate(&self) -> Option<Rate> {
        self.handle.table.lock().unwrap().as_ref().unwrap().rate
    }

    #[cfg(test)]
    fn set_rate(&mut self, rate: Option<Rate>) {
        self.handle.table.lock().unwrap().as_mut().unwrap().rate = rate;
    }

    #[cfg(test)]
    pub fn count(&self) -> TxCount {
        self.count
    }

    /// Frames of each burst and the gap after them.
    #[cfg(test)]
    pub fn burst(&self) -> Option<(u32, Duration)> {
        self.burst.map(|b| (b.packets.get(), b.gap))
    }

    /// Frames the table has room for.
    #[cfg(test)]
    pub fn table_capacity(&self) -> usize {
        let table = self.handle.table.lock().unwrap();
        table.as_ref().map_or(0, |table| table.frames.capacity())
    }

    #[cfg(test)]
    pub fn frame_at(&self, i: usize) -> Vec<u8> {
        self.handle.table.lock().unwrap().as_ref().unwrap().frames[i].to_bytes()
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
                TxCount::Time(_) | TxCount::Continuous => None,
            },
        }
    }

    /// Size of the next burst to ask the pacer for.
    fn want(&self) -> u64 {
        self.remaining
            .map_or(BURST_LEN as u64, |r| r.min(BURST_LEN as u64))
    }

    /// Whether every frame of a fixed count has been handed over.
    fn is_complete(&self) -> bool {
        self.remaining == Some(0)
    }

    /// Completes a pattern whose time is over, for good.
    fn finish(&mut self) {
        self.remaining = Some(0);
    }

    fn advance(&mut self, n: u64) {
        self.handed_over += n;
        if let Some(r) = self.remaining.as_mut() {
            *r -= n;
        }
    }
}

/// Closes the queue when dropped, however the worker ends.
struct CloseOnExit<'a>(&'a PatternQueue);

impl Drop for CloseOnExit<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// What a [`TxWorker`] keeps of one pattern it has taken from its queue.
struct Entry {
    /// Position in the order the patterns were added in, for the log.
    number: usize,
    pattern: TxPattern,
    progress: Progress,
    pacer: Pacer,
    /// Since when the pattern is not being sent.
    away_since: Instant,
}

impl Entry {
    fn new(number: usize, pattern: TxPattern) -> Self {
        // A pattern stopped before it is taken may have been freed already.
        let (period, rate) = pattern
            .handle
            .table
            .lock()
            .unwrap()
            .as_ref()
            .map_or((0, None), |table| (table.frames.len(), table.rate));
        trace!(
            "Tx pattern #{number}: {:?}, period {period}.",
            pattern.count
        );
        Self {
            number,
            away_since: Instant::now(),
            progress: Progress::new(pattern.count),
            pacer: Pacer::new(rate),
            pattern,
        }
    }

    fn state(&self) -> PatternState {
        PatternState {
            complete: self.progress.is_complete(),
            paused: self.pattern.handle.pause.is_paused(),
        }
    }
}

/// Why a [`TxWorker`] ended without failing.
#[derive(Debug, PartialEq, Eq)]
enum End {
    Finished,
    /// The queue never held a pattern.
    NothingToSend,
    Interrupted,
}

/// Why [`TxWorker::send_pattern`] returned.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Every frame of a fixed count was handed to the port.
    Completed,
    Interrupted,
    /// The pattern's own stop was requested.
    Stopped,
    /// The queue changed, so the choice of the pattern is to be made again.
    Changed,
}

/// What the choice of the pattern to send depends on.
#[derive(Debug, Clone, Copy)]
struct PatternState {
    /// Every frame of a fixed count has been handed over.
    complete: bool,
    paused: bool,
}

/// What a [`TxWorker`] does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selection {
    /// Send the pattern with this index.
    Send(usize),
    /// Nothing can be sent until a pattern is resumed or stopped.
    Wait,
    Finished,
}

/// Selects from the patterns in sending order.
fn select(states: impl IntoIterator<Item = PatternState>) -> Selection {
    let mut waiting = false;
    for (i, state) in states.into_iter().enumerate() {
        if state.paused {
            waiting = true;
        } else if !state.complete {
            return Selection::Send(i);
        }
    }
    if waiting {
        Selection::Wait
    } else {
        Selection::Finished
    }
}

/// Sends the patterns of its queue, one at a time: always the first in
/// sending order that is neither paused, stopped nor complete. It ends when
/// every pattern is stopped, or complete and not paused.
pub struct TxWorker<P: Port> {
    port: Arc<RwLock<P>>,
    queue: PatternQueue,
    stop: StopFlag,
    counters: Arc<PortCounters>,
}

impl<P: Port> TxWorker<P> {
    pub fn new(
        port: Arc<RwLock<P>>,
        queue: PatternQueue,
        stop: StopFlag,
        counters: Arc<PortCounters>,
    ) -> Self {
        Self {
            port,
            queue,
            stop,
            counters,
        }
    }

    /// Sends one pattern at its rate until its count is used up, `interrupted`
    /// returns `true`, the pattern is stopped (returning at once if that
    /// happened before) or the queue changes. Adds the frames really sent to
    /// `total` (also when it fails part way).
    fn send_pattern(
        &self,
        entry: &mut Entry,
        total: &mut u64,
        interrupted: impl Fn() -> bool,
    ) -> Result<Outcome> {
        let Entry {
            pattern,
            progress,
            pacer,
            away_since,
            ..
        } = entry;
        // Held until this returns, which `SignaledStop::wait_and_free` waits
        // for.
        let table = pattern.handle.table.lock().unwrap();
        let Some(PatternTable { frames, rate }) = table.as_ref() else {
            return Ok(Outcome::Stopped);
        };
        // Or the frames of the time away would go out in a burst.
        pacer.skip(away_since.elapsed());
        // An update may have changed it. After the skip, so that the time away
        // does not count here either.
        pacer.set_rate(*rate, Instant::now());
        let outcome = loop {
            if progress.is_complete() {
                break Outcome::Completed;
            }
            if interrupted() {
                break Outcome::Interrupted;
            }
            if pattern.handle.stop.is_signaled() {
                break Outcome::Stopped;
            }
            if self.queue.changed() {
                break Outcome::Changed;
            }
            // Without a gap the bursts make no difference to the sending.
            let gapped = pattern.burst.filter(|burst| !burst.gap.is_zero());
            let want = gapped.map_or(progress.want(), |burst| {
                progress.want().min(burst.room(progress.handed_over))
            });
            let lens = next_frames(frames, progress.handed_over, want as usize).map(TxFrame::len);
            let limit = match pattern.count {
                TxCount::Time(limit) => Some(limit),
                TxCount::Fixed(_) | TxCount::Continuous => None,
            };
            let (n, over) = pacer.grant_until(limit, lens);
            if n > 0 {
                *total += self.send_next_burst(pattern, frames, n, progress)?;
                if let Some(burst) = gapped
                    && burst.room(progress.handed_over) == u64::from(burst.packets.get())
                    && !progress.is_complete()
                {
                    pacer.hold(Instant::now(), burst.gap);
                }
            }
            if over {
                progress.finish();
            } else if n == 0 {
                std::hint::spin_loop();
            }
        };
        *away_since = Instant::now();
        Ok(outcome)
    }

    /// Sends the patterns of the queue until all are done or `interrupted`
    /// returns `true`, adding the frames really sent to `total`.
    fn send_queue(&self, total: &mut u64, interrupted: impl Fn() -> bool) -> Result<End> {
        let _close = CloseOnExit(&self.queue);
        let mut entries = Vec::new();
        let mut taken = 0;
        loop {
            match self.queue.select(&mut entries, &mut taken) {
                Selection::Send(i) => {
                    let entry = &mut entries[i];
                    let number = entry.number;
                    let outcome = self
                        .send_pattern(entry, total, &interrupted)
                        .with_context(|| format!("Tx pattern #{number}"))?;
                    if outcome == Outcome::Interrupted {
                        return Ok(End::Interrupted);
                    }
                }
                Selection::Wait => loop {
                    if interrupted() {
                        return Ok(End::Interrupted);
                    }
                    if self.queue.changed() {
                        break;
                    }
                    std::hint::spin_loop();
                },
                Selection::Finished if taken == 0 => return Ok(End::NothingToSend),
                Selection::Finished => return Ok(End::Finished),
            }
        }
    }

    /// Hands the next `n` of `frames`, the table of `pattern`, to the port and
    /// counts those it really sent, returning their number.
    fn send_next_burst(
        &self,
        pattern: &TxPattern,
        frames: &[TxFrame],
        n: usize,
        progress: &mut Progress,
    ) -> Result<u64> {
        let burst: Vec<&TxFrame> = next_frames(frames, progress.handed_over, n).collect();
        let sent = self.port.write().unwrap().send_frames(&burst)? as u64;
        progress.advance(n as u64);
        // Those sent are the first ones of the burst.
        let bytes = burst
            .iter()
            .take(sent as usize)
            .map(|frame| frame.len() as u64)
            .sum();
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
        let mut total: u64 = 0;
        let interrupted = || signal::shutdown_requested() || self.stop.is_signaled();
        match self.send_queue(&mut total, interrupted) {
            Ok(End::Finished) => info!("Tx succeed, {total} frames sent."),
            Ok(End::NothingToSend) => warn!("No streams/flows configured, nothing to send."),
            Ok(End::Interrupted) => info!("Tx interrupted, {total} frames sent."),
            Err(e) => error!("Tx failed after {total} frames total: {e:#}"),
        }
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
        /// The number of frames of every call.
        calls: Vec<usize>,
        /// Sending fails.
        fail: bool,
        /// Signaled while a burst is being sent, like a stop requested
        /// during a run.
        stop_on_send: Option<StopFlag>,
        /// A shutdown signal is raised while a burst is being sent.
        shutdown_on_send: bool,
        /// Paused while a burst is being sent, like a pause requested during a
        /// run.
        pause_on_send: Option<(PatternQueue, Vec<PatternHandle>)>,
        /// Stopped while a burst is being sent, like a stop requested during a
        /// run.
        stop_pattern_on_send: Option<(PatternQueue, PatternHandle)>,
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
        fn set_link(&mut self, _up: bool) -> Result<()> {
            unimplemented!()
        }
        fn send_frames(&mut self, frames: &[&TxFrame]) -> Result<usize> {
            self.offered.extend(frames.iter().map(|f| f.to_bytes()));
            self.calls.push(frames.len());
            if let Some((started, release)) = self.hold_next_send.take() {
                // Errors mean that the test has given up, so the port goes on.
                let _ = started.send(());
                let _ = release.lock().unwrap().recv();
            }
            if let Some(stop) = &self.stop_on_send {
                stop.signal();
            }
            if self.shutdown_on_send {
                signal::test_support::request_shutdown();
            }
            if let Some((queue, patterns)) = &self.pause_on_send {
                let mut change = queue.change();
                for pattern in patterns {
                    change.pause(pattern);
                }
            }
            if let Some((queue, pattern)) = &self.stop_pattern_on_send {
                queue.change().stop(pattern);
            }
            if self.fail {
                anyhow::bail!("the device is gone");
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
        worker_of(accepts, Vec::new())
    }

    fn worker_of(accepts: usize, patterns: Vec<TxPattern>) -> TxWorker<FakePort> {
        let port = FakePort {
            accepts,
            ..FakePort::default()
        };
        TxWorker::new(
            Arc::new(RwLock::new(port)),
            PatternQueue::new(patterns),
            StopFlag::new(),
            Arc::new(PortCounters::new()),
        )
    }

    /// A cycle of three distinct 60-byte frames.
    fn three_frames(count: TxCount, flow_counters: Arc<PortCounters>) -> TxPattern {
        let frames = (0..3).map(|i| vec![i; 60]).collect();
        TxPattern::cycle(frames, count, None, flow_counters)
    }

    fn frames_of(pattern: &TxPattern) -> Vec<TxFrame> {
        let table = pattern.handle.table.lock().unwrap();
        table.as_ref().unwrap().frames.clone()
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
                .send_pattern(
                    &mut Entry::new(0, pattern),
                    &mut total,
                    interrupted_after(100),
                )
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
            .send_pattern(
                &mut Entry::new(0, pattern),
                &mut total,
                interrupted_after(3),
            )
            .unwrap();

        assert_eq!(outcome, Outcome::Interrupted);
        assert_eq!(total, 48);
        assert_eq!(offered_frames(&worker), cycle_of(48));
    }

    #[test]
    fn nothing_is_handed_over_before_the_rate_allows_it() {
        let worker = worker(BURST_LEN);
        let mut pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        pattern.set_rate(Some(Rate::Pps(1)));
        let mut total = 0;

        let outcome = worker
            .send_pattern(
                &mut Entry::new(0, pattern),
                &mut total,
                interrupted_after(3),
            )
            .unwrap();

        assert_eq!(outcome, Outcome::Interrupted);
        assert_eq!(total, 0);
        assert_eq!(offered_frames(&worker), Vec::<u8>::new());
    }

    #[test]
    fn a_bit_rate_counts_the_bits_of_each_frame() {
        // Three frames of 60 bytes: 480 bits each.
        let mut pattern = three_frames(TxCount::Continuous, Arc::new(PortCounters::new()));
        pattern.set_rate(Some(Rate::Bps(48_000)));

        let lens = [60; 200].into_iter();
        assert_eq!(Entry::new(0, pattern).pacer.grant_at(secs(1), lens), 100);
    }

    /// An entry whose pattern, of the three frames, has been sent for `sent_for`
    /// with `frames_sent` frames granted.
    fn timed_entry(rate: Option<Rate>, sent_for: Duration, frames_sent: u128) -> Entry {
        let limit = TxCount::Time(secs(10));
        let mut pattern = three_frames(limit, Arc::new(PortCounters::new()));
        pattern.set_rate(rate);
        let mut entry = Entry::new(0, pattern);
        entry.pacer.start = entry.pacer.start.checked_sub(sent_for).unwrap();
        entry.pacer.sent = frames_sent;
        // No time away but what a test adds.
        entry.away_since = Instant::now();
        entry
    }

    /// Sends the pattern of `entry`, returning the outcome and the total.
    fn send(worker: &TxWorker<FakePort>, entry: &mut Entry) -> (Outcome, u64) {
        let mut total = 0;
        let outcome = worker
            .send_pattern(entry, &mut total, interrupted_after(3))
            .unwrap();
        (outcome, total)
    }

    #[test]
    fn a_paced_pattern_sends_exactly_the_frames_due_by_its_time_limit() {
        // 10000 frames are due in 10 s at 1000 pps.
        for past_the_end in [Duration::ZERO, Duration::from_millis(5)] {
            let worker = worker(BURST_LEN);
            let mut entry = timed_entry(Some(Rate::Pps(1000)), secs(10) + past_the_end, 9990);

            assert_eq!(send(&worker, &mut entry), (Outcome::Completed, 10));
            assert_eq!(offered_frames(&worker), cycle_of(10));
        }
    }

    #[test]
    fn a_pattern_behind_its_rate_sends_only_one_last_burst_at_its_time_limit() {
        let worker = worker(BURST_LEN);
        let mut entry = timed_entry(Some(Rate::Pps(1000)), secs(20), 0);

        assert_eq!(send(&worker, &mut entry), (Outcome::Completed, 16));
    }

    #[test]
    fn an_unpaced_pattern_ends_at_its_time_limit() {
        let timed_out = worker(BURST_LEN);
        // A second past the limit, whatever the instants of the entry.
        let mut entry = timed_entry(None, secs(11), 0);
        assert_eq!(send(&timed_out, &mut entry), (Outcome::Completed, 0));

        let running = worker(BURST_LEN);
        let mut entry = timed_entry(None, secs(1), 0);
        assert_eq!(send(&running, &mut entry), (Outcome::Interrupted, 48));
    }

    #[test]
    fn time_away_does_not_count_toward_the_time_limit() {
        let worker = worker(BURST_LEN);
        let mut entry = timed_entry(None, secs(20), 0);
        entry.away_since = entry.away_since.checked_sub(secs(15)).unwrap();

        assert_eq!(send(&worker, &mut entry), (Outcome::Interrupted, 48));
    }

    #[test]
    fn a_pattern_completed_by_its_time_limit_stays_complete() {
        let worker = worker(BURST_LEN);
        let mut entry = timed_entry(None, secs(11), 0);
        assert_eq!(send(&worker, &mut entry), (Outcome::Completed, 0));

        // As after a pause: none of the time away counts, but it has ended.
        entry.away_since = entry.away_since.checked_sub(secs(15)).unwrap();

        assert!(entry.state().complete);
        assert_eq!(send(&worker, &mut entry), (Outcome::Completed, 0));
    }

    #[test]
    fn a_time_limit_passes_while_the_pattern_is_sent() {
        let limit = TxCount::Time(Duration::from_millis(50));
        let mut pattern = three_frames(limit, Arc::new(PortCounters::new()));
        pattern.set_rate(Some(Rate::Pps(100)));
        let worker = worker(BURST_LEN);
        let deadline = Instant::now() + secs(5);
        let mut total = 0;

        let outcome = worker
            .send_pattern(&mut Entry::new(0, pattern), &mut total, || {
                Instant::now() > deadline
            })
            .unwrap();

        // The five frames due within 50 ms.
        assert_eq!((outcome, total), (Outcome::Completed, 5));
    }

    #[test]
    fn frames_are_paced_by_the_length_at_their_place_in_the_cycle() {
        let frames = [100, 300, 1000].map(|len| vec![0; len]).to_vec();
        let mut pattern = TxPattern::cycle(frames, TxCount::Continuous, None, Arc::default());
        // 1 byte a second, so that the time the test takes adds no frame.
        pattern.set_rate(Some(Rate::Bps(8)));
        let mut entry = Entry::new(0, pattern);
        let worker = worker(BURST_LEN);

        // (More bytes falling due, lengths of all frames sent by then.)
        for (bytes, expected) in [
            (150, &[100][..]),
            // 200 bytes are left, too few for the second frame.
            (150, &[100]),
            (200, &[100, 300]),
            // 1050 bytes are left, enough for the third frame only.
            (950, &[100, 300, 1000]),
        ] {
            entry.pacer.start = entry.pacer.start.checked_sub(secs(bytes)).unwrap();
            send(&worker, &mut entry);

            let port = worker.port.read().unwrap();
            let sent: Vec<usize> = port.offered.iter().map(Vec::len).collect();
            assert_eq!(sent, expected);
        }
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

    /// Frames of 60, 100 and 200 bytes.
    fn mixed_frames(count: TxCount, flow_counters: Arc<PortCounters>) -> TxPattern {
        let frames = [60, 100, 200].map(|len| vec![0; len]).to_vec();
        TxPattern::cycle(frames, count, None, flow_counters)
    }

    #[test]
    fn counts_the_bytes_of_the_frames_really_sent() {
        let worker = worker(2);
        let flow_counters = Arc::new(PortCounters::new());
        let pattern = mixed_frames(TxCount::Fixed(20), flow_counters.clone());
        let mut progress = Progress::new(pattern.count);
        let frames = frames_of(&pattern);

        // The port sends the first two of each burst: 60 and 100 bytes, then,
        // from the second frame of the cycle on, 100 and 200.
        for n in [4, 3] {
            worker
                .send_next_burst(&pattern, &frames, n, &mut progress)
                .unwrap();
        }

        for counters in [&worker.counters, &flow_counters] {
            let s = counters.snapshot();
            assert_eq!((s.tx_frames, s.tx_bytes), (4, 160 + 300));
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

    /// [`signal::test_support::in_own_process`] for the tests of this module.
    fn in_own_process(name: &str) -> bool {
        signal::test_support::in_own_process(module_path!(), name)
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
        let pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        worker_of(BURST_LEN, vec![pattern])
    }

    #[test]
    fn a_worker_whose_stop_flag_is_already_signaled_hands_nothing_to_the_port() {
        if !in_own_process("a_worker_whose_stop_flag_is_already_signaled_hands_nothing_to_the_port")
        {
            return;
        }
        let worker = worker_with_20_frames();
        worker.stop.signal();

        let worker = run_to_end(worker);

        assert_eq!(offered_frames(&worker), Vec::<u8>::new());
    }

    #[test]
    fn a_worker_whose_stop_flag_is_not_signaled_sends_its_count() {
        if !in_own_process("a_worker_whose_stop_flag_is_not_signaled_sends_its_count") {
            return;
        }
        let worker = worker_with_20_frames();

        let worker = run_to_end(worker);

        assert_eq!(offered_frames(&worker), cycle_of(20));
    }

    #[test]
    fn a_stop_flag_signaled_during_a_run_stops_the_worker_after_that_burst() {
        if !in_own_process("a_stop_flag_signaled_during_a_run_stops_the_worker_after_that_burst") {
            return;
        }
        let pattern = three_frames(TxCount::Fixed(100), Arc::new(PortCounters::new()));
        let worker = worker_of(BURST_LEN, vec![pattern]);
        worker.port.write().unwrap().stop_on_send = Some(worker.stop.clone());

        let worker = run_to_end(worker);

        assert_eq!(offered_frames(&worker), cycle_of(BURST_LEN as u8));
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call `signal`")]
    fn a_shutdown_signal_during_a_run_stops_the_worker_after_that_burst() {
        if !in_own_process("a_shutdown_signal_during_a_run_stops_the_worker_after_that_burst") {
            return;
        }
        let pattern = three_frames(TxCount::Fixed(100), Arc::new(PortCounters::new()));
        let worker = worker_of(BURST_LEN, vec![pattern]);
        worker.port.write().unwrap().shutdown_on_send = true;

        let worker = run_to_end(worker);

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
        let first = three_frames(TxCount::Fixed(100), Arc::new(PortCounters::new()));
        let first_handle = first.handle();
        let worker = worker_of(
            BURST_LEN,
            vec![first, three_other_frames(TxCount::Fixed(20))],
        );
        worker.port.write().unwrap().stop_pattern_on_send =
            Some((worker.queue.clone(), first_handle));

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
            let flow_counters = Arc::new(PortCounters::new());
            let patterns = vec![
                three_frames(TxCount::Fixed(40), flow_counters.clone()),
                three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new())),
                three_other_frames(TxCount::Fixed(20)),
            ];
            let skipped = patterns[1].handle();
            let worker = worker_of(BURST_LEN, patterns);
            if freed {
                let stopped = worker.queue.change().stop(&skipped);
                stopped.wait_and_free();
                assert_eq!(skipped.frame_count(), 0);
            } else {
                // Signaled during the first burst of the first pattern.
                worker.port.write().unwrap().stop_pattern_on_send =
                    Some((worker.queue.clone(), skipped));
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
        let flow_counters = Arc::new(PortCounters::new());
        let mut pattern = three_frames(TxCount::Continuous, flow_counters.clone());
        // Keeps a worker that ignores the stop from filling the memory.
        pattern.set_rate(Some(Rate::Pps(10_000)));
        let stop = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        let (started, start) = mpsc::channel();
        let (release, released) = mpsc::channel();
        worker.port.write().unwrap().hold_next_send = Some((started, Mutex::new(released)));
        let (port, queue) = (worker.port.clone(), worker.queue.clone());
        // Neither thread is joined: in a broken implementation they never end.
        std::thread::spawn(move || worker.run());
        start
            .recv_timeout(Duration::from_secs(5))
            .expect("the worker did not send a burst");

        let (returned, at_return) = mpsc::channel();
        let (waiter, counters) = (stop.clone(), flow_counters.clone());
        std::thread::spawn(move || {
            // The change ends before the wait, as in `WorkerFlows::stop`.
            let stopped = queue.change().stop(&waiter);
            stopped.wait_and_free();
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

        assert!(stop.table.lock().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(50));
        let offered = port.read().unwrap().offered.len() as u64;
        assert!(offered > 0);
        assert_eq!(counted, offered);
        assert_eq!(flow_counters.snapshot().tx_frames, offered);
    }

    fn resume(queue: &PatternQueue, pattern: &PatternHandle) {
        queue.change().resume(pattern);
    }

    fn pause(queue: &PatternQueue, pattern: &PatternHandle) {
        queue.change().pause(pattern);
    }

    #[test]
    fn a_paused_worker_resumes_with_the_next_frame_of_the_cycle() {
        let flow_counters = Arc::new(PortCounters::new());
        let pattern = three_frames(TxCount::Fixed(20), flow_counters.clone());
        let handle = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        worker.port.write().unwrap().pause_on_send =
            Some((worker.queue.clone(), vec![handle.clone()]));
        let calls = std::cell::Cell::new(0);
        // Resumes on the fifth check, and gives up if the loop does not end.
        let interrupted = || {
            calls.set(calls.get() + 1);
            if calls.get() == 5 {
                assert_eq!(offered_frames(&worker), cycle_of(BURST_LEN as u8));
                // Or the last burst would pause the pattern again.
                worker.port.write().unwrap().pause_on_send = None;
                resume(&worker.queue, &handle);
            }
            calls.get() > 100
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Finished);
        assert!(calls.get() >= 5, "completed while paused");
        assert_eq!(total, 20);
        assert_eq!(offered_frames(&worker), cycle_of(20));
        assert_eq!(flow_counters.snapshot().tx_frames, 20);
    }

    #[test]
    fn a_resumed_rate_limited_pattern_goes_on_at_its_rate_without_a_burst() {
        let mut pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        pattern.set_rate(Some(Rate::Pps(10)));
        let handle = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        worker.port.write().unwrap().pause_on_send =
            Some((worker.queue.clone(), vec![handle.clone()]));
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
                    resume(&worker.queue, &handle);
                }
                _ => {}
            }
            resumed.get().is_some_and(|(_, before)| sent > before) || Instant::now() > deadline
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Interrupted);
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
        let pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        let handle = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        pause(&worker.queue, &handle);
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted_after(3)).unwrap();

        assert_eq!(end, End::Interrupted);
        assert_eq!(total, 0);
        assert_eq!(offered_frames(&worker), Vec::<u8>::new());
    }

    #[test]
    fn a_paused_worker_leaves_a_stopped_pattern_and_stays_paused() {
        let stopped = three_frames(TxCount::Fixed(100), Arc::new(PortCounters::new()));
        let next = three_other_frames(TxCount::Fixed(20));
        let (stopped_handle, next_handle) = (stopped.handle(), next.handle());
        let worker = worker_of(BURST_LEN, vec![stopped, next]);
        worker.port.write().unwrap().pause_on_send = Some((
            worker.queue.clone(),
            vec![stopped_handle.clone(), next_handle.clone()],
        ));
        // Stops the first pattern once the worker is paused, resumes the other
        // later, and gives up if the loop does not end.
        let calls = std::cell::Cell::new(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            if calls.get() == 5 {
                worker.port.write().unwrap().pause_on_send = None;
                let stopped = worker.queue.change().stop(&stopped_handle);
                // Or the wait below would never return.
                assert!(
                    stopped_handle.table.try_lock().is_ok(),
                    "the paused worker holds the frames"
                );
                stopped.wait_and_free();
            }
            if calls.get() == 15 {
                // Only the handle of the test still shares the frame table.
                assert_eq!(
                    Arc::strong_count(&stopped_handle.table),
                    1,
                    "the worker still has the stopped pattern"
                );
                assert_eq!(offered_frames(&worker), cycle_of(BURST_LEN as u8));
                resume(&worker.queue, &next_handle);
            }
            calls.get() > 100
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Finished);
        assert!(calls.get() >= 15, "completed while paused");
        let expected = [cycle_of(BURST_LEN as u8), other_cycle_of(20)].concat();
        assert_eq!(offered_frames(&worker), expected);
    }

    /// Patterns A (the frames of [`three_frames`]) and B (those of
    /// [`three_other_frames`]) with their handles and counters.
    fn a_and_b(
        a: TxCount,
        b: TxCount,
    ) -> (Vec<TxPattern>, [PatternHandle; 2], [Arc<PortCounters>; 2]) {
        let counters = [Arc::new(PortCounters::new()), Arc::new(PortCounters::new())];
        let mut second = three_other_frames(b);
        second.flow_counters = Some(counters[1].clone());
        let patterns = vec![three_frames(a, counters[0].clone()), second];
        let handles = [patterns[0].handle(), patterns[1].handle()];
        (patterns, handles, counters)
    }

    #[test]
    fn pausing_the_pattern_being_sent_lets_the_next_one_go_on() {
        let (patterns, [a, _], [a_counters, b_counters]) =
            a_and_b(TxCount::Fixed(100), TxCount::Fixed(20));
        let worker = worker_of(BURST_LEN, patterns);
        worker.port.write().unwrap().pause_on_send = Some((worker.queue.clone(), vec![a.clone()]));
        let while_paused = [cycle_of(BURST_LEN as u8), other_cycle_of(20)].concat();
        let calls = std::cell::Cell::new(0);
        // Checks of the worker since all it can send while A is paused went out.
        let waiting = std::cell::Cell::new(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            let sent = offered_frames(&worker).len();
            if sent >= BURST_LEN {
                worker.port.write().unwrap().pause_on_send = None;
            }
            if sent == while_paused.len() {
                waiting.set(waiting.get() + 1);
                if waiting.get() == 10 {
                    assert_eq!(offered_frames(&worker), while_paused);
                    resume(&worker.queue, &a);
                }
            }
            calls.get() > 1000
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Finished);
        assert!(waiting.get() >= 10, "did not wait for the paused pattern");
        let rest = cycle_of(100).split_off(BURST_LEN);
        assert_eq!(offered_frames(&worker), [while_paused, rest].concat());
        assert_eq!(a_counters.snapshot().tx_frames, 100);
        assert_eq!(b_counters.snapshot().tx_frames, 20);
        assert_eq!(total, 120);
    }

    #[test]
    fn resuming_an_earlier_pattern_takes_the_turn_back_after_the_burst() {
        let (patterns, [a, _], [a_counters, b_counters]) =
            a_and_b(TxCount::Fixed(40), TxCount::Fixed(40));
        let worker = worker_of(BURST_LEN, patterns);
        pause(&worker.queue, &a);
        let calls = std::cell::Cell::new(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            // During the first burst of B, seen at the next check.
            if offered_frames(&worker).len() == BURST_LEN && a.is_paused() {
                resume(&worker.queue, &a);
            }
            offered_frames(&worker).len() > 80 || calls.get() > 1000
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Finished);
        let b = other_cycle_of(40);
        let expected = [&b[..BURST_LEN], &cycle_of(40), &b[BURST_LEN..]].concat();
        assert_eq!(offered_frames(&worker), expected);
        assert_eq!(a_counters.snapshot().tx_frames, 40);
        assert_eq!(b_counters.snapshot().tx_frames, 40);
    }

    #[test]
    fn a_pattern_paused_while_waiting_its_turn_is_passed_over() {
        let patterns: Vec<TxPattern> = [0, 10, 20]
            .into_iter()
            .map(|first| {
                let frames = (first..first + 3).map(|i| vec![i; 60]).collect();
                TxPattern::cycle(frames, TxCount::Fixed(40), None, Arc::default())
            })
            .collect();
        let b = patterns[1].handle();
        let worker = worker_of(BURST_LEN, patterns);
        let of = |first: u8| -> Vec<u8> { cycle_of(40).iter().map(|i| i + first).collect() };
        let paused = std::cell::Cell::new(false);
        let calls = std::cell::Cell::new(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            let sent = offered_frames(&worker).len();
            if sent == BURST_LEN && !paused.replace(true) {
                pause(&worker.queue, &b);
            }
            // All but B is out.
            if sent == 80 && b.is_paused() {
                resume(&worker.queue, &b);
            }
            calls.get() > 1000
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Finished);
        assert_eq!(offered_frames(&worker), [of(0), of(20), of(10)].concat());
    }

    #[test]
    fn pausing_a_complete_pattern_disturbs_nothing_and_keeps_the_worker_running() {
        let (patterns, [a, _], _) = a_and_b(TxCount::Fixed(16), TxCount::Fixed(40));
        let worker = worker_of(BURST_LEN, patterns);
        let paused = std::cell::Cell::new(false);
        let calls = std::cell::Cell::new(0);
        // Checks of the worker since all frames of B went out.
        let waiting = std::cell::Cell::new(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            let sent = offered_frames(&worker).len();
            // A is complete and B is being sent.
            if sent == 2 * BURST_LEN && !paused.replace(true) {
                pause(&worker.queue, &a);
            }
            if sent == 56 {
                waiting.set(waiting.get() + 1);
                if waiting.get() == 10 {
                    resume(&worker.queue, &a);
                }
            }
            calls.get() > 1000
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert!(paused.get(), "never paused");
        assert_eq!(end, End::Finished);
        assert!(waiting.get() >= 10, "did not wait for the paused pattern");
        let expected = [cycle_of(16), other_cycle_of(40)].concat();
        assert_eq!(offered_frames(&worker), expected);
    }

    #[test]
    fn a_pattern_paused_during_its_last_burst_keeps_the_worker_running() {
        for stop in [false, true] {
            let pattern = three_frames(TxCount::Fixed(16), Arc::new(PortCounters::new()));
            let handle = pattern.handle();
            let worker = worker_of(BURST_LEN, vec![pattern]);
            worker.port.write().unwrap().pause_on_send =
                Some((worker.queue.clone(), vec![handle.clone()]));
            let calls = std::cell::Cell::new(0);
            let interrupted = || {
                calls.set(calls.get() + 1);
                if calls.get() == 10 {
                    if stop {
                        worker.queue.change().stop(&handle);
                    } else {
                        resume(&worker.queue, &handle);
                    }
                }
                calls.get() > 1000
            };
            let mut total = 0;

            let end = worker.send_queue(&mut total, interrupted).unwrap();

            assert_eq!(end, End::Finished, "stop: {stop}");
            assert!(calls.get() >= 10, "stop {stop}: ended while paused");
            assert_eq!(offered_frames(&worker), cycle_of(16), "stop: {stop}");
        }
    }

    fn offered_of_b(worker: &TxWorker<FakePort>) -> usize {
        offered_frames(worker).iter().filter(|f| **f >= 10).count()
    }

    #[test]
    fn a_pattern_left_for_an_earlier_one_keeps_its_credit_and_accrues_no_more() {
        let (mut patterns, [a, _], _) = a_and_b(TxCount::Fixed(16), TxCount::Fixed(100));
        patterns[1].set_rate(Some(Rate::Pps(10)));
        let worker = worker_of(BURST_LEN, patterns);
        pause(&worker.queue, &a);
        let calls = std::cell::Cell::new(0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let interrupted = || {
            calls.set(calls.get() + 1);
            match calls.get() {
                // B has the worker: five frames fall due, and A takes over
                // before they are sent.
                1 => {
                    std::thread::sleep(Duration::from_millis(500));
                    resume(&worker.queue, &a);
                }
                // The worker is away from B for four intervals.
                2 => std::thread::sleep(Duration::from_millis(400)),
                _ => {}
            }
            offered_of_b(&worker) > 0 || Instant::now() > deadline
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Interrupted);
        assert_eq!(offered_frames(&worker)[..16], cycle_of(16));
        let sent = offered_of_b(&worker);
        assert!((5..=6).contains(&sent), "sent {sent} frames of B");
    }

    #[test]
    fn a_pattern_reached_late_does_not_burst_for_the_time_it_waited() {
        let (mut patterns, _, _) = a_and_b(TxCount::Fixed(16), TxCount::Fixed(100));
        patterns[1].set_rate(Some(Rate::Pps(10)));
        let worker = worker_of(BURST_LEN, patterns);
        let calls = std::cell::Cell::new(0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let interrupted = || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                std::thread::sleep(Duration::from_millis(500));
            }
            offered_of_b(&worker) > 0 || Instant::now() > deadline
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Interrupted);
        let sent = offered_of_b(&worker);
        assert!((1..=2).contains(&sent), "sent {sent} frames of B");
    }

    fn add(queue: &PatternQueue, patterns: Vec<TxPattern>) {
        assert!(queue.change().add(patterns).is_ok());
    }

    #[test]
    fn a_pattern_added_to_a_running_worker_is_sent_after_the_others() {
        let (patterns, _, _) = a_and_b(TxCount::Fixed(40), TxCount::Fixed(20));
        let worker = worker_of(BURST_LEN, patterns);
        let frames = (20..23).map(|i| vec![i; 60]).collect();
        let added = std::cell::Cell::new(Some(TxPattern::cycle(
            frames,
            TxCount::Fixed(20),
            None,
            Arc::default(),
        )));
        let calls = std::cell::Cell::new(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            if offered_frames(&worker).len() == BURST_LEN
                && let Some(pattern) = added.take()
            {
                add(&worker.queue, vec![pattern]);
            }
            offered_frames(&worker).len() > 80 || calls.get() > 1000
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        assert_eq!(end, End::Finished);
        let c: Vec<u8> = cycle_of(20).iter().map(|i| i + 20).collect();
        let expected = [cycle_of(40), other_cycle_of(20), c].concat();
        assert_eq!(offered_frames(&worker), expected);
        assert_eq!(total, 80);
    }

    #[test]
    fn a_pattern_added_while_all_are_paused_is_sent_at_once() {
        let pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        let a = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        pause(&worker.queue, &a);
        let added = std::cell::Cell::new(Some(three_other_frames(TxCount::Fixed(20))));
        let calls = std::cell::Cell::new(0);
        let interrupted = || {
            calls.set(calls.get() + 1);
            if calls.get() == 5
                && let Some(pattern) = added.take()
            {
                assert_eq!(offered_frames(&worker), Vec::<u8>::new());
                add(&worker.queue, vec![pattern]);
            }
            calls.get() > 100
        };
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted).unwrap();

        // Waits for the paused pattern afterwards.
        assert_eq!(end, End::Interrupted);
        assert_eq!(offered_frames(&worker), other_cycle_of(20));
    }

    #[test]
    fn an_ended_worker_takes_no_more_changes() {
        if !in_own_process("an_ended_worker_takes_no_more_changes") {
            return;
        }
        for reason in ["finished", "stop flag", "send error"] {
            let pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
            let handle = pattern.handle();
            let worker = worker_of(BURST_LEN, vec![pattern]);
            match reason {
                "stop flag" => worker.stop.signal(),
                "send error" => worker.port.write().unwrap().fail = true,
                _ => {}
            }

            let worker = run_to_end(worker);

            let mut change = worker.queue.change();
            let (patterns, [a, b], _) = a_and_b(TxCount::Fixed(1), TxCount::Fixed(1));
            let handed_back = change.add(patterns).expect_err(reason);
            let ids: Vec<bool> = handed_back
                .iter()
                .zip([&a, &b])
                .map(|(p, h)| Arc::ptr_eq(&p.handle.table, &h.table))
                .collect();
            assert_eq!(ids, [true, true], "{reason}");
            assert!(!change.pause(&handle), "{reason}");
            assert!(!handle.is_paused(), "{reason}");
        }
    }

    #[test]
    fn an_ended_worker_leaves_a_paused_pattern_paused() {
        if !in_own_process("an_ended_worker_leaves_a_paused_pattern_paused") {
            return;
        }
        let worker = worker_with_20_frames();
        let pattern = three_other_frames(TxCount::Fixed(20));
        let handle = pattern.handle();
        pause(&worker.queue, &handle);
        add(&worker.queue, vec![pattern]);
        worker.stop.signal();

        let worker = run_to_end(worker);

        assert!(!worker.queue.change().resume(&handle));
        assert!(handle.is_paused());
    }

    #[test]
    fn a_worker_whose_patterns_are_all_paused_sends_nothing_until_its_stop_flag() {
        if !in_own_process(
            "a_worker_whose_patterns_are_all_paused_sends_nothing_until_its_stop_flag",
        ) {
            return;
        }
        let (patterns, [a, b], _) = a_and_b(TxCount::Fixed(20), TxCount::Continuous);
        let worker = worker_of(BURST_LEN, patterns);
        pause(&worker.queue, &a);
        pause(&worker.queue, &b);
        let stop = worker.stop.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            stop.signal();
        });

        let worker = run_to_end(worker);

        assert!(worker.stop.is_signaled(), "ended before the stop");
        stopper.join().unwrap();
        assert_eq!(offered_frames(&worker), Vec::<u8>::new());
    }

    /// Runs the worker on a thread; the receiver gets a message once it has
    /// ended. Not joined: a worker that does not end never returns.
    fn run_in_background(worker: TxWorker<FakePort>) -> mpsc::Receiver<()> {
        let (ended, end) = mpsc::channel();
        std::thread::spawn(move || {
            worker.run();
            // The receiver is gone only if the test has already failed.
            let _ = ended.send(());
        });
        end
    }

    #[test]
    fn a_resume_and_an_addition_made_together_take_effect_at_once() {
        if !in_own_process("a_resume_and_an_addition_made_together_take_effect_at_once") {
            return;
        }
        // B is sent in one burst, after which the worker selects again without
        // having been told of a change.
        let (patterns, [a, _], _) = a_and_b(TxCount::Fixed(20), TxCount::Fixed(16));
        let worker = worker_of(BURST_LEN, patterns);
        pause(&worker.queue, &a);
        let (started, start) = mpsc::channel();
        let (release, released) = mpsc::channel();
        worker.port.write().unwrap().hold_next_send = Some((started, Mutex::new(released)));
        let (port, queue) = (worker.port.clone(), worker.queue.clone());
        let end = run_in_background(worker);
        start
            .recv_timeout(Duration::from_secs(5))
            .expect("the worker did not send a burst");

        let mut change = queue.change();
        let frames = (20..23).map(|i| vec![i; 60]).collect();
        let c = TxPattern::cycle(frames, TxCount::Fixed(20), None, Arc::default());
        assert!(change.add(vec![c]).is_ok());
        release
            .send(())
            .expect("the port no longer holds the burst");
        // Time for the worker to select and go on to C, if it could.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(port.read().unwrap().offered.len(), 16);
        change.resume(&a);
        drop(change);

        end.recv_timeout(Duration::from_secs(5))
            .expect("the worker did not end");
        let offered: Vec<u8> = port.read().unwrap().offered.iter().map(|f| f[0]).collect();
        let c: Vec<u8> = cycle_of(20).iter().map(|i| i + 20).collect();
        assert_eq!(offered, [other_cycle_of(16), cycle_of(20), c].concat());
    }

    #[test]
    fn patterns_stopped_together_are_not_sent_when_the_current_one_is_left() {
        if !in_own_process("patterns_stopped_together_are_not_sent_when_the_current_one_is_left") {
            return;
        }
        let (patterns, [a, b], _) = a_and_b(TxCount::Fixed(100), TxCount::Fixed(20));
        let worker = worker_of(BURST_LEN, patterns);
        let (started, start) = mpsc::channel();
        let (release, released) = mpsc::channel();
        worker.port.write().unwrap().hold_next_send = Some((started, Mutex::new(released)));
        let (port, queue) = (worker.port.clone(), worker.queue.clone());
        let end = run_in_background(worker);
        start
            .recv_timeout(Duration::from_secs(5))
            .expect("the worker did not send a burst");

        let mut change = queue.change();
        let _stopped_a = change.stop(&a);
        release
            .send(())
            .expect("the port no longer holds the burst");
        // Time for the worker to leave A and go on to B, if it could.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(port.read().unwrap().offered.len(), BURST_LEN);
        let _stopped_b = change.stop(&b);
        drop(change);

        end.recv_timeout(Duration::from_secs(5))
            .expect("the worker did not end");
        assert_eq!(port.read().unwrap().offered.len(), BURST_LEN);
    }

    #[test]
    fn a_worker_without_patterns_ends_with_nothing_to_send() {
        let worker = worker(BURST_LEN);
        let mut total = 0;

        let end = worker.send_queue(&mut total, interrupted_after(3)).unwrap();

        assert_eq!(end, End::NothingToSend);
        assert!(worker.queue.change().add(Vec::new()).is_err());
    }

    #[test]
    fn selecting_the_end_closes_the_queue_at_once() {
        for (count, paused, expected) in [
            (1, false, Selection::Send(0)),
            (1, true, Selection::Wait),
            (0, false, Selection::Finished),
        ] {
            let pattern = three_frames(TxCount::Fixed(count), Arc::new(PortCounters::new()));
            let handle = pattern.handle();
            let queue = PatternQueue::new(vec![pattern]);
            if paused {
                pause(&queue, &handle);
            }

            let selection = queue.select(&mut Vec::new(), &mut 0);

            assert_eq!(selection, expected);
            let added = queue
                .change()
                .add(vec![three_other_frames(TxCount::Fixed(1))]);
            let handed_back = added.err().map(|patterns| patterns.len());
            let closed = expected == Selection::Finished;
            assert_eq!(handed_back, closed.then_some(1), "{expected:?}");
        }
    }

    #[test]
    fn a_stop_flag_ends_a_paused_worker() {
        if !in_own_process("a_stop_flag_ends_a_paused_worker") {
            return;
        }
        let pattern = three_frames(TxCount::Fixed(20), Arc::new(PortCounters::new()));
        let handle = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        pause(&worker.queue, &handle);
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
    fn the_first_pattern_that_can_be_sent_is_selected() {
        let state = |c: char| PatternState {
            complete: c == 'c' || c == 'C',
            paused: c == 'p' || c == 'C',
        };
        // ready, complete, paused; C is complete and also paused.
        for (states, expected) in [
            ("r", Selection::Send(0)),
            ("rr", Selection::Send(0)),
            ("cpCrr", Selection::Send(3)),
            ("p", Selection::Wait),
            ("C", Selection::Wait),
            ("cpc", Selection::Wait),
            ("", Selection::Finished),
            ("c", Selection::Finished),
        ] {
            assert_eq!(select(states.chars().map(state)), expected, "{states:?}");
        }
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// The lengths of `n` frames of 60 bytes.
    fn lens_of(n: usize) -> impl Iterator<Item = usize> {
        std::iter::repeat_n(60, n)
    }

    #[test]
    fn credit_accrues_with_time() {
        assert_eq!(credit(Duration::ZERO, 100, 0), 0);
        assert_eq!(credit(secs(1), 100, 0), 100);
        assert_eq!(credit(Duration::from_millis(500), 100, 40), 10);
    }

    #[test]
    fn credit_never_underflows_when_ahead_of_schedule() {
        assert_eq!(credit(Duration::from_millis(100), 100, 50), 0);
    }

    #[test]
    fn a_rate_below_one_frame_a_second_accrues_over_several() {
        // Half a frame of 480 bits per second.
        let mut pacer = Pacer::new(Some(Rate::Bps(240)));
        assert_eq!(pacer.grant_at(secs(1), lens_of(16)), 0);
        assert_eq!(pacer.grant_at(secs(10), lens_of(16)), 5);
    }

    #[test]
    fn frames_are_granted_as_the_bits_of_each_allow() {
        let mut pacer = Pacer::new(Some(Rate::Bps(8_000)));
        let cycle = |from| [60, 1514].into_iter().cycle().skip(from).take(100);
        // 80000 bits: six pairs of 12592 bits and one more frame of 480.
        assert_eq!(pacer.grant_at(secs(10), cycle(0)), 13);
        // 160000 bits, 76032 of them used: six more pairs.
        assert_eq!(pacer.grant_at(secs(20), cycle(13)), 12);
        assert_eq!(pacer.sent, 76032 + 6 * 12592);
    }

    #[test]
    fn a_frame_not_yet_due_holds_back_the_ones_after_it() {
        let mut pacer = Pacer::new(Some(Rate::Bps(8_000)));
        assert_eq!(pacer.grant_at(secs(1), [1514, 60].into_iter()), 0);
    }

    #[test]
    fn a_line_rate_of_100_gbit_sends_148809523_smallest_frames_a_second() {
        let mut pacer = Pacer {
            // All but the last, at 84 bytes each on the wire.
            sent: 148_809_522 * 672,
            ..Pacer::new(Some(Rate::LineBps(100_000_000_000)))
        };
        assert_eq!(pacer.grant_at(secs(1), lens_of(16)), 1);
    }

    fn millis(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn nothing_is_granted_until_the_gap_is_over() {
        let mut pacer = Pacer::new(None);
        let now = pacer.start;
        pacer.hold(now, secs(1));
        assert_eq!(pacer.grant_now(now + millis(999), lens_of(16)), 0);
        assert_eq!(pacer.grant_now(now + secs(1), lens_of(16)), 16);
    }

    #[test]
    fn a_gap_comes_on_top_of_the_time_of_the_rate() {
        // On schedule after 10 s.
        let mut pacer = Pacer {
            sent: 100,
            ..Pacer::new(Some(Rate::Pps(10)))
        };
        let now = pacer.start + secs(10);
        pacer.hold(now, secs(1));
        assert_eq!(pacer.grant_now(now + millis(1099), lens_of(16)), 0);
        assert_eq!(pacer.grant_now(now + millis(1100), lens_of(16)), 1);
    }

    #[test]
    fn a_gap_holds_a_pattern_behind_its_rate_and_accrues_no_credit() {
        // 100 frames behind.
        let mut pacer = Pacer::new(Some(Rate::Pps(10)));
        let now = pacer.start + secs(10);
        pacer.hold(now, secs(1));
        assert_eq!(pacer.grant_now(now + millis(500), lens_of(200)), 0);
        assert_eq!(pacer.grant_now(now + secs(1), lens_of(200)), 100);
    }

    #[test]
    fn time_away_does_not_shorten_a_gap() {
        for rate in [None, Some(Rate::Pps(1000))] {
            let mut pacer = Pacer::new(rate);
            let now = pacer.start + secs(1);
            pacer.hold(now, secs(1));
            pacer.skip(secs(10));
            assert_eq!(
                pacer.grant_now(now + millis(10_999), lens_of(16)),
                0,
                "{rate:?}"
            );
            assert_eq!(
                pacer.grant_now(now + millis(11_001), lens_of(16)),
                16,
                "{rate:?}"
            );
        }
    }

    /// Frames of 60 bytes, one of each of `ids`.
    fn frames_with(ids: std::ops::Range<u8>) -> Vec<TxFrame> {
        ids.map(|i| vec![i; 60].into()).collect()
    }

    /// Runs `worker` in the background and updates the pattern of `handle`
    /// while the worker is in its first burst. Returns once the update has,
    /// with the receiver that hears of the end of the worker.
    fn update_while_sending(
        worker: TxWorker<FakePort>,
        handle: &PatternHandle,
        update: PatternUpdate,
    ) -> mpsc::Receiver<()> {
        let (started, start) = mpsc::channel();
        let (release, released) = mpsc::channel();
        worker.port.write().unwrap().hold_next_send = Some((started, Mutex::new(released)));
        let queue = worker.queue.clone();
        let end = run_in_background(worker);
        start
            .recv_timeout(secs(5))
            .expect("the worker did not send a burst");

        let (updated, update_end) = mpsc::channel();
        let (updater_queue, handle) = (queue.clone(), handle.clone());
        std::thread::spawn(move || {
            updater_queue.change().update(&handle, update);
            // The receiver is gone only if the test has already failed.
            let _ = updated.send(());
        });
        let deadline = Instant::now() + secs(5);
        while !queue.has_changed() {
            assert!(Instant::now() < deadline, "the change was not flagged");
            std::thread::yield_now();
        }
        release
            .send(())
            .expect("the port no longer holds the burst");
        update_end
            .recv_timeout(secs(5))
            .expect("the update did not return");
        end
    }

    #[test]
    fn an_updated_pattern_goes_on_with_the_new_frames_at_its_place() {
        if !in_own_process("an_updated_pattern_goes_on_with_the_new_frames_at_its_place") {
            return;
        }
        let flow_counters = Arc::new(PortCounters::new());
        let pattern = three_frames(TxCount::Fixed(40), flow_counters.clone());
        let handle = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        let port = worker.port.clone();
        let update = PatternUpdate {
            frames: Some(frames_with(10..16)),
            rate: None,
        };

        let end = update_while_sending(worker, &handle, update);

        end.recv_timeout(secs(5)).expect("the worker did not end");
        let offered: Vec<u8> = port.read().unwrap().offered.iter().map(|f| f[0]).collect();
        let new: Vec<u8> = (16..40).map(|i| 10 + i % 6).collect();
        assert_eq!(offered, [cycle_of(16), new].concat());
        assert_eq!(flow_counters.snapshot().tx_frames, 40);
    }

    #[test]
    fn a_rate_update_takes_effect_on_the_running_pattern_and_keeps_its_frames() {
        if !in_own_process("a_rate_update_takes_effect_on_the_running_pattern_and_keeps_its_frames")
        {
            return;
        }
        let pattern = three_frames(TxCount::Fixed(40), Arc::default());
        let handle = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        let port = worker.port.clone();
        let update = PatternUpdate {
            frames: None,
            rate: Some(Some(Rate::Pps(1000))),
        };
        let started = Instant::now();

        let end = update_while_sending(worker, &handle, update);

        end.recv_timeout(secs(5)).expect("the worker did not end");
        // The 24 frames after the first burst, at the new rate.
        assert!(started.elapsed() >= millis(24), "{:?}", started.elapsed());
        let offered: Vec<u8> = port.read().unwrap().offered.iter().map(|f| f[0]).collect();
        assert_eq!(offered, cycle_of(40));
    }

    #[test]
    fn an_update_leaves_what_it_does_not_name() {
        let old = Some(Rate::Pps(5));
        let new = Some(Rate::Pps(7));
        for (frames, rate, expected_frames, expected_rate) in [
            (Some(frames_with(10..12)), None, frames_with(10..12), old),
            (None, Some(new), frames_with(0..3), new),
            (None, Some(None), frames_with(0..3), None),
            (None, None, frames_with(0..3), old),
        ] {
            let mut pattern = three_frames(TxCount::Continuous, Arc::default());
            pattern.set_rate(old);
            let queue = PatternQueue::new(Vec::new());

            let update = PatternUpdate { frames, rate };
            queue.change().update(&pattern.handle(), update);

            assert_eq!(frames_of(&pattern), expected_frames);
            assert_eq!(pattern.rate(), expected_rate);
        }
    }

    #[test]
    fn a_time_limit_counts_from_the_start_after_a_rate_update() {
        let worker = worker(BURST_LEN);
        // 1 s of the 10 s is left.
        let mut entry = timed_entry(Some(Rate::Pps(1)), secs(9), 9);
        let update = PatternUpdate {
            frames: None,
            rate: Some(Some(Rate::Pps(1000))),
        };
        // Another queue, so that the entry is not told to select again.
        PatternQueue::new(Vec::new())
            .change()
            .update(&entry.pattern.handle(), update);
        let started = Instant::now();
        let mut total = 0;

        let outcome = worker
            .send_pattern(&mut entry, &mut total, || started.elapsed() > secs(5))
            .unwrap();

        assert_eq!(outcome, Outcome::Completed);
        assert!((2..=1000).contains(&total), "{total}");
    }

    /// New frames and no pacing.
    fn new_frames() -> PatternUpdate {
        PatternUpdate {
            frames: Some(frames_with(10..13)),
            rate: Some(None),
        }
    }

    fn offered_by(port: &RwLock<FakePort>) -> Vec<u8> {
        port.read().unwrap().offered.iter().map(|f| f[0]).collect()
    }

    fn new_cycle_of(frames: u8) -> Vec<u8> {
        cycle_of(frames).iter().map(|i| 10 + i).collect()
    }

    #[test]
    fn an_updated_paused_pattern_stays_paused_and_is_resumed_with_the_update() {
        if !in_own_process("an_updated_paused_pattern_stays_paused_and_is_resumed_with_the_update")
        {
            return;
        }
        let pattern = three_frames(TxCount::Fixed(20), Arc::default());
        let handle = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);
        pause(&worker.queue, &handle);
        let (port, queue) = (worker.port.clone(), worker.queue.clone());
        let end = run_in_background(worker);
        // Time for the worker to start waiting.
        std::thread::sleep(Duration::from_millis(50));

        queue.change().update(&handle, new_frames());

        assert!(handle.is_paused());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(offered_by(&port), Vec::<u8>::new());
        resume(&queue, &handle);
        end.recv_timeout(secs(5)).expect("the worker did not end");
        assert_eq!(offered_by(&port), new_cycle_of(20));
    }

    #[test]
    fn a_pattern_updated_before_the_worker_takes_it_is_sent_as_updated() {
        if !in_own_process("a_pattern_updated_before_the_worker_takes_it_is_sent_as_updated") {
            return;
        }
        let mut pattern = three_frames(TxCount::Fixed(20), Arc::default());
        // Too slow to end in time, so the update has to replace it.
        pattern.set_rate(Some(Rate::Pps(1)));
        let handle = pattern.handle();
        let worker = worker_of(BURST_LEN, vec![pattern]);

        worker.queue.change().update(&handle, new_frames());
        let worker = run_to_end(worker);

        assert_eq!(offered_frames(&worker), new_cycle_of(20));
    }

    #[test]
    fn a_pattern_updated_while_another_is_sent_applies_the_update_in_its_turn() {
        if !in_own_process("a_pattern_updated_while_another_is_sent_applies_the_update_in_its_turn")
        {
            return;
        }
        let (patterns, [_, b], _) = a_and_b(TxCount::Fixed(20), TxCount::Fixed(20));
        let worker = worker_of(BURST_LEN, patterns);
        let port = worker.port.clone();

        let end = update_while_sending(worker, &b, new_frames());

        end.recv_timeout(secs(5)).expect("the worker did not end");
        assert_eq!(offered_by(&port), [cycle_of(20), new_cycle_of(20)].concat());
    }

    #[test]
    fn updating_a_freed_pattern_leaves_it_freed() {
        let pattern = three_frames(TxCount::Continuous, Arc::default());
        let handle = pattern.handle();
        let queue = PatternQueue::new(vec![pattern]);
        let stopped = queue.change().stop(&handle);
        stopped.wait_and_free();

        queue.change().update(&handle, new_frames());

        assert_eq!(handle.frame_count(), 0);
    }

    #[test]
    fn updating_a_pattern_of_an_ended_worker_returns_and_sends_nothing() {
        if !in_own_process("updating_a_pattern_of_an_ended_worker_returns_and_sends_nothing") {
            return;
        }
        let pattern = three_frames(TxCount::Fixed(20), Arc::default());
        let handle = pattern.handle();
        let worker = run_to_end(worker_of(BURST_LEN, vec![pattern]));

        worker.queue.change().update(&handle, new_frames());

        assert_eq!(offered_frames(&worker), cycle_of(20));
    }

    #[test]
    fn a_rate_changed_after_a_long_time_away_sends_at_once() {
        let pattern = three_frames(TxCount::Fixed(20), Arc::default());
        let handle = pattern.handle();
        let mut entry = Entry::new(0, pattern);
        entry.pacer = Pacer::new(Some(Rate::Pps(1)));
        entry.pacer.start = entry.pacer.start.checked_sub(secs(9)).unwrap();
        entry.away_since = entry.away_since.checked_sub(secs(9)).unwrap();
        let update = PatternUpdate {
            frames: None,
            rate: Some(Some(Rate::Pps(1000))),
        };
        // Another queue, so that the entry is not told to select again.
        PatternQueue::new(Vec::new())
            .change()
            .update(&handle, update);
        let worker = worker(BURST_LEN);
        let started = Instant::now();
        let mut total = 0;

        // A backlog counted for the time away would take 9 s to be paid off.
        let outcome = worker
            .send_pattern(&mut entry, &mut total, || started.elapsed() > secs(5))
            .unwrap();

        assert_eq!((outcome, total), (Outcome::Completed, 20));
    }

    /// A pattern of the three frames sent in bursts.
    fn bursts(count: TxCount, rate: Option<Rate>, packets: u32, gap: Duration) -> TxPattern {
        let packets = NonZeroU32::new(packets).unwrap();
        let mut pattern =
            three_frames(count, Arc::new(PortCounters::new())).with_burst(packets, gap);
        pattern.set_rate(rate);
        pattern
    }

    fn calls(worker: &TxWorker<FakePort>) -> Vec<usize> {
        worker.port.read().unwrap().calls.clone()
    }

    /// Sends the pattern to its end, giving up after 5 s, and returns how long
    /// that took.
    fn send_all(worker: &TxWorker<FakePort>, pattern: TxPattern) -> Duration {
        let started = Instant::now();
        let outcome = worker
            .send_pattern(&mut Entry::new(0, pattern), &mut 0, || {
                started.elapsed() > secs(5)
            })
            .unwrap();
        assert_eq!(outcome, Outcome::Completed);
        started.elapsed()
    }

    #[test]
    fn bursts_are_sent_with_the_gap_between_them() {
        for rate in [None, Some(Rate::Pps(1000))] {
            let worker = worker(BURST_LEN);
            let pattern = bursts(TxCount::Fixed(20), rate, 5, millis(20));

            let took = send_all(&worker, pattern);

            assert!(took >= millis(60), "{rate:?}: {took:?}");
            assert_eq!(offered_frames(&worker), cycle_of(20), "{rate:?}");
            if rate.is_none() {
                assert_eq!(calls(&worker), [5, 5, 5, 5]);
            }
        }
    }

    #[test]
    fn no_call_to_the_port_spans_two_bursts_with_a_gap_between_them() {
        for (gap, expected) in [
            (Duration::from_nanos(1), &[16, 4, 16, 4][..]),
            // Without a gap the bursts do not show.
            (Duration::ZERO, &[16, 16, 8][..]),
        ] {
            // Boundaries count the frames handed over, not those sent.
            for accepts in [BURST_LEN, 0] {
                let worker = worker(accepts);
                send_all(&worker, bursts(TxCount::Fixed(40), None, 20, gap));
                assert_eq!(calls(&worker), expected, "{gap:?}, accepts {accepts}");
            }
        }
    }

    #[test]
    fn a_gap_starts_only_once_the_whole_burst_is_out() {
        let worker = worker(BURST_LEN);
        let pattern = bursts(TxCount::Continuous, None, 20, secs(3600));
        let mut total = 0;

        let outcome = worker
            .send_pattern(
                &mut Entry::new(0, pattern),
                &mut total,
                interrupted_after(100),
            )
            .unwrap();

        assert_eq!((outcome, total), (Outcome::Interrupted, 20));
        assert_eq!(calls(&worker), [16, 4]);
    }

    #[test]
    fn there_is_no_wait_after_the_last_burst() {
        let worker = worker(BURST_LEN);
        let took = send_all(&worker, bursts(TxCount::Fixed(5), None, 5, secs(3600)));
        assert!(took < secs(1), "{took:?}");
    }

    #[test]
    fn an_interruption_ends_the_wait_for_a_gap() {
        let worker = worker(BURST_LEN);
        let pattern = bursts(TxCount::Continuous, None, 5, secs(3600));
        let mut total = 0;

        let outcome = worker
            .send_pattern(
                &mut Entry::new(0, pattern),
                &mut total,
                interrupted_after(100),
            )
            .unwrap();

        assert_eq!((outcome, total), (Outcome::Interrupted, 5));
    }

    #[test]
    fn a_stop_or_pause_ends_the_wait_for_a_gap() {
        for stop in [false, true] {
            let waiting = bursts(TxCount::Continuous, None, 5, secs(3600));
            let handle = waiting.handle();
            let next = three_other_frames(TxCount::Fixed(20));
            let worker = worker_of(BURST_LEN, vec![waiting, next]);
            let calls = std::cell::Cell::new(0);
            let interrupted = || {
                calls.set(calls.get() + 1);
                // A few checks into the gap.
                if calls.get() == 5 {
                    if stop {
                        worker.queue.change().stop(&handle);
                    } else {
                        pause(&worker.queue, &handle);
                    }
                }
                offered_frames(&worker).len() == 25 || calls.get() > 1000
            };
            let mut total = 0;

            worker.send_queue(&mut total, interrupted).unwrap();

            let expected = [cycle_of(5), other_cycle_of(20)].concat();
            assert_eq!(offered_frames(&worker), expected, "stop: {stop}");
        }
    }

    /// A pacer that has been running for 1 s at `rate` without granting, and
    /// the present.
    fn pacer_1_s_behind(rate: Option<Rate>) -> (Pacer, Instant) {
        let pacer = Pacer::new(rate);
        let now = pacer.start + secs(1);
        (pacer, now)
    }

    #[test]
    fn a_new_rate_starts_without_backlog_or_debt() {
        // Rate before and after, frames granted before the change, and the
        // time until the first 60-byte frame is due at the new rate.
        for (from, to, granted, due) in [
            (Some(Rate::Pps(1000)), Rate::Pps(10), 0, millis(100)),
            // Ahead of the new rate as counted in the old units.
            (Some(Rate::Bps(480_000)), Rate::Pps(10), 1000, millis(100)),
            (Some(Rate::Pps(1000)), Rate::Bps(4800), 0, millis(100)),
            (None, Rate::Pps(10), 1000, millis(100)),
        ] {
            let (mut pacer, now) = pacer_1_s_behind(from);
            assert_eq!(pacer.grant_now(now, lens_of(granted)), granted);

            pacer.set_rate(Some(to), now);

            assert_eq!(pacer.grant_now(now, lens_of(16)), 0, "{from:?} -> {to:?}");
            let early = now + due - millis(1);
            assert_eq!(pacer.grant_now(early, lens_of(16)), 0, "{from:?} -> {to:?}");
            assert_eq!(
                pacer.grant_now(now + due, lens_of(16)),
                1,
                "{from:?} -> {to:?}"
            );
        }
    }

    #[test]
    fn a_pattern_changed_to_unpaced_is_not_held_back() {
        let (mut pacer, now) = pacer_1_s_behind(Some(Rate::Pps(1)));

        pacer.set_rate(None, now);

        assert_eq!(pacer.grant_now(now, lens_of(16)), 16);
    }

    #[test]
    fn an_equal_rate_keeps_the_credit() {
        let (mut pacer, now) = pacer_1_s_behind(Some(Rate::Pps(10)));

        pacer.set_rate(Some(Rate::Pps(10)), now);

        assert_eq!(pacer.grant_now(now, lens_of(16)), 10);
    }

    #[test]
    fn a_rate_changed_during_a_gap_accrues_from_the_end_of_it() {
        let gap = millis(100);
        for from in [Some(Rate::Pps(1000)), None] {
            // With a gap shorter and one longer than the pacer has run.
            for ran in [secs(1), millis(10)] {
                let mut pacer = Pacer::new(from);
                let now = pacer.start + ran;
                pacer.hold(now, gap);

                pacer.set_rate(Some(Rate::Pps(100)), now + millis(10));

                let end = now + gap;
                let case = format!("{from:?}, ran {ran:?}");
                assert_eq!(pacer.grant_now(end - millis(1), lens_of(16)), 0, "{case}");
                assert_eq!(pacer.grant_now(end, lens_of(16)), 0, "{case}");
                assert_eq!(pacer.grant_now(end + millis(10), lens_of(16)), 1, "{case}");
            }
        }
    }

    #[test]
    fn a_rate_changed_after_a_gap_does_not_accrue_from_the_end_of_it() {
        let mut pacer = Pacer::new(Some(Rate::Pps(1000)));
        let now = pacer.start + secs(1);
        pacer.hold(now, millis(100));

        let changed = now + millis(150);
        pacer.set_rate(Some(Rate::Pps(100)), changed);

        assert_eq!(pacer.grant_now(changed, lens_of(16)), 0);
        assert_eq!(pacer.grant_now(changed + millis(10), lens_of(16)), 1);
    }

    #[test]
    fn unpaced_grant_passes_want_through() {
        let mut pacer = Pacer::new(None);
        assert_eq!(pacer.grant(lens_of(16)), 16);
        assert_eq!(pacer.grant(lens_of(16)), 16);
    }

    /// A pacer at 1 pps that started 10 s ago and has sent 4 frames.
    fn pacer_10_s_old() -> Pacer {
        Pacer {
            start: Instant::now().checked_sub(Duration::from_secs(10)).unwrap(),
            sent: 4,
            ..Pacer::new(Some(Rate::Pps(1)))
        }
    }

    #[test]
    fn a_pause_accrues_no_credit() {
        for paused in [Duration::ZERO, Duration::from_secs(60)] {
            let mut pacer = Pacer::new(Some(Rate::Pps(1)));
            pacer.start = pacer.start.checked_sub(paused).unwrap();
            pacer.skip(paused);
            assert_eq!(pacer.grant(lens_of(16)), 0, "paused {paused:?}");
        }
        let mut pacer = Pacer::new(Some(Rate::Pps(1)));
        pacer.skip(Duration::from_secs(60));
        assert_eq!(pacer.grant(lens_of(16)), 0);
    }

    #[test]
    fn credit_outstanding_at_a_pause_is_kept() {
        let mut pacer = pacer_10_s_old();
        pacer.skip(Duration::from_secs(4));
        assert_eq!(pacer.grant(lens_of(16)), 2);
    }

    #[test]
    fn several_pauses_add_up() {
        let mut pacer = pacer_10_s_old();
        pacer.skip(Duration::from_secs(3));
        pacer.skip(Duration::from_secs(2));
        assert_eq!(pacer.grant(lens_of(16)), 1);
    }

    #[test]
    fn a_pause_does_not_limit_an_unpaced_pacer() {
        let mut pacer = Pacer::new(None);
        pacer.skip(Duration::from_secs(60));
        assert_eq!(pacer.grant(lens_of(16)), 16);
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

    /// What one frame of 60 bytes (FCS excluded) costs, by the wire format: a
    /// line rate counts 4 bytes of FCS, 8 of preamble and 12 of inter-frame gap
    /// on top.
    fn cost_of(rate: Rate) -> u64 {
        match rate {
            Rate::Pps(_) => 1,
            Rate::Bps(_) => 60 * 8,
            Rate::LineBps(_) => (60 + 4 + 8 + 12) * 8,
        }
    }

    /// Any kind of rate; up to 255 frames a second or, for the bit rates, 16
    /// times as many bits, or the solver does not finish.
    fn any_rate() -> Rate {
        let units = u64::from(kani::any::<u8>());
        match kani::any::<u8>() {
            0 => Rate::Pps(units),
            1 => Rate::Bps(units * 16),
            _ => Rate::LineBps(units * 16),
        }
    }

    fn any_millis() -> Duration {
        Duration::from_millis(u64::from(kani::any::<u8>()))
    }

    /// A pacer in any state, at any other rate, changed to a new one. Returns
    /// it, the new rate and from when that counts: now, or the end of the gap
    /// if the pattern is held in one. All times are within 255 ms of the start.
    fn a_pacer_after_a_change() -> (Pacer, Rate, Instant) {
        // SAFETY: an `Instant` on Linux is a number of seconds and one of
        // nanoseconds, for both of which zero is valid.
        let start: Instant = unsafe { std::mem::zeroed() };
        let now = start + any_millis();
        // The end of a gap, past or still to come.
        let held_until = kani::any::<bool>().then(|| start + any_millis());
        let old = kani::any::<bool>().then(any_rate);
        let new = any_rate();
        // An equal rate is to change nothing.
        kani::assume(old != Some(new));
        let mut pacer = Pacer {
            rate: old,
            start,
            sent: kani::any(),
            held_until,
        };
        pacer.set_rate(Some(new), now);
        let from = held_until.map_or(now, |until| until.max(now));
        (pacer, new, from)
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn a_new_rate_starts_without_a_backlog() {
        let (mut pacer, _, from) = a_pacer_after_a_change();
        assert_eq!(pacer.grant_now(from, [60usize; 3].into_iter()), 0);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn a_new_rate_starts_without_a_debt() {
        let (mut pacer, new, from) = a_pacer_after_a_change();
        // A second later, exactly what a second of the rate pays for.
        let later = from + Duration::from_secs(1);
        let granted = pacer.grant_now(later, [60usize; 3].into_iter()) as u64;
        let (units, cost) = (new.units_per_second(), cost_of(new));
        assert!(granted * cost <= units);
        assert!(granted == 3 || units < (granted + 1) * cost);
        kani::cover!(granted == 1 && cost > 1);
    }

    // Against the cycle computed in a wider type, after any number of frames.
    #[kani::proof]
    #[kani::unwind(18)]
    fn the_next_frames_continue_the_cycle() {
        let all: [TxFrame; 5] = std::array::from_fn(|_| TxFrame::from(Vec::new()));
        // A pattern has at least one frame.
        let len: usize = kani::any_where(|len| *len >= 1 && *len <= 5);
        let frames = &all[..len];
        let handed_over: u64 = kani::any();
        // The worker asks for at most one burst.
        let n: usize = kani::any_where(|n| *n <= BURST_LEN);
        let j: usize = kani::any_where(|j| *j < n);

        let mut next = next_frames(frames, handed_over, n);
        for _ in 0..j {
            assert!(next.next().is_some());
        }
        let frame = next.next().unwrap();

        let at = (u128::from(handed_over) + j as u128) % len as u128;
        assert!(std::ptr::eq(frame, &frames[at as usize]));
    }
}
