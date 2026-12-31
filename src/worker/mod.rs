use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub mod log;
pub mod pcap;
pub mod rx;
pub mod rx_flows;
pub mod stats;
pub mod tx;

/// Requests a graceful stop of whatever shares it through a clone (workers, or
/// one pattern of a Tx worker), in contrast to the process-wide shutdown
/// signal flag, which Tx and Rx workers also check. Workers poll it between
/// bursts, so a stop is observed within one iteration of their loop.
#[derive(Debug, Clone, Default)]
pub struct StopFlag(Arc<AtomicBool>);

impl StopFlag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn signal(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_signaled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Holds back one pattern of the Tx worker that shares it through a clone for
/// as long as it is set. Unlike a [`StopFlag`] it can be cleared again.
#[derive(Debug, Clone, Default)]
pub struct PauseFlag(Arc<AtomicBool>);

impl PauseFlag {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether this changed the state.
    pub fn pause(&self) -> bool {
        !self.0.swap(true, Ordering::AcqRel)
    }

    /// Returns whether this changed the state.
    pub fn resume(&self) -> bool {
        self.0.swap(false, Ordering::AcqRel)
    }

    pub fn is_paused(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_flag_is_shared_between_clones() {
        let flag = StopFlag::new();
        let clone = flag.clone();
        assert!(!clone.is_signaled());
        flag.signal();
        assert!(clone.is_signaled());
    }

    #[test]
    fn pause_flag_is_set_and_cleared_through_clones() {
        let flag = PauseFlag::new();
        let clone = flag.clone();
        assert!(!clone.is_paused());
        flag.pause();
        assert!(clone.is_paused());
        clone.resume();
        assert!(!flag.is_paused());
    }

    #[test]
    fn pausing_and_resuming_tell_whether_the_state_changed() {
        let flag = PauseFlag::new();
        assert!(!flag.resume());
        assert!(flag.pause());
        assert!(!flag.pause());
        assert!(flag.resume());
        assert!(!flag.resume());
    }
}
