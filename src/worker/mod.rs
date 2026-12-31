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
/// one pattern of a Tx worker), in contrast to the process-wide SIGINT flag,
/// which Tx and Rx workers also check. Workers poll it between bursts, so a
/// stop is observed within one iteration of their loop.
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

/// Returns `true` in a process that runs only the test `name` of the test
/// module at `module_path`. Otherwise runs the test in such a process, asserts
/// that it passed and returns `false`.
///
/// `signal::tests` raises SIGINT, which from then on interrupts every Tx and Rx
/// worker of the test process.
#[cfg(test)]
fn in_own_process(module_path: &str, name: &str) -> bool {
    const MARKER: &str = "PKTFLOW_TEST_IN_OWN_PROCESS";
    // Miri cannot start processes.
    if cfg!(miri) || std::env::var_os(MARKER).is_some() {
        return true;
    }
    let (_, module) = module_path.split_once("::").unwrap();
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
