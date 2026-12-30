use std::ffi::c_void;

use anyhow::{Result, bail};

use crate::backend::{
    Worker,
    dpdk::{ffi, lcore::Lcore},
};

unsafe extern "C" fn worker_trampoline<W>(arg: *mut c_void) -> i32
where
    W: Worker,
{
    let worker = unsafe { Box::from_raw(arg.cast::<W>()) };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker.run())) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

type LcoreFn = unsafe extern "C" fn(*mut c_void) -> i32;

/// Runs `worker` on `lcore`. If DPDK rejects the launch, the worker is
/// dropped without having run, and none of our workers is on the lcore.
pub(super) fn launch<W>(lcore: Lcore, worker: W) -> Result<()>
where
    W: Worker + 'static,
{
    launch_with(lcore, worker, |entry, arg| unsafe {
        ffi::dpdk_lcore_launch(lcore.id(), Some(entry), arg)
    })
}

fn launch_with<W>(
    lcore: Lcore,
    worker: W,
    remote_launch: impl FnOnce(LcoreFn, *mut c_void) -> i32,
) -> Result<()>
where
    W: Worker + 'static,
{
    let ptr = Box::into_raw(Box::new(worker));
    let ret = remote_launch(worker_trampoline::<W>, ptr.cast());
    if ret != 0 {
        // Safety: the trampoline takes ownership only when it runs, and it
        // does not run after an error: the lcore was busy (-EBUSY), or could
        // not be woken (-EPIPE). -EPIPE would also cover a woken lcore whose
        // reply cannot be read, but that pipe stays open until EAL cleanup.
        drop(unsafe { Box::from_raw(ptr) });
        bail!("Failed to launch a worker on lcore {} ({ret})", lcore.id());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use super::*;

    struct TestWorker {
        ran: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
        should_panic: bool,
    }

    impl Worker for TestWorker {
        fn run(&self) {
            self.ran.store(true, Ordering::SeqCst);
            if self.should_panic {
                panic!("worker panicked intentionally");
            }
        }
    }

    impl Drop for TestWorker {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    fn test_worker(should_panic: bool) -> (TestWorker, Arc<AtomicBool>, Arc<AtomicBool>) {
        let ran = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let worker = TestWorker {
            ran: ran.clone(),
            dropped: dropped.clone(),
            should_panic,
        };
        (worker, ran, dropped)
    }

    fn spawn_trampoline(should_panic: bool) -> (i32, Arc<AtomicBool>, Arc<AtomicBool>) {
        let (worker, ran, dropped) = test_worker(should_panic);
        let ptr = Box::into_raw(Box::new(worker));
        let ret = unsafe { worker_trampoline::<TestWorker>(ptr.cast()) };
        (ret, ran, dropped)
    }

    #[test]
    fn trampoline_returns_zero_on_success() {
        let (ret, ran, dropped) = spawn_trampoline(false);
        assert_eq!(ret, 0);
        assert!(ran.load(Ordering::SeqCst));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn trampoline_returns_minus_one_on_panic() {
        let (ret, ran, dropped) = spawn_trampoline(true);
        assert_eq!(ret, -1);
        assert!(ran.load(Ordering::SeqCst));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn rejected_launch_reports_lcore_and_code_and_frees_the_worker() {
        let (worker, ran, dropped) = test_worker(false);
        let err = launch_with(Lcore::new(7), worker, |_, _| -16).expect_err("rejected");
        let msg = err.to_string();
        assert!(msg.contains("lcore 7"), "{msg}");
        assert!(msg.contains("-16"), "{msg}");
        assert!(!ran.load(Ordering::SeqCst));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn accepted_launch_hands_the_worker_over() {
        let (worker, ran, dropped) = test_worker(false);
        let mut handed_over = None;
        launch_with(Lcore::new(7), worker, |entry, arg| {
            handed_over = Some((entry, arg));
            0
        })
        .expect("accepted");
        // The lcore may start later, so the worker must outlive the launch.
        assert!(!dropped.load(Ordering::SeqCst));

        let (entry, arg) = handed_over.expect("launched");
        assert_eq!(unsafe { entry(arg) }, 0);
        assert!(ran.load(Ordering::SeqCst));
        assert!(dropped.load(Ordering::SeqCst));
    }
}
