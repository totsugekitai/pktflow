use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context as _, Result};

/// Set by the signal handler; a plain atomic store is async-signal-safe.
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_shutdown_signal(_signum: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
}

/// Installs handlers so that SIGINT (Ctrl-C), SIGTERM and SIGHUP request a
/// graceful shutdown (observed via [`shutdown_requested`]) instead of killing
/// the process before DPDK resources are released.
///
/// A SIGHUP that is already ignored, as under `nohup`, stays ignored, so that
/// the process survives the end of its terminal. SIGINT and SIGTERM are
/// handled even if they were ignored: they are how pktflow is asked to stop,
/// and a shell without job control starts background jobs with SIGINT ignored.
pub fn install_shutdown_handlers() -> Result<()> {
    // Queried up front: installing and then restoring would leave a window.
    let sighup = (!is_ignored(libc::SIGHUP, "SIGHUP")?).then_some((libc::SIGHUP, "SIGHUP"));
    [(libc::SIGINT, "SIGINT"), (libc::SIGTERM, "SIGTERM")]
        .into_iter()
        .chain(sighup)
        .try_for_each(|(signum, name)| install_handler(signum, name))
}

fn is_ignored(signum: libc::c_int, name: &str) -> Result<bool> {
    // SAFETY: sigaction is plain data, for which all zeroes is a valid value.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: a null new action only reads the current one into `current`.
    if unsafe { libc::sigaction(signum, std::ptr::null(), &mut current) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("Failed to query the {name} disposition"));
    }
    Ok(current.sa_sigaction == libc::SIG_IGN)
}

fn install_handler(signum: libc::c_int, name: &str) -> Result<()> {
    let handler = on_shutdown_signal as *const () as libc::sighandler_t;
    let prev = unsafe { libc::signal(signum, handler) };
    if prev == libc::SIG_ERR {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("Failed to install the {name} handler"));
    }
    Ok(())
}

/// Whether a signal has requested a shutdown since the handlers were
/// installed.
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::Acquire)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::install_shutdown_handlers;

    pub(crate) fn raise(signum: libc::c_int) {
        // raise() delivers the signal synchronously to the calling
        // thread, so the handler has run by the time it returns.
        assert_eq!(unsafe { libc::raise(signum) }, 0);
    }

    /// Returns `true` in a process that runs only the test `name` of the test
    /// module at `module_path`. Otherwise runs the test in such a process, asserts
    /// that it passed and returns `false`.
    ///
    /// A test that raises a shutdown signal sets a process-wide flag for good,
    /// which from then on interrupts every Tx and Rx worker of its process, so it
    /// must run in its own process. The other tests of workers do so too, as a
    /// precaution against a test that raises one in the shared process.
    pub(crate) fn in_own_process(module_path: &str, name: &str) -> bool {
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
            "{}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    /// Requests a shutdown the way `kill` does. Call only from a test that
    /// runs in its own process: the flag stays set for good.
    pub(crate) fn request_shutdown() {
        install_shutdown_handlers().unwrap();
        raise(libc::SIGTERM);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        test_support::{in_own_process, raise},
        *,
    };

    fn set_disposition(signum: libc::c_int, disposition: libc::sighandler_t) {
        let prev = unsafe { libc::signal(signum, disposition) };
        assert_ne!(prev, libc::SIG_ERR);
    }

    /// Call only from a test that runs in its own process: the flag and the
    /// dispositions are process-wide.
    fn assert_requests_shutdown(signum: libc::c_int) {
        // cargo test itself may run under nohup.
        set_disposition(libc::SIGHUP, libc::SIG_DFL);
        install_shutdown_handlers().unwrap();
        assert!(!shutdown_requested());
        raise(signum);
        assert!(shutdown_requested());
        // The handler stays installed: a second signal does not end the
        // process.
        raise(signum);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call `signal`")]
    fn sigint_requests_shutdown() {
        if !in_own_process(module_path!(), "sigint_requests_shutdown") {
            return;
        }
        assert_requests_shutdown(libc::SIGINT);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call `signal`")]
    fn sigterm_requests_shutdown() {
        if !in_own_process(module_path!(), "sigterm_requests_shutdown") {
            return;
        }
        assert_requests_shutdown(libc::SIGTERM);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call `signal`")]
    fn sighup_requests_shutdown() {
        if !in_own_process(module_path!(), "sighup_requests_shutdown") {
            return;
        }
        assert_requests_shutdown(libc::SIGHUP);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call `signal`")]
    fn ignored_sigint_still_requests_shutdown() {
        if !in_own_process(module_path!(), "ignored_sigint_still_requests_shutdown") {
            return;
        }
        set_disposition(libc::SIGINT, libc::SIG_IGN);
        set_disposition(libc::SIGTERM, libc::SIG_IGN);
        assert_requests_shutdown(libc::SIGINT);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call `signal`")]
    fn ignored_sigterm_still_requests_shutdown() {
        if !in_own_process(module_path!(), "ignored_sigterm_still_requests_shutdown") {
            return;
        }
        set_disposition(libc::SIGINT, libc::SIG_IGN);
        set_disposition(libc::SIGTERM, libc::SIG_IGN);
        assert_requests_shutdown(libc::SIGTERM);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call `signal`")]
    fn ignored_sighup_stays_ignored() {
        if !in_own_process(module_path!(), "ignored_sighup_stays_ignored") {
            return;
        }
        set_disposition(libc::SIGHUP, libc::SIG_IGN);
        install_shutdown_handlers().unwrap();
        raise(libc::SIGHUP);
        assert!(!shutdown_requested());
        raise(libc::SIGTERM);
        assert!(shutdown_requested());
    }
}
