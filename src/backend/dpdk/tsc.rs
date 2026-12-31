use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::{backend::dpdk::ffi, log::Timer};

pub struct Tsc {
    start_tsc: u64,
    hz: u64,
}

impl Tsc {
    pub fn new() -> Self {
        Self {
            start_tsc: unsafe { ffi::dpdk_rdtsc() },
            hz: unsafe { ffi::dpdk_tsc_get_hz() },
        }
    }

    pub fn current_tsc(&self) -> u64 {
        unsafe { ffi::dpdk_rdtsc() }
    }
}

impl Timer for Tsc {
    fn elapsed_ns(&self) -> u64 {
        // Widen to u128: cycles * 1e9 overflows u64 within seconds on GHz-class TSCs.
        let elapsed = u128::from(self.current_tsc() - self.start_tsc);
        (elapsed * 1_000_000_000 / u128::from(self.hz)) as u64
    }
}

/// Turns readings of the TSC into Unix time.
#[derive(Debug, Clone, Copy)]
pub struct TscClock {
    /// A reading of the TSC and the Unix time at which it was taken.
    base_tsc: u64,
    base: Duration,
    /// Ticks of the TSC per second, above 0.
    hz: u64,
}

impl TscClock {
    /// A clock based on the current time. Needs an initialized EAL.
    pub fn new() -> Result<Self> {
        let base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("The system time is before 1970")?;
        Ok(Self {
            base_tsc: unsafe { ffi::dpdk_rdtsc() },
            base,
            hz: unsafe { ffi::dpdk_tsc_get_hz() },
        })
    }

    /// The time of the reading `tsc`, to the microsecond. The base time for a
    /// reading before the base.
    pub fn unix_time(&self, tsc: u64) -> Duration {
        let ticks = tsc.saturating_sub(self.base_tsc);
        // Widened, because ticks times a million overflows u64 within hours.
        let micros = u128::from(ticks % self.hz) * 1_000_000 / u128::from(self.hz);
        let elapsed = Duration::from_secs(ticks / self.hz) + Duration::from_micros(micros as u64);
        self.base.saturating_add(elapsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsc_readings_are_turned_into_unix_time() {
        let base = Duration::new(1_700_000_000, 250_000_000);
        let clock = TscClock {
            base_tsc: 1000,
            base,
            hz: 3_000_000_000,
        };
        assert_eq!(clock.unix_time(1000), base);
        assert_eq!(
            clock.unix_time(3_000_001_000),
            base + Duration::from_secs(1)
        );
        // 2999 ticks are 999.67 ns, 8999 are 2.9997 us.
        assert_eq!(clock.unix_time(1000 + 2999), base);
        assert_eq!(
            clock.unix_time(1000 + 8999),
            base + Duration::from_micros(2)
        );
        // Before the base.
        assert_eq!(clock.unix_time(999), base);
        assert_eq!(clock.unix_time(0), base);
        // Years of ticks, which overflow u64 once multiplied.
        let long = TscClock {
            base_tsc: 0,
            base,
            hz: 4_000_000_000,
        };
        assert_eq!(
            long.unix_time(u64::MAX),
            base + Duration::new(4_611_686_018, 427_387_000)
        );
    }
}
