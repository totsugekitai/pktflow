//! How much memory the daemon lets the frame tables of started flows take.

use anyhow::{Context, Result};

/// The limit in bytes: a quarter of the `MemAvailable` reported by
/// `meminfo`, the contents of `/proc/meminfo`.
pub fn flow_table_limit(meminfo: &str) -> Result<u64> {
    let value = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .context("no MemAvailable line in meminfo")?;
    let bytes = value
        .trim()
        .strip_suffix("kB")
        .and_then(|kib| kib.trim_end().parse::<u64>().ok())
        .and_then(|kib| kib.checked_mul(1024))
        .with_context(|| format!("malformed MemAvailable value {:?} in meminfo", value.trim()))?;
    Ok(bytes / 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_is_a_quarter_of_the_available_memory() {
        let meminfo = "MemTotal:       16318844 kB\n\
                       MemFree:         1234567 kB\n\
                       MemAvailable:    8397840 kB\n\
                       Buffers:          123456 kB\n";
        assert_eq!(flow_table_limit(meminfo).unwrap(), 8397840 * 1024 / 4);
    }

    #[test]
    fn a_missing_or_malformed_mem_available_line_is_an_error() {
        for meminfo in [
            "",
            "MemFree: 1234567 kB\n",
            "MemAvailable:\n",
            "MemAvailable: lots kB\n",
            "MemAvailable: -1 kB\n",
            "MemAvailable: 8397840\n",
            "MemAvailable: 8397840 MB\n",
            // More bytes than u64 holds.
            "MemAvailable: 18446744073709551615 kB\n",
        ] {
            let msg = flow_table_limit(meminfo).expect_err(meminfo).to_string();
            assert!(msg.contains("MemAvailable"), "{meminfo:?}: {msg}");
        }
    }
}
