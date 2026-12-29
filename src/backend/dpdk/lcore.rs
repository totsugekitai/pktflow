use anyhow::{Result, ensure};
use tracing::debug;

use crate::backend::dpdk::ffi;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Lcore {
    id: u32,
}

impl Lcore {
    pub fn new(id: u32) -> Self {
        Self { id }
    }

    pub fn id(&self) -> u32 {
        self.id
    }
}

/// Checks that DPDK can address every lcore id. Callable before EAL init.
pub(super) fn check_lcore_ids(lcores: &[u32]) -> Result<()> {
    // EAL silently drops some out-of-range ids, and launching a worker on
    // one of them would index past its lcore table.
    let max = unsafe { ffi::dpdk_lcore_max() };
    for &id in lcores {
        ensure!(id < max, "lcore {id} must be below RTE_MAX_LCORE ({max})");
    }
    Ok(())
}

pub struct LcoreManager {
    #[allow(unused)]
    main_id: Lcore,
    availables: Vec<Lcore>,
}

impl LcoreManager {
    pub fn new(lcores: &[u32]) -> Self {
        let main_id = Lcore::new(unsafe { ffi::dpdk_lcore_main_id() });
        let availables = lcores
            .iter()
            .copied()
            .map(Lcore::new)
            .filter(|x| *x != main_id)
            .collect();
        debug!("available lcores: {availables:?}");
        Self {
            main_id,
            availables,
        }
    }

    pub fn distribute(&mut self) -> Option<Lcore> {
        self.availables.pop()
    }

    /// Returns a distributed lcore to the pool. Only call after the
    /// worker on it has been waited on, so the lcore is idle again.
    pub fn release(&mut self, lcore: Lcore) {
        debug_assert!(!self.availables.contains(&lcore));
        self.availables.push(lcore);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lcore_ids_must_be_below_rte_max_lcore() {
        let max = unsafe { ffi::dpdk_lcore_max() };
        assert!(check_lcore_ids(&[max - 1]).is_ok());
        for (lcores, id) in [(vec![max], max), (vec![1, 2000], 2000)] {
            let err = check_lcore_ids(&lcores).expect_err("out of range");
            let msg = err.to_string();
            assert!(msg.contains(&format!("lcore {id} ")), "{msg}");
            assert!(msg.contains(&format!("RTE_MAX_LCORE ({max})")), "{msg}");
        }
    }
}
