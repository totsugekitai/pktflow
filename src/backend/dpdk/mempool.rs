use std::{
    ffi::CString,
    ptr::NonNull,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Error, Result, ensure};

use crate::{
    backend::{
        DEFAULT_MTU, MAX_FRAME_LEN,
        dpdk::{ffi, mbuf::MbufBurst, queue::TX_DESC},
        max_frame_len,
    },
    proto::ether::FCS_LEN,
};

/// Mbufs each lcore keeps in its local cache of a port pool.
pub(super) const MBUF_CACHE_SIZE: u32 = 256;
/// Smallest data room of each mbuf in a port pool, headroom included, which is
/// the one for the default MTU. Rx buffers need more than the frame itself.
const MIN_DATA_ROOM: u16 = 2048;
const _: () = assert!(
    data_room(DEFAULT_MTU) == MIN_DATA_ROOM
        && ffi::DPDK_MBUF_HEADROOM as usize + MAX_FRAME_LEN + FCS_LEN <= MIN_DATA_ROOM as usize,
    "the longest frame of the default MTU does not fit in an mbuf"
);
/// Mbufs reserved per lcore: DPDK lets a cache grow to 1.5x its size before
/// flushing, and the rest covers bursts in flight.
const LCORE_RESERVE: u32 = 2 * MBUF_CACHE_SIZE;

pub struct Mempool {
    pub(super) ptr: NonNull<ffi::dpdk_mempool_t>,
}

impl Mempool {
    pub(super) fn new(
        name: &str,
        nb_mbufs: u32,
        cache_size: u32,
        data_room_size: u16,
    ) -> Result<Arc<Mutex<Self>>> {
        let cname = CString::new(name).context("Mempool name contains null byte")?;
        let ptr = unsafe {
            ffi::dpdk_mempool_create(cname.as_ptr(), nb_mbufs, cache_size, data_room_size)
        };
        let ptr = NonNull::new(ptr).ok_or_else(|| {
            // A duplicate name yields EEXIST, exhausted hugepages ENOMEM.
            let errno = unsafe { ffi::dpdk_rte_errno() };
            Error::msg(format!(
                "Failed to create mempool {name} ({nb_mbufs} mbufs of {data_room_size} bytes): {}",
                std::io::Error::from_raw_os_error(errno)
            ))
        })?;
        Ok(Arc::new(Mutex::new(Mempool { ptr })))
    }

    pub(super) fn alloc_bulk<const N: usize>(
        &mut self,
        burst: &mut MbufBurst<N>,
        count: usize,
    ) -> Result<()> {
        assert!(count <= N);
        let st = unsafe {
            ffi::dpdk_mempool_alloc_bulk(self.ptr.as_ptr(), burst.as_mut_ptr(), count as u32)
        };
        if st != 0 {
            Err(Error::msg("Failed to allocate pktmbuf bulk."))
        } else {
            burst.set_len(count);
            Ok(())
        }
    }
}

impl Drop for Mempool {
    fn drop(&mut self) {
        unsafe {
            ffi::dpdk_mempool_free(self.ptr.as_ptr());
        }
    }
}

// DPDK mempool objects are safe to share across lcores via Arc.
unsafe impl Send for Mempool {}
unsafe impl Sync for Mempool {}

/// Data room of each mbuf in the pool of a port with this MTU. Every received
/// frame must fit in one mbuf, as [`super::mbuf::Mbuf::data`] shows only one
/// segment. This is not guaranteed with the 2048-byte room (MTU up to 1898):
/// drivers that round the buffer size down to a multiple of 1024 can still
/// split frames above 1024 bytes there, see #77.
pub(super) const fn data_room(mtu: u16) -> u16 {
    let headroom = ffi::DPDK_MBUF_HEADROOM as usize;
    let frame = max_frame_len(mtu) + FCS_LEN;
    if headroom + frame <= MIN_DATA_ROOM as usize {
        MIN_DATA_ROOM
    } else {
        // Some drivers (ixgbe) round the size without the headroom down to a
        // multiple of 1024, so that part is rounded up. Fits for every MTU a
        // port accepts.
        (headroom + frame.next_multiple_of(1024)) as u16
    }
}

/// Number of mbufs a port's own pool needs.
pub(super) fn port_pool_size(
    nb_rxqs: u16,
    nb_rxd: u16,
    nb_txqs: u16,
    nb_lcores: usize,
) -> Result<u32> {
    // DPDK would read 0 as "use the driver default", whose size is unknown here.
    ensure!(nb_rxd > 0, "rxd must be at least 1");
    // Some PMDs (mlx5) round the ring size up to a power of two.
    let rx = u32::from(nb_rxqs).checked_mul(u32::from(nb_rxd).next_power_of_two());
    let tx = u32::from(nb_txqs).checked_mul(u32::from(TX_DESC));
    let lcores = u32::try_from(nb_lcores)
        .ok()
        .and_then(|n| n.checked_mul(LCORE_RESERVE));
    rx.zip(tx)
        .zip(lcores)
        .and_then(|((rx, tx), lcores)| rx.checked_add(tx)?.checked_add(lcores))
        .with_context(|| {
            format!(
                "Mempool size for {nb_rxqs} rx queues of {nb_rxd} descriptors, \
                 {nb_txqs} tx queues and {nb_lcores} lcores exceeds u32"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_room_holds_a_whole_frame_of_the_mtu() {
        // 128 of headroom and the MTU with 18 of L2 header and 4 of FCS, the
        // latter two rounded up to a multiple of 1024, and at least 2048.
        for (mtu, expected) in [
            (64, 2048),
            (1500, 2048),
            (1898, 2048),
            (1899, 2176),
            (9000, 9344),
            (14000, 14464),
        ] {
            assert_eq!(data_room(mtu), expected, "{mtu}");
        }
    }

    #[test]
    fn port_pool_size_covers_rings_and_lcore_reserve() {
        assert_eq!(port_pool_size(1, 1024, 1, 8).unwrap(), 6144);
        assert_eq!(port_pool_size(2, 1024, 2, 8).unwrap(), 8192);
        // Distinct queue and lcore counts: 3 * 2048 + 1024 + 4 * 512.
        assert_eq!(port_pool_size(3, 2048, 1, 4).unwrap(), 9216);
    }

    #[test]
    fn port_pool_size_rounds_rxd_up_to_power_of_two() {
        assert_eq!(port_pool_size(1, 100, 1, 8).unwrap(), 5248);
        assert_eq!(port_pool_size(1, 32768, 1, 8).unwrap(), 37888);
        // Each ring is rounded up, not the sum of all rings.
        assert_eq!(port_pool_size(3, 1100, 1, 4).unwrap(), 9216);
    }

    #[test]
    fn port_pool_size_rejects_zero_rxd() {
        let err = port_pool_size(1, 0, 1, 8).unwrap_err();
        assert!(err.to_string().contains("rxd must be at least 1"), "{err}");
    }

    #[test]
    fn port_pool_size_rejects_total_exceeding_u32() {
        let err = port_pool_size(65535, 65535, 65535, 8).unwrap_err();
        assert!(err.to_string().contains("exceeds u32"), "{err}");
        // Rx and tx fit in u32; only adding the lcore reserve overflows.
        let err = port_pool_size(65535, 65535, 0, 128).unwrap_err();
        assert!(err.to_string().contains("exceeds u32"), "{err}");
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::config::{MAX_MTU, MIN_MTU};

    // Every MTU a port accepts.
    #[kani::proof]
    fn a_whole_frame_of_every_mtu_fits_in_one_mbuf() {
        let mtu: u16 = kani::any_where(|m| *m >= MIN_MTU && *m <= MAX_MTU);
        let headroom = ffi::DPDK_MBUF_HEADROOM as usize;

        let room = usize::from(data_room(mtu));

        // The MTU, the Ethernet header, one VLAN tag and the FCS.
        assert!(room >= headroom + usize::from(mtu) + 14 + 4 + 4);
        assert!(room >= 2048);
        assert!(room == 2048 || (room - headroom) % 1024 == 0);
    }
}
