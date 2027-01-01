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
        tx_frame::{TxFrame, Written},
    },
    proto::ether::FCS_LEN,
};

/// Mbufs each lcore keeps in its local cache of an Rx pool.
pub(super) const MBUF_CACHE_SIZE: u32 = 256;
/// Smallest data room of each mbuf in the pools of a port, headroom included,
/// which is the one for the default MTU. Rx buffers need more than the frame
/// itself.
const MIN_DATA_ROOM: u16 = 2048;
const _: () = assert!(
    data_room(DEFAULT_MTU) == MIN_DATA_ROOM
        && ffi::DPDK_MBUF_HEADROOM as usize + MAX_FRAME_LEN + FCS_LEN <= MIN_DATA_ROOM as usize,
    "the longest frame of the default MTU does not fit in an mbuf"
);
/// Mbufs reserved per lcore: DPDK lets a cache grow to 1.5x its size before
/// flushing, and the rest covers bursts in flight.
const LCORE_RESERVE: u32 = 2 * MBUF_CACHE_SIZE;
/// Mbufs each lcore keeps in its local cache of a Tx pool, fewer than of an Rx
/// pool to use less of the hugepages.
const TX_MBUF_CACHE_SIZE: u32 = 64;
/// Mbufs of a Tx pool reserved per lcore, as [`LCORE_RESERVE`].
const TX_LCORE_RESERVE: u32 = 2 * TX_MBUF_CACHE_SIZE;
/// Private area of each mbuf of a Tx pool, which holds its [`Written`]. It is a
/// whole cache line, so that the data room stays aligned to one.
const TX_PRIV_SIZE: u16 = 64;
const _: () = assert!(
    size_of::<Written>() <= TX_PRIV_SIZE as usize
        && align_of::<Written>() <= ffi::DPDK_MBUF_PRIV_ALIGN as usize
        && (TX_PRIV_SIZE as u32).is_multiple_of(ffi::DPDK_MBUF_PRIV_ALIGN),
    "the record of a written frame does not suit the private area of an mbuf"
);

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
        let pool = Self::create(name, nb_mbufs, cache_size, 0, data_room_size)?;
        Ok(Arc::new(Mutex::new(pool)))
    }

    fn create(
        name: &str,
        nb_mbufs: u32,
        cache_size: u32,
        priv_size: u16,
        data_room_size: u16,
    ) -> Result<Self> {
        let cname = CString::new(name).context("Mempool name contains null byte")?;
        let ptr = unsafe {
            ffi::dpdk_mempool_create(
                cname.as_ptr(),
                nb_mbufs,
                cache_size,
                priv_size,
                data_room_size,
            )
        };
        let ptr = NonNull::new(ptr).ok_or_else(|| {
            // A duplicate name yields EEXIST, exhausted hugepages ENOMEM.
            let errno = unsafe { ffi::dpdk_rte_errno() };
            Error::msg(format!(
                "Failed to create mempool {name} ({nb_mbufs} mbufs of {data_room_size} bytes): {}",
                std::io::Error::from_raw_os_error(errno)
            ))
        })?;
        Ok(Mempool { ptr })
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

/// The pool of the mbufs that a port sends. Each mbuf has a [`Written`] in its
/// private area, and its data room holds zeros but for what that records. It
/// stays so because the only writes into these mbufs are those of
/// [`TxPool::frame_burst`].
pub struct TxPool(Mempool);

impl TxPool {
    pub(super) fn new(name: &str, nb_mbufs: u32, data_room_size: u16) -> Result<Self> {
        let pool = Mempool::create(
            name,
            nb_mbufs,
            TX_MBUF_CACHE_SIZE,
            TX_PRIV_SIZE,
            data_room_size,
        )?;
        // Hugepage memory can hold old data. DPDK has zeroed the private areas,
        // which therefore record nothing.
        unsafe { ffi::dpdk_mempool_zero_data(pool.ptr.as_ptr()) };
        Ok(Self(pool))
    }

    /// A burst of mbufs that hold `frames`, at most `N` of them. On an error,
    /// the mbufs are freed.
    pub(super) fn frame_burst<const N: usize>(
        &mut self,
        frames: &[&TxFrame],
    ) -> Result<MbufBurst<N>> {
        let mut burst = MbufBurst::new();
        self.0.alloc_bulk(&mut burst, frames.len())?;
        // Safety: the burst was just allocated from a Tx pool.
        unsafe { burst.write_frames(frames)? };
        Ok(burst)
    }
}

// DPDK mempool objects are safe to share across lcores via Arc.
unsafe impl Send for Mempool {}
unsafe impl Sync for Mempool {}

/// Data room of each mbuf in the pools of a port with this MTU. Every received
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

/// Number of mbufs a port's Rx pool needs.
pub(super) fn rx_pool_size(nb_rxqs: u16, nb_rxd: u16, nb_lcores: usize) -> Result<u32> {
    // DPDK would read 0 as "use the driver default", whose size is unknown here.
    ensure!(nb_rxd > 0, "rxd must be at least 1");
    // Some PMDs (mlx5) round the ring size up to a power of two.
    let rings = u32::from(nb_rxqs).checked_mul(u32::from(nb_rxd).next_power_of_two());
    with_lcore_reserve(rings, nb_lcores, LCORE_RESERVE).with_context(|| {
        format!(
            "Mempool size for {nb_rxqs} rx queues of {nb_rxd} descriptors and \
             {nb_lcores} lcores exceeds u32"
        )
    })
}

/// Number of mbufs a port's Tx pool needs.
pub(super) fn tx_pool_size(nb_txqs: u16, nb_lcores: usize) -> Result<u32> {
    let rings = u32::from(nb_txqs).checked_mul(u32::from(TX_DESC));
    with_lcore_reserve(rings, nb_lcores, TX_LCORE_RESERVE).with_context(|| {
        format!("Mempool size for {nb_txqs} tx queues and {nb_lcores} lcores exceeds u32")
    })
}

/// The mbufs of the rings and `reserve` more for every lcore, `None` if that
/// exceeds u32.
fn with_lcore_reserve(rings: Option<u32>, nb_lcores: usize, reserve: u32) -> Option<u32> {
    let lcores = u32::try_from(nb_lcores).ok()?.checked_mul(reserve)?;
    rings?.checked_add(lcores)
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
    fn rx_pool_size_covers_rings_and_lcore_reserve() {
        assert_eq!(rx_pool_size(1, 1024, 8).unwrap(), 5120);
        assert_eq!(rx_pool_size(2, 1024, 8).unwrap(), 6144);
        // Distinct queue and lcore counts: 3 * 2048 + 4 * 512.
        assert_eq!(rx_pool_size(3, 2048, 4).unwrap(), 8192);
    }

    #[test]
    fn rx_pool_size_rounds_rxd_up_to_power_of_two() {
        assert_eq!(rx_pool_size(1, 100, 8).unwrap(), 4224);
        assert_eq!(rx_pool_size(1, 32768, 8).unwrap(), 36864);
        // Each ring is rounded up, not the sum of all rings.
        assert_eq!(rx_pool_size(3, 1100, 4).unwrap(), 8192);
    }

    #[test]
    fn rx_pool_size_rejects_zero_rxd() {
        let err = rx_pool_size(1, 0, 8).unwrap_err();
        assert!(err.to_string().contains("rxd must be at least 1"), "{err}");
    }

    #[test]
    fn rx_pool_size_rejects_total_exceeding_u32() {
        // The rings fit in u32; adding the lcore reserve overflows.
        let err = rx_pool_size(65535, 65535, 128).unwrap_err();
        assert!(err.to_string().contains("exceeds u32"), "{err}");
        let err = rx_pool_size(1, 1024, usize::MAX).unwrap_err();
        assert!(err.to_string().contains("exceeds u32"), "{err}");
    }

    #[test]
    fn tx_pool_size_covers_rings_and_lcore_reserve() {
        assert_eq!(tx_pool_size(1, 8).unwrap(), 2048);
        assert_eq!(tx_pool_size(2, 8).unwrap(), 3072);
        // Distinct queue and lcore counts: 3 * 1024 + 4 * 128.
        assert_eq!(tx_pool_size(3, 4).unwrap(), 3584);
    }

    #[test]
    fn tx_pool_size_rejects_total_exceeding_u32() {
        // The lcore reserve alone, and only the sum with the rings.
        for (txqs, lcores) in [(1, 1 << 25), (65535, (1 << 25) - 1), (1, usize::MAX)] {
            let err = tx_pool_size(txqs, lcores).unwrap_err();
            assert!(err.to_string().contains("exceeds u32"), "{err}");
        }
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
