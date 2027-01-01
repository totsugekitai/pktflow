use std::{
    ffi::CString,
    mem::MaybeUninit,
    ptr::NonNull,
    sync::{Arc, Mutex},
};

use anyhow::{Context, Error, Result, ensure};

use crate::backend::{
    self, DEFAULT_MTU,
    dpdk::{
        capture::Capture,
        ffi,
        mbuf::MbufBurst,
        mempool::{self, Mempool, TxPool},
        queue::{self, RxQueue, TX_DESC, TxQueue},
    },
    tx_frame::TxFrame,
};

const BURST_SIZE: usize = 16;
/// Consecutive zero-progress tx polls tolerated while the tx ring drains
/// before the queue is considered stuck (link down, ...).
const TX_STALL_LIMIT: u32 = 10_000;

/// The link of one port, read by its DPDK port id alone.
///
/// It exists so that the link can be read without the lock of the [`Port`]:
/// the driver may take milliseconds to answer, and the workers take that lock
/// for every burst. Reading it this way neither delays them nor waits for them.
///
/// Once the port is removed, DPDK finds the id unused and reading fails. A
/// port added later can get the same id, so the handle must not be kept longer
/// than its port.
pub struct PortLink {
    port_id: u16,
}

impl PortLink {
    /// Reads the current link status without waiting for negotiation.
    pub fn up(&self) -> Result<bool> {
        Ok(self.read()?.0)
    }

    /// The speed of the link in Mbit/s, `None` if the link is down or the
    /// driver does not know it. Does not wait either.
    pub fn speed(&self) -> Result<Option<u32>> {
        let (up, speed) = self.read()?;
        Ok(known_link_speed(up, speed))
    }

    /// Whether the link is up, and its speed in Mbit/s as the driver reports
    /// it.
    fn read(&self) -> Result<(bool, u32)> {
        let mut up = 0;
        let mut speed = 0;
        let ret = unsafe { ffi::dpdk_port_get_link(self.port_id, &mut up, &mut speed) };
        check_link(ret, up, speed)
    }
}

pub struct Port {
    ptr: NonNull<ffi::dpdk_port_t>,
    // The pools are freed after `drop` has closed or detached the device.
    rx_pool: Arc<Mutex<Mempool>>,
    tx_pool: TxPool,

    rxqs: Vec<RxQueue<queue::Setup>>,
    txqs: Vec<TxQueue<queue::Setup>>,

    capture: Option<Capture>,
    detach_on_drop: bool,
    /// Set by `set_link(false)`. Traffic is gated here because some drivers
    /// (mlx5) keep sending and receiving after `rte_eth_dev_set_link_down`.
    link_set_down: bool,
    mtu: u16,
    /// The MTU the device had before configuring changed it, to be restored on
    /// drop.
    restore_mtu: Option<u16>,
}

impl Port {
    pub(super) fn id(&self) -> u16 {
        unsafe { ffi::dpdk_port_get_id(self.ptr.as_ptr()) }
    }

    pub(super) fn mtu(&self) -> u16 {
        self.mtu
    }

    pub(super) fn set_capture(&mut self, capture: Capture) {
        self.capture = Some(capture);
    }

    /// Detaches the capture from the Rx path. Dropping the sender lets
    /// the pcap worker drain the queued packets and finish the file.
    pub fn disable_capture(&mut self) {
        self.capture = None;
    }

    /// Makes the drop also remove the device from the EAL (not just stop
    /// and close it), so the same device can be attached again later.
    /// Used when a port is removed at runtime rather than at exit.
    /// `PortBuilder::build` also starts with this set, so that a failed
    /// build detaches the device.
    pub(super) fn detach_on_drop(&mut self) {
        self.detach_on_drop = true;
    }

    /// A handle that reads the link of this port without access to it.
    pub(super) fn link(&self) -> PortLink {
        PortLink { port_id: self.id() }
    }

    fn send_burst<const N: usize>(&mut self, burst: &mut MbufBurst<N>) -> Result<()> {
        // A full tx ring makes tx_burst accept only part of the burst;
        // keep polling as long as the NIC drains it.
        let mut stalls = 0;
        while !burst.is_empty() {
            let before = burst.len();
            self.txqs[0].tx_burst(burst);
            if burst.len() < before {
                stalls = 0;
            } else {
                stalls += 1;
                if stalls >= TX_STALL_LIMIT {
                    return Err(Error::msg(format!(
                        "Tx queue stalled, {} pkts unsent",
                        burst.len()
                    )));
                }
            }
        }
        Ok(())
    }
}

impl backend::Port for Port {
    fn start(&mut self) -> Result<()> {
        let ret = unsafe { ffi::dpdk_port_start(self.ptr.as_ptr()) };
        if ret != 0 {
            return Err(Error::msg(format!("Failed to start port ({ret})")));
        }
        Ok(())
    }

    fn wait_linkup(&self) -> Result<()> {
        let ret = unsafe { ffi::dpdk_port_wait_linkup(self.ptr.as_ptr()) };
        if ret != 0 {
            return Err(Error::msg("Port link up timed out"));
        }
        Ok(())
    }

    fn set_link(&mut self, up: bool) -> Result<()> {
        let ret = unsafe { ffi::dpdk_port_set_link(self.ptr.as_ptr(), up as i32) };
        if ret < 0 {
            return Err(Error::msg(format!(
                "Failed to set link {} ({ret})",
                if up { "up" } else { "down" }
            )));
        }
        self.link_set_down = !up;
        Ok(())
    }

    fn send_frames(&mut self, frames: &[&TxFrame]) -> Result<usize> {
        if self.link_set_down {
            return Ok(0);
        }
        for chunk in frames.chunks(BURST_SIZE) {
            let mut burst = self.tx_pool.frame_burst::<BURST_SIZE>(chunk)?;
            self.send_burst(&mut burst)?;
        }
        Ok(frames.len())
    }

    fn recv_frames(&mut self, on_frame: &mut dyn FnMut(&[u8])) -> Result<usize> {
        let mut burst = MbufBurst::<BURST_SIZE>::new();
        let nb_recv = self.rxqs[0].rx_burst(&mut burst) as usize;
        if self.link_set_down {
            // Dropping the burst frees the mbufs.
            return Ok(0);
        }
        // The loop is the first to read the frames. Without this, one cache
        // miss per frame would cost more than all the other work on it. Both
        // ends are fetched, because what is read of a frame is its headers and
        // its signature (`proto::signature`), which is at the end of the
        // packet.
        burst.prefetch_data();
        for i in 0..nb_recv {
            on_frame(burst[i].data());
        }
        if let Some(capture) = &self.capture {
            capture.capture_burst(&burst);
        }
        Ok(nb_recv)
    }

    fn stats(&self) -> Result<backend::PortStats> {
        let mut raw = MaybeUninit::<ffi::dpdk_port_stats>::uninit();
        let ret = unsafe { ffi::dpdk_port_get_stats(self.ptr.as_ptr(), raw.as_mut_ptr()) };
        if ret < 0 {
            return Err(Error::msg(format!("Failed to read port stats ({ret})")));
        }
        // Safety: dpdk_port_get_stats fills every field on success (ret == 0).
        let raw = unsafe { raw.assume_init() };
        Ok(backend::PortStats {
            rx_packets: raw.rx_packets,
            tx_packets: raw.tx_packets,
            rx_bytes: raw.rx_bytes,
            tx_bytes: raw.tx_bytes,
            rx_missed: raw.rx_missed,
            rx_errors: raw.rx_errors,
            tx_errors: raw.tx_errors,
            rx_nombuf: raw.rx_nombuf,
        })
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        unsafe {
            if let Some(mtu) = self.restore_mtu {
                // Some drivers cannot change the MTU of a started device.
                let ret = ffi::dpdk_port_stop(self.ptr.as_ptr());
                if ret < 0 {
                    tracing::warn!("Failed to stop port before restoring its MTU ({ret})");
                }
                let ret = ffi::dpdk_port_set_mtu(self.ptr.as_ptr(), mtu);
                if ret < 0 {
                    tracing::warn!("Failed to restore the MTU of the port to {mtu} ({ret})");
                }
            }
            if self.detach_on_drop {
                if ffi::dpdk_port_detach(self.ptr.as_ptr()) < 0 {
                    tracing::error!("Failed to detach port from the EAL");
                }
            } else {
                ffi::dpdk_port_destroy(self.ptr.as_ptr());
            }
        }
    }
}

// DPDK port objects are safe to share across lcores via Arc.
unsafe impl Send for Port {}
unsafe impl Sync for Port {}

/// Judges the return value of `dpdk_port_configure`.
fn check_configure(ret: i32, nb_rxqs: u16, nb_txqs: u16, mtu: u16) -> Result<()> {
    if ret != 0 {
        return Err(Error::msg(format!(
            "Failed to configure port with {nb_rxqs} rx and {nb_txqs} tx queues and an MTU of \
             {mtu} ({ret})"
        )));
    }
    Ok(())
}

/// Judges the return value of `dpdk_port_get_link`, and gives whether the link
/// is up, and its speed in Mbit/s, from what it wrote.
fn check_link(ret: i32, up: i32, speed: u32) -> Result<(bool, u32)> {
    if ret < 0 {
        return Err(Error::msg(format!("Failed to read link status ({ret})")));
    }
    Ok((up != 0, speed))
}

/// The speed of a link in Mbit/s, if it is known.
fn known_link_speed(up: bool, speed: u32) -> Option<u32> {
    // DPDK reports RTE_ETH_SPEED_NUM_NONE (0) or _UNKNOWN (UINT32_MAX).
    Some(speed).filter(|&speed| up && speed != 0 && speed != u32::MAX)
}

/// The MTU to give a device back on drop, if configuring it for `configured`
/// changes the `previous` one.
fn mtu_to_restore(previous: u16, configured: u16) -> Option<u16> {
    (previous != configured).then_some(previous)
}

pub(super) struct PortBuilder {
    pci_addr: String,
    nb_rxqs: u16,
    nb_txqs: u16,
    nb_rxd: u16,
    nb_lcores: usize,
    mtu: u16,
}

impl PortBuilder {
    pub(super) fn new() -> Self {
        Self {
            pci_addr: String::new(),
            nb_rxqs: 0,
            nb_txqs: 0,
            nb_rxd: 0,
            nb_lcores: 0,
            mtu: DEFAULT_MTU,
        }
    }

    pub(super) fn pci_addr(mut self, addr: &str) -> Self {
        self.pci_addr = addr.to_string();
        self
    }

    pub(super) fn rx_queues(mut self, n: u16) -> Self {
        self.nb_rxqs = n;
        self
    }

    /// Number of descriptors in each rx queue's ring.
    pub(super) fn rx_descs(mut self, n: u16) -> Self {
        self.nb_rxd = n;
        self
    }

    pub(super) fn tx_queues(mut self, n: u16) -> Self {
        self.nb_txqs = n;
        self
    }

    pub(super) fn mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    /// Number of lcores that may use the port; sizes its mempools.
    pub(super) fn lcores(mut self, n: usize) -> Self {
        self.nb_lcores = n;
        self
    }

    pub(super) unsafe fn build(self) -> Result<Port> {
        // Computed before attaching so a bad configuration never touches the device.
        let rx_pool_size = mempool::rx_pool_size(self.nb_rxqs, self.nb_rxd, self.nb_lcores)?;
        let tx_pool_size = mempool::tx_pool_size(self.nb_txqs, self.nb_lcores)?;
        let pci_addr =
            CString::new(self.pci_addr.as_str()).context("PCI address contains null byte")?;
        let p = unsafe { ffi::dpdk_port_attach(pci_addr.as_ptr()) };
        let p = NonNull::new(p)
            .context("Failed to find or probe port (is it bound to a DPDK driver?)")?;
        let port_id = unsafe { ffi::dpdk_port_get_id(p.as_ptr()) };
        let detach = || {
            if unsafe { ffi::dpdk_port_detach(p.as_ptr()) } < 0 {
                tracing::error!("Failed to detach port from the EAL");
            }
        };
        // The names must be unique among live mempools.
        let rx_pool = Mempool::new(
            &format!("port-p{port_id}"),
            rx_pool_size,
            mempool::MBUF_CACHE_SIZE,
            mempool::data_room(self.mtu),
        )
        .inspect_err(|_| detach())?;
        // A failure detaches the device while the Rx pool still exists.
        let tx_pool = TxPool::new(
            &format!("port-tx-p{port_id}"),
            tx_pool_size,
            mempool::data_room(self.mtu),
        )
        .inspect_err(|_| detach())?;
        // From here on, an early return drops `port`, which detaches the
        // device before the pools are freed.
        let mut port = Port {
            ptr: p,
            rx_pool,
            tx_pool,
            rxqs: Vec::new(),
            txqs: Vec::new(),
            capture: None,
            detach_on_drop: true,
            link_set_down: false,
            mtu: self.mtu,
            restore_mtu: None,
        };
        unsafe {
            // Read before configuring, which changes it: some drivers (mlx5)
            // write the MTU to the kernel interface already then, also the
            // default one.
            let mut previous_mtu = 0;
            let ret = ffi::dpdk_port_get_mtu(p.as_ptr(), &mut previous_mtu);
            ensure!(ret == 0, "Failed to read the MTU of the port ({ret})");
            let ret = ffi::dpdk_port_configure(p.as_ptr(), self.nb_rxqs, self.nb_txqs, self.mtu);
            check_configure(ret, self.nb_rxqs, self.nb_txqs, self.mtu)?;
            // At once, so that a failure of a later step restores it too.
            port.restore_mtu = mtu_to_restore(previous_mtu, self.mtu);
            // Configuring got the MTU already, as `rxmode.mtu`, which sizes
            // the Rx side. Whether a driver also applies it to the device or
            // its kernel interface differs between drivers, so it is set
            // explicitly. Not for the default MTU: not every driver supports
            // setting it, and ports with that MTU must keep working.
            if self.mtu != DEFAULT_MTU {
                let ret = ffi::dpdk_port_set_mtu(p.as_ptr(), self.mtu);
                ensure!(
                    ret == 0,
                    "Failed to set the MTU of the port to {} ({ret})",
                    self.mtu
                );
            }
            let mut pool = port.rx_pool.lock().unwrap();
            for i in 0..self.nb_rxqs {
                port.rxqs
                    .push(RxQueue::new(port_id, i).setup(&mut pool, self.nb_rxd)?);
            }
            for i in 0..self.nb_txqs {
                port.txqs.push(TxQueue::new(port_id, i).setup(TX_DESC)?);
            }
        }
        port.detach_on_drop = false;
        Ok(port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_configure_reports_the_dpdk_error() {
        let err = check_configure(-22, 2000, 1, 9000).expect_err("a failure was accepted");
        assert_eq!(
            err.to_string(),
            "Failed to configure port with 2000 rx and 1 tx queues and an MTU of 9000 (-22)"
        );
    }

    #[test]
    fn check_link_gives_the_status_and_speed_dpdk_wrote() {
        assert_eq!(check_link(0, 1, 100_000).unwrap(), (true, 100_000));
        assert_eq!(check_link(0, 0, 0).unwrap(), (false, 0));
        // The status is not derived from the speed, nor the other way round.
        assert_eq!(check_link(0, 1, 0).unwrap(), (true, 0));
        assert_eq!(check_link(0, 0, 100_000).unwrap(), (false, 100_000));
    }

    #[test]
    fn check_link_reports_the_dpdk_error() {
        // -ENODEV. What is in `up` does not matter then.
        for up in [0, 1] {
            let err = check_link(-19, up, 0).expect_err("a failure was accepted");
            assert_eq!(err.to_string(), "Failed to read link status (-19)");
        }
    }

    #[test]
    fn a_link_speed_is_known_only_while_the_link_is_up_and_the_driver_names_it() {
        assert_eq!(known_link_speed(true, 100_000), Some(100_000));
        // RTE_ETH_SPEED_NUM_NONE and RTE_ETH_SPEED_NUM_UNKNOWN.
        assert_eq!(known_link_speed(true, 0), None);
        assert_eq!(known_link_speed(true, u32::MAX), None);
        assert_eq!(known_link_speed(false, 100_000), None);
    }

    #[test]
    fn a_changed_mtu_is_restored_whatever_the_configured_one_is() {
        for (previous, configured, restored) in [
            (1500, 1500, None),
            (9000, 1500, Some(9000)),
            (1500, 9000, Some(1500)),
            (9000, 9000, None),
        ] {
            assert_eq!(
                mtu_to_restore(previous, configured),
                restored,
                "{previous} -> {configured}"
            );
        }
    }

    #[test]
    fn check_configure_accepts_success() {
        assert!(check_configure(0, 1, 1, 1500).is_ok());
    }
}
