use std::sync::{Arc, RwLock};

use anyhow::Result;
use serde::Serialize;

use crate::{
    capture_format::CaptureFormat,
    proto::{ether::EtherHdr, filter::FrameFilter, vlan::VlanTag},
};

pub mod dpdk;

/// MTU of a port that is not configured with another one.
pub const DEFAULT_MTU: u16 = 1500;

/// Bytes a frame has beyond the MTU, the FCS aside: the Ethernet header (14)
/// and one VLAN tag (4).
const L2_OVERHEAD: usize = EtherHdr::LEN + VlanTag::LEN;

/// Longest frame, without the FCS, that a port with this MTU sends.
pub const fn max_frame_len(mtu: u16) -> usize {
    mtu as usize + L2_OVERHEAD
}

/// Longest frame, without the FCS, that a port sends with the default MTU,
/// VLAN tag included.
pub const MAX_FRAME_LEN: usize = max_frame_len(DEFAULT_MTU);

/// What a capture does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureSettings {
    pub format: CaptureFormat,
    /// The frames that are captured.
    pub filter: FrameFilter,
}

/// Hardware-level counters of one port as reported by the backend
/// (`rte_eth_stats` for DPDK). Values are cumulative since port start.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct PortStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Frames dropped by the NIC because the rx queues were full.
    pub rx_missed: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    /// Rx failures caused by mbuf allocation (mempool exhausted).
    pub rx_nombuf: u64,
}

/// A network port abstracted at the frame level. All backend-specific
/// buffer management (mempool, mbuf, burst) stays inside the implementation.
pub trait Port: Send + Sync {
    fn start(&mut self) -> Result<()>;
    fn wait_linkup(&self) -> Result<()>;
    /// Reads the current link status without waiting for negotiation.
    /// Safe to call from any thread while workers are polling the port.
    fn link_up(&self) -> Result<bool>;
    /// The speed of the link in Mbit/s, `None` if the link is down or the
    /// driver does not know it. Does not wait either.
    fn link_speed(&self) -> Result<Option<u32>>;
    /// Forces the link administratively up or down. Not every PHY/driver
    /// supports this. While it is down the port neither sends nor delivers
    /// frames, even where the driver would keep passing them; a new port is
    /// up.
    fn set_link(&mut self, up: bool) -> Result<()>;
    /// Sends the given frames onto the wire and returns how many were
    /// really sent, which are the first ones of `frames`. Frames are
    /// discarded, not sent, while the link is set down with
    /// [`Port::set_link`].
    fn send_frames(&mut self, frames: &[&[u8]]) -> Result<usize>;
    /// Polls once for received frames and invokes `on_frame` for each.
    /// Returns the number of frames received. While the link is set down with
    /// [`Port::set_link`], received frames are drained and discarded: they
    /// are neither delivered nor captured, and the result is 0.
    fn recv_frames(&mut self, on_frame: &mut dyn FnMut(&[u8])) -> Result<usize>;
    /// Reads the hardware counters. Safe to call from any thread while
    /// workers are polling the port.
    fn stats(&self) -> Result<PortStats>;
}

/// A unit of work executed on a backend-provided execution context
/// (a DPDK lcore, an OS thread, ...).
pub trait Worker: Send {
    fn run(&self);
}

/// A packet I/O backend. `name` identifies a port in backend-specific
/// notation (a PCI address for DPDK).
pub trait Backend {
    type Port: Port + 'static;
    /// Identifies a spawned worker so it can be waited on individually
    /// (an lcore for DPDK, a join handle for OS threads, ...).
    type Handle: Copy;

    fn port(&self, name: &str) -> Option<Arc<RwLock<Self::Port>>>;
    fn spawn<W: Worker + 'static>(&mut self, worker: W) -> Result<Self::Handle>;
    /// Blocks until the worker identified by `handle` has finished.
    fn wait(&self, handle: Self::Handle);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_frame_adds_the_ethernet_header_and_a_vlan_tag_to_the_mtu() {
        assert_eq!(max_frame_len(1500), 1518);
        assert_eq!(max_frame_len(9000), 9018);
        assert_eq!(MAX_FRAME_LEN, max_frame_len(DEFAULT_MTU));
    }
}
