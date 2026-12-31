use std::{
    ffi::CString,
    fs::File,
    os::fd::{FromRawFd, IntoRawFd},
    ptr::NonNull,
    slice::from_raw_parts,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
};

use anyhow::{Context, Error, Result, bail, ensure};

use crate::{
    backend::{
        CaptureSettings,
        dpdk::{ffi, mbuf::MbufBurst, mempool::Mempool, port::Port, tsc::TscClock},
        max_frame_len,
    },
    capture_format::{CaptureFormat, PcapRecord, PcapWriter},
    proto::{ether::FCS_LEN, filter::FrameFilter},
};

/// Smallest upper bound on captured bytes per packet. Longer frames are
/// truncated in the capture file (the original length is still recorded).
const MIN_SNAPLEN: u32 = 2048;

/// Upper bound on captured bytes per packet of a port with this MTU, so that
/// every frame it receives is captured whole.
fn snaplen(mtu: u16) -> u32 {
    MIN_SNAPLEN.max((max_frame_len(mtu) + FCS_LEN) as u32)
}

/// Data room of the mbufs of a pcap capture, which holds the headroom and a
/// plain copy of `snaplen` bytes in one segment.
fn pcap_data_room(snaplen: u32) -> Result<u16> {
    data_room(snaplen.saturating_add(ffi::DPDK_MBUF_HEADROOM))
}

fn data_room(size: u32) -> Result<u16> {
    u16::try_from(size).context("Capture mbuf size exceeds u16")
}

/// Judges what a write of `expected` bytes returned.
fn check_written(returned: isize, expected: u64) -> Result<()> {
    let written = u64::try_from(returned)
        .map_err(|_| Error::msg("Failed to write packets to pcapng file"))?;
    ensure!(
        written >= expected,
        "Only {written} of {expected} bytes were written to pcapng file"
    );
    Ok(())
}

/// Sizing of the capture mempool. It doubles as the backpressure buffer:
/// when the pcap worker falls behind, the pool runs dry and further
/// packets are dropped from the capture (never blocking the Rx path).
const CAPTURE_POOL_MBUFS: u32 = 8192;
const CAPTURE_POOL_CACHE: u32 = 256;

/// An mbuf holding a copy of a received frame, formatted as a pcapng block
/// for a pcapng capture. Freed on drop.
pub struct CapturedMbuf {
    ptr: NonNull<ffi::dpdk_mbuf_t>,
}

// The mbuf is exclusively owned and DPDK mempools are safe to
// alloc/free from on different lcores.
unsafe impl Send for CapturedMbuf {}

impl CapturedMbuf {
    /// The data of the first segment.
    fn data(&self) -> &[u8] {
        unsafe {
            let ptr = ffi::dpdk_mbuf_data(self.ptr.as_ptr()) as *const u8;
            from_raw_parts(ptr, ffi::dpdk_mbuf_data_len(self.ptr.as_ptr()).into())
        }
    }
}

/// A captured frame on its way to the writer.
pub enum CapturedFrame {
    /// A plain copy, for pcap.
    Pcap {
        mbuf: CapturedMbuf,
        /// The TSC when the frame was received.
        tsc: u64,
        original_len: u32,
    },
    /// A pcapng block, which holds its time stamp and original length itself.
    Pcapng(CapturedMbuf),
}

impl Drop for CapturedMbuf {
    fn drop(&mut self) {
        unsafe {
            ffi::dpdk_mbuf_free(self.ptr.as_ptr());
        }
    }
}

/// A pcapng capture file backed by librte_pcapng.
pub struct Pcapng {
    ptr: NonNull<ffi::dpdk_pcapng_t>,
}

// Only used by one worker at a time (moved, never shared).
unsafe impl Send for Pcapng {}

impl Pcapng {
    /// Takes ownership of `file`; the fd is closed when `self` drops.
    fn create(file: File) -> Result<Self> {
        let appname = CString::new(concat!("pktflow ", env!("CARGO_PKG_VERSION"))).unwrap();
        let fd = file.into_raw_fd();
        let ptr = unsafe { ffi::dpdk_pcapng_fdopen(fd, appname.as_ptr()) };
        match NonNull::new(ptr) {
            Some(ptr) => Ok(Self { ptr }),
            None => {
                // Reclaim the fd so it is not leaked.
                drop(unsafe { File::from_raw_fd(fd) });
                Err(Error::msg("Failed to open pcapng stream"))
            }
        }
    }

    fn add_interface(&mut self, port_id: u16) -> Result<()> {
        // Returns the number of bytes written on success, negative on error.
        let ret = unsafe { ffi::dpdk_pcapng_add_interface(self.ptr.as_ptr(), port_id) };
        if ret < 0 {
            return Err(Error::msg(format!(
                "Failed to add port {port_id} to pcapng file"
            )));
        }
        Ok(())
    }

    /// Writes the packets to the file. Despite its doc comment,
    /// rte_pcapng_write_packets (as of DPDK 23.11) never frees the
    /// mbufs; the caller must, or the capture pool drains for good.
    /// Here `pkts` keeps ownership and drops them after the write.
    pub fn write_packets(&mut self, pkts: Vec<CapturedMbuf>) -> Result<()> {
        let mut raw: Vec<*mut ffi::dpdk_mbuf_t> = pkts.iter().map(|m| m.ptr.as_ptr()).collect();
        let nb_pkts = raw.len() as u16;
        // The library does not notice a short write, as on a full disk, and
        // returns what was written.
        let expected = raw
            .iter()
            .map(|&m| u64::from(unsafe { ffi::dpdk_mbuf_pkt_len(m) }))
            .sum();
        let written =
            unsafe { ffi::dpdk_pcapng_write_packets(self.ptr.as_ptr(), raw.as_mut_ptr(), nb_pkts) };
        // Return the mbufs to the capture pool on both paths.
        drop(pkts);
        check_written(written, expected)
    }

    /// Writes an interface statistics block. Should be called once,
    /// after the last packet and before closing.
    pub fn write_stats(&mut self, port_id: u16, statistics: CaptureStatistics) -> Result<()> {
        let CaptureStatistics { ifrecv, ifdrop } = statistics;
        let written =
            unsafe { ffi::dpdk_pcapng_write_stats(self.ptr.as_ptr(), port_id, ifrecv, ifdrop) };
        if written < 0 {
            return Err(Error::msg("Failed to write stats to pcapng file"));
        }
        Ok(())
    }
}

impl Drop for Pcapng {
    fn drop(&mut self) {
        unsafe {
            ffi::dpdk_pcapng_close(self.ptr.as_ptr());
        }
    }
}

/// The file of a capture session.
pub enum CaptureWriter {
    Pcap {
        file: PcapWriter<File>,
        clock: TscClock,
    },
    Pcapng(Pcapng),
}

impl CaptureWriter {
    fn create(format: CaptureFormat, file: File, port_id: u16, snaplen: u32) -> Result<Self> {
        Ok(match format {
            CaptureFormat::Pcap => {
                let clock = TscClock::new()?;
                let file = PcapWriter::new(file, snaplen)
                    .context("Failed to write the pcap file header")?;
                Self::Pcap { file, clock }
            }
            CaptureFormat::Pcapng => {
                let mut pcapng = Pcapng::create(file)?;
                pcapng.add_interface(port_id)?;
                Self::Pcapng(pcapng)
            }
        })
    }

    /// Writes the frames to the file and returns their mbufs to the pool.
    pub fn write_packets(&mut self, frames: Vec<CapturedFrame>) -> Result<()> {
        match self {
            Self::Pcap { file, clock } => {
                let records = frames
                    .iter()
                    .map(|frame| match frame {
                        CapturedFrame::Pcap {
                            mbuf,
                            tsc,
                            original_len,
                        } => Ok(PcapRecord {
                            time: clock.unix_time(*tsc),
                            original_len: *original_len,
                            data: mbuf.data(),
                        }),
                        CapturedFrame::Pcapng(_) => bail!("A pcapng block for a pcap file"),
                    })
                    .collect::<Result<Vec<_>>>()?;
                file.write_records(records)
                    .context("Failed to write packets to pcap file")
            }
            Self::Pcapng(file) => {
                let blocks = frames
                    .into_iter()
                    .map(|frame| match frame {
                        CapturedFrame::Pcapng(block) => Ok(block),
                        CapturedFrame::Pcap { .. } => bail!("A pcap copy for a pcapng file"),
                    })
                    .collect::<Result<_>>()?;
                file.write_packets(blocks)
            }
        }
    }

    /// Writes the statistics of the capture, after the last packet. pcap has
    /// no place for them.
    pub fn write_stats(&mut self, port_id: u16, statistics: CaptureStatistics) -> Result<()> {
        match self {
            Self::Pcap { .. } => Ok(()),
            Self::Pcapng(file) => file.write_stats(port_id, statistics),
        }
    }
}

/// The frames of a capture that did not reach the writer, counted by the Rx
/// side and read by the worker.
#[derive(Debug, Default)]
pub struct CaptureCounters {
    /// Selected, but not copied or queued.
    pub dropped: AtomicU64,
    /// Not selected by the filter.
    pub filtered: AtomicU64,
}

/// What the statistics block of a capture says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureStatistics {
    pub ifrecv: u64,
    pub ifdrop: u64,
}

/// Decides what becomes of a received frame: `copy_and_queue`, which says
/// whether that worked, is called for the frames that `filter` selects.
fn offer_frame(
    filter: &FrameFilter,
    frame: &[u8],
    counters: &CaptureCounters,
    copy_and_queue: impl FnOnce() -> bool,
) {
    // Before copying, so that other frames take no mbuf of the pool.
    if !filter.matches(frame) {
        counters.filtered.fetch_add(1, Ordering::Relaxed);
    } else if !copy_and_queue() {
        counters.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// Rx-side half of a capture session, owned by the captured [`Port`]:
/// copies the received frames that match its filter into the capture
/// mempool and queues them for the pcap worker. Runs on the Rx lcore so
/// timestamps are taken at receive time, not at write time.
pub(super) struct Capture {
    port_id: u16,
    queue_id: u16,
    format: CaptureFormat,
    filter: FrameFilter,
    pool: Arc<Mutex<Mempool>>,
    tx: mpsc::Sender<CapturedFrame>,
    counters: Arc<CaptureCounters>,
    snaplen: u32,
}

impl Capture {
    pub(super) fn capture_burst<const N: usize>(&self, burst: &MbufBurst<N>) {
        let pool = self.pool.lock().unwrap();
        for m in burst.iter() {
            let copy_and_queue = || {
                let frame = match self.format {
                    CaptureFormat::Pcap => {
                        let tsc = unsafe { ffi::dpdk_rdtsc() };
                        let original_len = unsafe { ffi::dpdk_mbuf_pkt_len(m.as_ptr()) };
                        let copy = unsafe {
                            ffi::dpdk_mbuf_copy(m.as_ptr(), pool.ptr.as_ptr(), self.snaplen)
                        };
                        NonNull::new(copy).map(|ptr| CapturedFrame::Pcap {
                            mbuf: CapturedMbuf { ptr },
                            tsc,
                            original_len,
                        })
                    }
                    CaptureFormat::Pcapng => {
                        let block = unsafe {
                            ffi::dpdk_pcapng_copy_rx(
                                self.port_id,
                                self.queue_id,
                                m.as_ptr(),
                                pool.ptr.as_ptr(),
                                self.snaplen,
                            )
                        };
                        NonNull::new(block).map(|ptr| CapturedFrame::Pcapng(CapturedMbuf { ptr }))
                    }
                };
                // A failed copy means the capture pool is exhausted (the
                // writer is falling behind); a failed send means the writer
                // is gone. Either way the packet leaves the capture.
                frame.is_some_and(|frame| self.tx.send(frame).is_ok())
            };
            offer_frame(&self.filter, m.data(), &self.counters, copy_and_queue);
        }
    }
}

/// Writer-side half of a capture session, consumed by a pcap worker.
pub struct CaptureSession {
    pub writer: CaptureWriter,
    pub packets: mpsc::Receiver<CapturedFrame>,
    pub port_id: u16,
    /// Shared with [`Capture`].
    pub counters: Arc<CaptureCounters>,
    // Keeps the capture mempool alive while cloned mbufs are in flight.
    _pool: Arc<Mutex<Mempool>>,
}

/// Attaches a capture to the port's Rx path and returns the writer-side
/// session. Must be called before the Rx worker starts.
pub(super) fn setup(
    port: &mut Port,
    file: File,
    settings: CaptureSettings,
) -> Result<CaptureSession> {
    let CaptureSettings { format, filter } = settings;
    let port_id = port.id();
    let snaplen = snaplen(port.mtu());
    let mbuf_size = match format {
        CaptureFormat::Pcap => pcap_data_room(snaplen),
        CaptureFormat::Pcapng => data_room(unsafe { ffi::dpdk_pcapng_mbuf_size(snaplen) }),
    }?;
    // The name must be unique among live mempools; one capture per port
    // at a time is enforced by the callers, so the port id suffices.
    let pool = Mempool::new(
        &format!("capture-p{port_id}"),
        CAPTURE_POOL_MBUFS,
        CAPTURE_POOL_CACHE,
        mbuf_size,
    )?;

    let writer = CaptureWriter::create(format, file, port_id, snaplen)?;

    let (tx, packets) = mpsc::channel();
    let counters = Arc::new(CaptureCounters::default());
    port.set_capture(Capture {
        port_id,
        // The Rx path only polls queue 0 for now.
        queue_id: 0,
        format,
        filter,
        pool: pool.clone(),
        tx,
        counters: counters.clone(),
        snaplen,
    });

    Ok(CaptureSession {
        writer,
        packets,
        port_id,
        counters,
        _pool: pool,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_that_fails_or_is_cut_short_is_an_error() {
        check_written(100, 100).unwrap();
        check_written(0, 0).unwrap();
        let failed = check_written(-1, 100).unwrap_err().to_string();
        assert!(failed.contains("Failed to write"), "{failed}");
        for returned in [0, 99] {
            let short = check_written(returned, 100).unwrap_err().to_string();
            assert!(
                short.contains(&format!("{returned} of 100 bytes")),
                "{short}"
            );
        }
    }
    use crate::proto::filter::{FieldTest, Step};

    /// Offers `frame` to a filter for a first byte of 1, with a copy that
    /// succeeds or not. Returns how often the copy was asked for, and the
    /// dropped and filtered counts.
    fn offered(frame: &[u8], succeeds: bool) -> (u32, u64, u64) {
        let first_byte = FieldTest::new(0, 8, 1, 0, false).unwrap();
        let filter = FrameFilter::new(vec![Step::Custom(first_byte)]);
        let counters = CaptureCounters::default();
        let mut calls = 0;
        offer_frame(&filter, frame, &counters, || {
            calls += 1;
            succeeds
        });
        let CaptureCounters { dropped, filtered } = counters;
        (calls, dropped.into_inner(), filtered.into_inner())
    }

    #[test]
    fn a_selected_frame_is_offered_once_and_counted_nowhere() {
        assert_eq!(offered(&[1], true), (1, 0, 0));
    }

    #[test]
    fn a_frame_that_is_not_selected_counts_only_as_filtered() {
        assert_eq!(offered(&[2], true), (0, 0, 1));
    }

    #[test]
    fn a_frame_that_cannot_be_copied_or_queued_counts_only_as_dropped() {
        assert_eq!(offered(&[1], false), (1, 1, 0));
    }

    #[test]
    fn a_pcap_copy_has_room_for_the_headroom_and_the_snap_length() {
        for (mtu, room) in [(1500, 2048 + 128), (9000, 9022 + 128)] {
            assert_eq!(pcap_data_room(snaplen(mtu)).unwrap(), room, "MTU {mtu}");
        }
        assert_eq!(pcap_data_room(65535 - 128).unwrap(), 65535);
        for snaplen in [65535 - 127, u32::MAX] {
            let msg = pcap_data_room(snaplen).unwrap_err().to_string();
            assert!(msg.contains("exceeds u16"), "{msg}");
        }
    }

    #[test]
    fn snap_length_holds_a_whole_frame_of_the_mtu() {
        assert_eq!(snaplen(64), 2048);
        assert_eq!(snaplen(1500), 2048);
        // The frame and its FCS.
        assert_eq!(snaplen(9000), 9022);
        assert_eq!(snaplen(14000), 14022);
    }
}
