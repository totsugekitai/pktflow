use std::sync::{Mutex, atomic::Ordering, mpsc};

use anyhow::{Error, Result};
use tracing::{debug, error, info};

use crate::backend::{
    Worker,
    dpdk::capture::{CaptureCounters, CaptureSession, CaptureStatistics},
};

/// Upper bound on packets written to the file in one call.
const WRITE_BATCH: usize = 32;

/// The final values of [`CaptureCounters`].
#[derive(Debug, Clone, Copy)]
struct Uncaptured {
    dropped: u64,
    filtered: u64,
}

impl From<&CaptureCounters> for Uncaptured {
    fn from(counters: &CaptureCounters) -> Self {
        Self {
            dropped: counters.dropped.load(Ordering::Relaxed),
            filtered: counters.filtered.load(Ordering::Relaxed),
        }
    }
}

/// What became of the packets given to the capture file.
#[derive(Debug, Default)]
struct WriteTally {
    written: u64,
    /// Of the batch that could not be written and of those after it.
    lost: u64,
}

impl WriteTally {
    /// Writes a batch of `packets` with `write` and counts it. Returns the
    /// error to log. After a failed write nothing more is written: the batch
    /// is dropped with `write`, which returns its mbufs to the pool, and
    /// counted as lost. A partly written record or block garbles what follows.
    fn write(&mut self, packets: u64, write: impl FnOnce() -> Result<()>) -> Option<Error> {
        if self.has_failed() {
            self.lost += packets;
            return None;
        }
        match write() {
            Ok(()) => {
                self.written += packets;
                None
            }
            Err(e) => {
                self.lost += packets;
                Some(e)
            }
        }
    }

    fn has_failed(&self) -> bool {
        self.lost > 0
    }

    /// The statistics of the capture, if they are to be written.
    fn statistics(&self, uncaptured: Uncaptured) -> Option<CaptureStatistics> {
        let Uncaptured { dropped, filtered } = uncaptured;
        (!self.has_failed()).then(|| CaptureStatistics {
            ifrecv: self.written + dropped + filtered,
            ifdrop: dropped,
        })
    }
}

/// Hands everything from `packets` to `write` in batches of at most
/// [`WRITE_BATCH`], in order, until every sender is gone and the queue is
/// empty.
fn drain_batches<T>(packets: &mpsc::Receiver<T>, mut write: impl FnMut(Vec<T>)) {
    loop {
        // Block until a packet arrives, then greedily batch what is
        // already queued to amortize the write syscall.
        let Ok(first) = packets.recv() else {
            break;
        };
        let mut batch = vec![first];
        while batch.len() < WRITE_BATCH {
            let Ok(m) = packets.try_recv() else {
                break;
            };
            batch.push(m);
        }
        write(batch);
    }
}

/// Occupies one execution context (a DPDK lcore) and owns the capture
/// file I/O. The Rx path only copies received mbufs and queues them;
/// this worker is the single place where capture data hits the disk,
/// so file write latency never stalls the Rx poll loop.
///
/// It finishes when every sender is gone (the capture is detached from
/// the port), after draining the queue and writing the statistics.
pub struct PcapWorker {
    // Worker::run takes &self, so the session (file writer) needs
    // interior mutability. The lock is uncontended: only this worker
    // touches it.
    session: Mutex<CaptureSession>,
}

impl PcapWorker {
    pub fn new(session: CaptureSession) -> Self {
        Self {
            session: Mutex::new(session),
        }
    }
}

impl Worker for PcapWorker {
    fn run(&self) {
        debug!("Pcap worker running.");
        let mut guard = self.session.lock().unwrap();
        let session = &mut *guard;
        let mut tally = WriteTally::default();
        drain_batches(&session.packets, |batch| {
            let nb_pkts = batch.len() as u64;
            if let Some(e) = tally.write(nb_pkts, || session.writer.write_packets(batch)) {
                error!("Error while writing capture, the file ends here: {e:#}");
            }
        });
        let uncaptured = Uncaptured::from(&*session.counters);
        let port_id = session.port_id;
        if let Some(statistics) = tally.statistics(uncaptured)
            && let Err(e) = session.writer.write_stats(port_id, statistics)
        {
            error!("Error while writing capture stats: {e:#}");
        }
        let WriteTally { written, lost } = tally;
        let Uncaptured { dropped, filtered } = uncaptured;
        info!(
            "Capture completed! ({written} packets written, {dropped} dropped, \
             {filtered} filtered out, {lost} lost to write errors)"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc::RecvTimeoutError, thread, time::Duration};

    use anyhow::anyhow;

    use super::*;

    /// Generous bound for anything that must happen.
    const TIMEOUT: Duration = Duration::from_secs(10);

    /// How long the end of the loop is watched for while it must not come.
    const QUIET: Duration = Duration::from_millis(50);

    /// Runs [`drain_batches`] on a thread, which is never joined so that a loop
    /// that does not end cannot hang a test. It reports each batch written, and
    /// `None` when the function has returned.
    fn spawn_drain(packets: mpsc::Receiver<usize>) -> mpsc::Receiver<Option<Vec<usize>>> {
        let (report, events) = mpsc::channel();
        thread::spawn(move || {
            drain_batches(&packets, |batch| report.send(Some(batch)).unwrap());
            report.send(None).unwrap();
        });
        events
    }

    #[test]
    fn queued_packets_are_written_in_order_in_full_batches() {
        let (sender, packets) = mpsc::channel();
        let items: Vec<usize> = (0..2 * WRITE_BATCH + 1).collect();
        for &item in &items {
            sender.send(item).unwrap();
        }
        drop(sender);

        let events = spawn_drain(packets);

        for batch in items.chunks(WRITE_BATCH) {
            assert_eq!(events.recv_timeout(TIMEOUT), Ok(Some(batch.to_vec())));
        }
        assert_eq!(events.recv_timeout(TIMEOUT), Ok(None));
    }

    #[test]
    fn an_empty_queue_is_waited_on_while_a_sender_is_left() {
        let (sender, packets) = mpsc::channel();
        let events = spawn_drain(packets);

        // Before the first packet, and again after one has been written.
        for item in [1, 2] {
            assert_eq!(events.recv_timeout(QUIET), Err(RecvTimeoutError::Timeout));
            sender.send(item).unwrap();
            assert_eq!(events.recv_timeout(TIMEOUT), Ok(Some(vec![item])));
        }
        assert_eq!(events.recv_timeout(QUIET), Err(RecvTimeoutError::Timeout));
        drop(sender);
        assert_eq!(events.recv_timeout(TIMEOUT), Ok(None));
    }

    #[test]
    fn nothing_more_is_written_after_a_failed_write() {
        let mut tally = WriteTally::default();
        let mut writes = 0;
        let mut write = |tally: &mut WriteTally, packets, succeeds: bool| {
            tally.write(packets, || {
                writes += 1;
                if succeeds {
                    Ok(())
                } else {
                    Err(anyhow!("disk full"))
                }
            })
        };
        let uncaptured = Uncaptured {
            dropped: 10,
            filtered: 100,
        };
        assert!(write(&mut tally, 3, true).is_none());
        assert_eq!(
            tally.statistics(uncaptured),
            Some(CaptureStatistics {
                ifrecv: 113,
                ifdrop: 10
            })
        );

        let logged = write(&mut tally, 5, false).expect("not logged");
        assert_eq!(logged.to_string(), "disk full");
        assert!(write(&mut tally, 2, false).is_none());
        assert!(write(&mut tally, 4, true).is_none());

        assert_eq!(writes, 2);
        assert_eq!((tally.written, tally.lost), (3, 11));
        // The file ends in what may be part of a record.
        assert_eq!(tally.statistics(uncaptured), None);
    }
}
