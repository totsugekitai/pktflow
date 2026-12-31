//! Counts received frames for the flows that sent them.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock, RwLockReadGuard},
};

use crate::{proto::signature::Signature, worker::stats::PortCounters};

/// The flows to count, by the signature of their frames.
pub type FlowTable = HashMap<Signature, Arc<PortCounters>>;

/// The flows to count on one port, shared through clones between the Rx worker
/// of the port and whoever knows the flows.
#[derive(Clone, Default)]
pub struct RxFlows(Arc<RwLock<FlowTable>>);

impl RxFlows {
    /// Replaces all flows to count.
    pub fn set(&self, flows: FlowTable) {
        // The lock guard is gone at the end of this statement, so the old map
        // is freed without it.
        let _old = std::mem::replace(&mut *self.0.write().unwrap(), flows);
    }

    /// Whether the flows could be replaced now, without waiting.
    #[cfg(test)]
    pub fn is_unlocked(&self) -> bool {
        self.0.try_write().is_ok()
    }

    /// Starts the count of one received burst.
    pub fn tally(&self) -> Tally<'_> {
        Tally {
            flows: self,
            table: None,
            run: None,
        }
    }
}

/// The count of one received burst, complete once dropped.
pub struct Tally<'a> {
    flows: &'a RxFlows,
    /// The flows, locked from the first frame of the burst to its end.
    table: Option<RwLockReadGuard<'a, FlowTable>>,
    /// The consecutive frames of one signature not yet added to its flow.
    run: Option<Run>,
}

struct Run {
    signature: Signature,
    frames: u64,
    bytes: u64,
}

impl Tally<'_> {
    pub fn count(&mut self, frame: &[u8]) {
        let flows = self.flows;
        // Locked only now, after the frames were received, and not before
        // polling: the daemon publishes a flow before its Tx starts, so a
        // frame of it that has been received always finds it.
        let table = self.table.get_or_insert_with(|| flows.0.read().unwrap());
        // Nothing to look for, so no frame needs to be parsed.
        if table.is_empty() {
            return;
        }
        let Some(signature) = Signature::read(frame) else {
            return;
        };
        let bytes = frame.len() as u64;
        match &mut self.run {
            Some(run) if run.signature == signature => {
                run.frames += 1;
                run.bytes += bytes;
            }
            _ => {
                self.add_run();
                self.run = Some(Run {
                    signature,
                    frames: 1,
                    bytes,
                });
            }
        }
    }

    /// Adds the current run to the counters of its flow, if it has one.
    fn add_run(&mut self) {
        let Some(run) = self.run.take() else {
            return;
        };
        if let Some(counters) = self.table.as_ref().and_then(|t| t.get(&run.signature)) {
            counters.add_rx(run.frames, run.bytes);
        }
    }
}

impl Drop for Tally<'_> {
    fn drop(&mut self) {
        self.add_run();
    }
}

/// What tests of the counting of received frames share.
#[cfg(test)]
pub mod test_support {
    use super::*;

    /// An ARP frame of 48 bytes signed `signature`.
    pub fn signed_frame(signature: Signature) -> Vec<u8> {
        let mut frame = vec![0; 42];
        frame[12..14].copy_from_slice(&[0x08, 0x06]);
        signature.write_to(&mut frame).unwrap();
        frame
    }

    /// Whether `rx_flows` counts a frame signed `signature` in `counters`.
    pub fn counts(rx_flows: &RxFlows, signature: Signature, counters: &PortCounters) -> bool {
        let before = counters.snapshot().rx_frames;
        rx_flows.tally().count(&signed_frame(signature));
        counters.snapshot().rx_frames > before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::stream::{L3Spec, StreamSpec};

    /// A frame of `len` bytes signed `signature`.
    fn frame(signature: u8, len: usize) -> Vec<u8> {
        let mut frame = unsigned(len);
        Signature::new([signature; 6]).write_to(&mut frame).unwrap();
        frame
    }

    /// An IPv4 frame of `len` bytes with its dummy payload.
    fn unsigned(len: usize) -> Vec<u8> {
        StreamSpec {
            src_mac: [2, 0, 0, 0, 0, 1].into(),
            dst_mac: [2, 0, 0, 0, 0, 2].into(),
            vlan: None,
            l3: L3Spec::Ipv4 {
                src: [10, 0, 0, 1].into(),
                dst: [10, 0, 0, 2].into(),
                ttl: 64,
                protocol: 17,
            },
            payload_len: len - 34,
            count: 1,
            rate: None,
        }
        .build_frame()
    }

    /// New counters for each of the signatures, set as the flows of `rx_flows`.
    fn set<const N: usize>(rx_flows: &RxFlows, signatures: [u8; N]) -> [Arc<PortCounters>; N] {
        let counters = signatures.map(|_| Arc::new(PortCounters::new()));
        let table = signatures
            .iter()
            .zip(&counters)
            .map(|(&s, c)| (Signature::new([s; 6]), c.clone()))
            .collect();
        rx_flows.set(table);
        counters
    }

    /// Frames and bytes received.
    fn rx(counters: &PortCounters) -> (u64, u64) {
        let s = counters.snapshot();
        (s.rx_frames, s.rx_bytes)
    }

    fn count_burst(rx_flows: &RxFlows, frames: &[Vec<u8>]) {
        let mut tally = rx_flows.tally();
        for frame in frames {
            tally.count(frame);
        }
    }

    #[test]
    fn a_burst_counts_the_frames_and_bytes_of_every_flow() {
        let rx_flows = RxFlows::default();
        let [a, b] = set(&rx_flows, [1, 2]);

        count_burst(
            &rx_flows,
            &[
                frame(1, 60),
                frame(1, 70),
                frame(2, 80),
                frame(1, 90),
                frame(2, 100),
                frame(2, 110),
            ],
        );

        assert_eq!(rx(&a), (3, 220));
        assert_eq!(rx(&b), (3, 290));
    }

    #[test]
    fn frames_of_no_known_flow_count_for_none_and_lose_none_of_a_flow() {
        let rx_flows = RxFlows::default();
        let [a] = set(&rx_flows, [1]);

        count_burst(
            &rx_flows,
            &[
                frame(9, 60),
                frame(1, 70),
                unsigned(80),
                frame(1, 90),
                frame(9, 60),
                frame(1, 100),
                Vec::new(),
            ],
        );

        assert_eq!(rx(&a), (3, 260));
    }

    #[test]
    fn the_flows_are_those_at_the_first_frame_and_stay_until_the_burst_ends() {
        let rx_flows = RxFlows::default();
        let [old] = set(&rx_flows, [1]);
        // Created before the frames are received.
        let mut tally = rx_flows.tally();

        // Or setting them would never return.
        assert!(rx_flows.is_unlocked());
        let [new] = set(&rx_flows, [2]);
        tally.count(&frame(2, 60));

        // A change now waits for the end of the burst.
        assert!(!rx_flows.is_unlocked());
        tally.count(&frame(1, 70));
        drop(tally);
        assert!(rx_flows.is_unlocked());
        assert_eq!(rx(&new), (1, 60));
        // Replaced, not added to.
        assert_eq!(rx(&old), (0, 0));
    }

    #[test]
    fn a_burst_holds_no_lock_before_its_first_frame() {
        let rx_flows = RxFlows::default();
        let _tally = rx_flows.tally();

        assert!(rx_flows.is_unlocked());
    }
}
