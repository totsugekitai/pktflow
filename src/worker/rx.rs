use std::sync::{Arc, RwLock};

use tracing::{debug, error, info, trace};

use crate::{
    backend::{Port, Worker},
    proto::dump,
    signal,
    worker::{StopFlag, rx_flows::RxFlows, stats::PortCounters},
};

pub struct RxWorker<P: Port> {
    port: Arc<RwLock<P>>,
    stop: StopFlag,
    counters: Arc<PortCounters>,
    flows: RxFlows,
}

impl<P: Port> RxWorker<P> {
    pub fn new(
        port: Arc<RwLock<P>>,
        stop: StopFlag,
        counters: Arc<PortCounters>,
        flows: RxFlows,
    ) -> Self {
        Self {
            port,
            stop,
            counters,
            flows,
        }
    }
}

impl<P: Port> Worker for RxWorker<P> {
    fn run(&self) {
        debug!("Rx worker running.");
        let mut total_recv = 0;
        let mut f = true;
        // Receive until a shutdown signal or a stop from the owning task.
        while !signal::shutdown_requested() && !self.stop.is_signaled() {
            let mut bytes: u64 = 0;
            let mut tally = self.flows.tally();
            let nb_recv = self.port.write().unwrap().recv_frames(&mut |frame| {
                bytes += frame.len() as u64;
                tally.count(frame);
                // Formatting and forwarding every frame is expensive, so the
                // dump is gated behind its own target: when the filter leaves
                // it disabled, format_frame is never evaluated and nothing is
                // sent to the log worker. Enable with
                // RUST_LOG=info,pktflow::packet=trace.
                trace!(
                    target: "pktflow::packet",
                    "Received\n{}",
                    dump::format_frame(frame)
                );
            });
            // Ends the burst, also one that failed part way.
            drop(tally);
            match nb_recv {
                Ok(0) => {
                    if f {
                        trace!("Recv 0 frames.");
                        f = false;
                    }
                }
                Ok(nb_recv) => {
                    f = true;
                    trace!("Recv {nb_recv} frames.");
                    total_recv += nb_recv;
                    self.counters.add_rx(nb_recv as u64, bytes);
                }
                Err(e) => {
                    error!("Error while Rx {e:x?}");
                }
            }
        }
        info!("Rx completed! ({total_recv} frames received)");
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, VecDeque},
        sync::Mutex,
    };

    use anyhow::{Result, anyhow, bail};

    use super::*;
    use crate::{
        backend::PortStats,
        proto::signature::Signature,
        signal::test_support::in_own_process,
        worker::rx_flows::{FlowTable, test_support::signed_frame},
    };

    /// The frames of one `recv_frames` call, and whether it fails after
    /// delivering them.
    type Poll = (Vec<Vec<u8>>, bool);

    /// Delivers its polls, then stops the worker.
    struct FakePort {
        polls: VecDeque<Poll>,
        stop: StopFlag,
        /// A shutdown signal is raised while a poll delivers its frames.
        shutdown_on_recv: bool,
    }

    impl Port for FakePort {
        fn start(&mut self) -> Result<()> {
            bail!("not used")
        }

        fn wait_linkup(&self) -> Result<()> {
            bail!("not used")
        }

        fn link_up(&self) -> Result<bool> {
            bail!("not used")
        }

        fn link_speed(&self) -> Result<Option<u32>> {
            bail!("not used")
        }

        fn set_link(&mut self, _up: bool) -> Result<()> {
            bail!("not used")
        }

        fn send_frames(&mut self, _frames: &[&[u8]]) -> Result<usize> {
            bail!("not used")
        }

        fn recv_frames(&mut self, on_frame: &mut dyn FnMut(&[u8])) -> Result<usize> {
            let Some((frames, fails)) = self.polls.pop_front() else {
                self.stop.signal();
                return Ok(0);
            };
            frames.iter().for_each(|frame| on_frame(frame));
            if self.shutdown_on_recv {
                signal::test_support::request_shutdown();
            }
            if fails {
                return Err(anyhow!("the device is gone"));
            }
            Ok(frames.len())
        }

        fn stats(&self) -> Result<PortStats> {
            bail!("not used")
        }
    }

    fn signed(signature: u8) -> Vec<u8> {
        signed_frame(Signature::new([signature; 6]))
    }

    #[test]
    fn received_frames_count_for_the_port_and_for_their_flows() {
        if !in_own_process(
            module_path!(),
            "received_frames_count_for_the_port_and_for_their_flows",
        ) {
            return;
        }
        let flows = RxFlows::default();
        let flow = Arc::new(PortCounters::new());
        flows.set(HashMap::from([(Signature::new([1; 6]), flow.clone())]));
        let stop = StopFlag::new();
        let port = FakePort {
            polls: VecDeque::from([
                (vec![signed(1), signed(2), signed(1)], false),
                // Frames delivered before an error count for their flow.
                (vec![signed(1)], true),
                (vec![signed(1)], false),
            ]),
            stop: stop.clone(),
            shutdown_on_recv: false,
        };
        let counters = Arc::new(PortCounters::new());

        RxWorker::new(Arc::new(RwLock::new(port)), stop, counters.clone(), flows).run();

        let port = counters.snapshot();
        // As before, not those of a poll that failed.
        assert_eq!((port.rx_frames, port.rx_bytes), (4, 192));
        let flow = flow.snapshot();
        assert_eq!((flow.rx_frames, flow.rx_bytes), (4, 192));
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot call `signal`")]
    fn a_shutdown_signal_during_a_poll_stops_the_worker_after_that_burst() {
        if !in_own_process(
            module_path!(),
            "a_shutdown_signal_during_a_poll_stops_the_worker_after_that_burst",
        ) {
            return;
        }
        let stop = StopFlag::new();
        let port = FakePort {
            polls: VecDeque::from([(vec![signed(1)], false), (vec![signed(1)], false)]),
            stop: stop.clone(),
            shutdown_on_recv: true,
        };
        let counters = Arc::new(PortCounters::new());

        RxWorker::new(
            Arc::new(RwLock::new(port)),
            stop,
            counters.clone(),
            RxFlows::default(),
        )
        .run();

        assert_eq!(counters.snapshot().rx_frames, 1);
    }

    /// A [`FakePort`] that looks at the flow table on every poll after the
    /// first, and replaces it if the worker has let go of it.
    struct ReplacingPort {
        port: FakePort,
        flows: RxFlows,
        /// The table to set on the second poll.
        next: Option<FlowTable>,
        /// Whether the table was unlocked on each poll after the first.
        unlocked: Arc<Mutex<Vec<bool>>>,
        polled: bool,
    }

    impl Port for ReplacingPort {
        fn start(&mut self) -> Result<()> {
            self.port.start()
        }
        fn wait_linkup(&self) -> Result<()> {
            self.port.wait_linkup()
        }
        fn link_up(&self) -> Result<bool> {
            self.port.link_up()
        }
        fn link_speed(&self) -> Result<Option<u32>> {
            self.port.link_speed()
        }
        fn set_link(&mut self, up: bool) -> Result<()> {
            self.port.set_link(up)
        }
        fn send_frames(&mut self, frames: &[&[u8]]) -> Result<usize> {
            self.port.send_frames(frames)
        }
        fn recv_frames(&mut self, on_frame: &mut dyn FnMut(&[u8])) -> Result<usize> {
            if self.polled {
                let unlocked = self.flows.is_unlocked();
                self.unlocked.lock().unwrap().push(unlocked);
                // Setting a table that is locked would never return.
                if let Some(next) = self.next.take().filter(|_| unlocked) {
                    self.flows.set(next);
                }
            }
            self.polled = true;
            self.port.recv_frames(on_frame)
        }
        fn stats(&self) -> Result<PortStats> {
            self.port.stats()
        }
    }

    #[test]
    fn the_flow_table_is_free_between_bursts_and_a_new_one_counts_the_next() {
        if !in_own_process(
            module_path!(),
            "the_flow_table_is_free_between_bursts_and_a_new_one_counts_the_next",
        ) {
            return;
        }
        let flows = RxFlows::default();
        let (old, new) = (Arc::new(PortCounters::new()), Arc::new(PortCounters::new()));
        let table = |counters: &Arc<PortCounters>| {
            HashMap::from([(Signature::new([1; 6]), counters.clone())])
        };
        flows.set(table(&old));
        let stop = StopFlag::new();
        let unlocked = Arc::default();
        let port = ReplacingPort {
            port: FakePort {
                polls: VecDeque::from([
                    (vec![signed(1)], false),
                    (vec![signed(1), signed(1)], false),
                ]),
                stop: stop.clone(),
                shutdown_on_recv: false,
            },
            flows: flows.clone(),
            next: Some(table(&new)),
            unlocked: Arc::clone(&unlocked),
            polled: false,
        };
        let counters = Arc::new(PortCounters::new());

        RxWorker::new(Arc::new(RwLock::new(port)), stop, counters, flows).run();

        // The second poll, and the one that stops the worker.
        assert_eq!(*unlocked.lock().unwrap(), [true, true]);
        assert_eq!(old.snapshot().rx_frames, 1);
        assert_eq!(new.snapshot().rx_frames, 2);
    }
}
