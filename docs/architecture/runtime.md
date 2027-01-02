# Runtime behavior

## Lcores and threads

The `lcores` setting lists the cores DPDK may use. One of them becomes the EAL main lcore and runs `main`. Each worker occupies one of the others until it finishes, so the number of lcores limits what can run at once.

| Runs on | One-shot mode | Daemon mode |
|---------|---------------|-------------|
| Main lcore | Startup, then waiting for the workers | The daemon loop |
| Log worker | 1 | 1 |
| Rx worker | 1 | 1 per configured port |
| Tx worker | 1 | 1 per port with a transmitting or paused flow |
| Capture worker | 1 if `[capture]` is set | 1 per running capture |

One-shot mode therefore needs 4 lcores, or 5 with a capture. In daemon mode, the lcore of a finished worker is reclaimed before the next command runs. If no lcore is free, starting a worker fails with `No available lcore`.

The API server runs on its own OS thread, not on a worker lcore.

## Data flow

**Tx**: the frames of a stream or flow are built before the worker starts, or before it is given a flow or a new size of one while it runs. The Tx worker takes as many as the pacer allows, up to 16, and passes them to `Port::send_frames`, which writes them into mbufs and polls until the NIC has accepted all of them. Only the parts that are not zero are written, mostly the headers and the signature, because the payload of an mbuf in the Tx mempool is zero already (see [ADR 0011](../adr/0011-write-only-what-differs.md)). Streams or flows of one port are sent one after another: the worker is always on the first one that is neither finished, stopped, nor paused.

**Rx**: the Rx worker polls `Port::recv_frames` without pause and counts what arrives, for the port and, in daemon mode, for the flows received there. It recognizes the frames of a flow by a signature in them (see [ADR 0010](../adr/0010-match-flows-by-signature.md)). Payloads are not kept.

**Capture**: while a capture is attached, the port copies each received mbuf that matches the filters of the capture into a separate capture mempool on the Rx lcore, so that timestamps are taken on arrival, and queues the copy. The capture worker writes the queue to a pcapng or pcap file. If it falls behind, the capture pool runs dry and further packets are dropped from the capture. Rx never waits for the disk.

**Logs**: a record is formatted on the core that emits it and sent over a channel. Only the log worker writes to stdout.

**Statistics**: see [ADR 0002](../adr/0002-statistics-without-worker.md).

**API requests** (daemon mode):

```
client -> http.rs -> api.rs --Command--> daemon loop --> backend
client <- http.rs <- api.rs <---Reply--- (main lcore)
```

The daemon loop executes commands one at a time, which keeps every control call to DPDK on one thread. A slow command delays the ones after it. Finding a slice in a large capture file is slow, so the daemon loop only opens the file, and a thread of the API server's runtime reads it.

## Shared state

- A port is an `Arc<RwLock<Port>>`. Sending and receiving both take the write lock for one burst, so the Tx and Rx workers of the same port take turns. The daemon loop reads the status and the speed of the link through `PortLink`, which does not take this lock: the driver can take milliseconds to answer, and frames would be lost if Rx had to wait for it.
- Workers are stopped through a `StopFlag`, which they check between bursts. The [shutdown signals](../specs/oneshot-config.md#command-line) set a process-wide flag that Tx and Rx workers and the daemon loop also check.
- The flows of a running Tx worker are controlled through a `PatternQueue`. The daemon loop stops, pauses, resumes, changes, and adds flows while it holds the lock of the queue, so that the worker sees all changes of one request at once. It then sets a flag, which the worker checks between bursts. Only when the flag is set, or when it is done with a flow, does the worker take the lock and choose the flow to send again. It is not restarted, and it keeps the position of every flow. While it is not on a flow, the pacer of that flow accrues no credit. Starting a flow that is already in the worker stops the old one and adds the new one in one change, because a worker without other flows would otherwise end in between.
- The worker holds the lock of a flow's frames while it is on that flow. To stop a flow, the daemon loop takes that lock to wait until the worker has left the flow, then frees the frames, which no longer count toward the memory limit.
- The rate of a flow is behind the same lock as its frames. To change either while the flow runs, the daemon loop holds the lock of the queue, sets the flag so that the worker leaves the flow, and then replaces them. The old frames are freed by the daemon loop, not by the worker. The pacer starts at the new rate with neither credit nor debt, but the time limit and the gaps of the flow go on.
- While all unfinished flows are paused, the worker stays on its lcore and spins. It does not end while any flow is paused, even one that has just finished: that flow would then count as stopped, and a resume would send it again. A failure to send is the exception: it ends the worker with all its flows.
- A Tx worker closes its queue in the same step in which it decides that all flows are done. Flows can no longer be added then, so the daemon loop starts a new worker for them.
- The flows that an Rx worker counts are in a table (`RxFlows`) behind a lock. The daemon loop replaces the table before it starts a flow, and the worker locks it for the rest of a burst when it counts the first frame of it, after the frames were received. A frame of a flow therefore never arrives before the worker knows the flow.
- The capture worker has no flag. It finishes once the capture is detached from the port and the queue is empty.

## Startup

1. Parse the config file.
2. Initialize the EAL. The log timestamps need its timer.
3. Install the log subscriber and the handler for the shutdown signals. Until then, they end the process at once unless they are ignored.
4. Initialize the ports. In daemon mode there are none yet.
5. Start the log worker.
6. Run the selected mode. One-shot mode attaches the capture before the Rx worker starts, so that no received frame is missed.

## Shutdown

The order matters. `rte_eal_cleanup()` spins forever, with one core at 100 % and no message, if a worker is still running.

1. In daemon mode, tell the API server to stop. Requests still waiting for the daemon loop are answered with 503.
2. Stop and wait for the Tx, Rx, and capture workers. The capture is detached before its worker is waited for. In daemon mode, then wait for the API thread.
3. Emit the last log record, then stop the log worker, which writes out its queue first.
4. Drop the backend. The ports are dropped first and the EAL last.

Once the log worker is running, no error may return before these steps are complete. This is why `run_until_shutdown` in `src/main.rs` keeps the result of the selected mode and returns it only at the end. A new worker must be part of this sequence too.

A panic on the main thread skips steps 1, 2, and 4: the handles of the running workers are lost, so they cannot be waited for. `run_until_shutdown` still performs step 3, then lets the process end with exit status 101 without dropping the backend. The end of the process stops the remaining workers. What they log after step 3 is discarded, because the log worker would never finish if they kept its queue filled. A capture that was running may be left incomplete. The hugepage files of the EAL stay in place until the next start, as after SIGKILL.
