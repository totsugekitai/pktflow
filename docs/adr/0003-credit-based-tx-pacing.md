# 0003. Pace Tx by credit and define bit rates at L2

- Status: Superseded by [0009](0009-pace-by-frame-cost.md)
- Date: 2026-07-07
- Source: design notes

## Context

Streams need a configurable rate in packets or bits per second. The Tx worker is generic over the `backend::Port` trait and does not know about DPDK.

## Decision

- The pacer in `src/worker/tx.rs` works by credit: elapsed time multiplied by the rate, minus the frames already granted, is the number of frames that may be sent now. While there is no credit, the worker spins.
- Time comes from `std::time::Instant`.
- A bit rate counts L2 frames without the FCS, preamble, and inter-frame gap. It is converted to packets per second once, from the frame length.

## Alternatives

- The DPDK TSC as the time source: rejected, because it would tie the Tx worker to the DPDK backend.
- Defining bit rates as L1 line rate: rejected, because the configured value could not be checked directly against the byte counters.

## Consequences

- Bursts never run ahead of the target rate.
- Spinning keeps the lcore at 100 %, which is normal for a poll-mode design.
- A configured bit rate is lower than the rate the same traffic occupies on the wire.
