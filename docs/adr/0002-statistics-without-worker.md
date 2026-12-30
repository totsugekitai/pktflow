# 0002. Collect statistics without a dedicated worker

- Status: Accepted
- Date: 2026-07-07
- Source: design notes

## Context

Users need frame and byte counts per port. In pktflow a worker occupies a whole lcore, and the log worker already takes one. Reading counters is rare and cheap.

## Decision

Separate updating from reading, so that nothing has to poll:

- Software counters are atomics (`PortCounters`) that the Tx and Rx workers update with relaxed adds. A reader takes a snapshot whenever it needs one.
- Hardware counters are read from the NIC on request with `rte_eth_stats_get`.

## Alternatives

- A statistics worker: rejected, because it would spend an lcore on infrequent work.

## Consequences

- The four values of a snapshot are read one by one, so they may be slightly out of step with each other.
- In daemon mode, port counters are cumulative and survive starting and stopping Tx. Rates are derived from the difference between two metrics requests.
- Measurements that need every frame, such as latency or per-flow statistics, belong in the hot path of the existing Tx and Rx workers, not in a new worker. Per-flow Tx counters already work this way.
