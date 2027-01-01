# 0004. Give each port its own mempool

- Status: Superseded by [0011](0011-write-only-what-differs.md)
- Date: 2026-12-29
- Source: commit `f406be9`

## Context

All ports shared one pool of 8192 mbufs. Large Rx rings exhausted it, for example `rxd = 4096` on two ports or 8192 on one, and the port failed to start.

## Decision

Create one mempool per port, sized from the port's queue and descriptor counts plus a reserve for the mbuf cache of each lcore (`port_pool_size` in `src/backend/dpdk/mempool.rs`).

## Consequences

- Hugepage use grows with the number of ports and their descriptors.
- The Rx ring size is rounded up to a power of two when sizing the pool, because some drivers (mlx5) do the same.
- `rxd = 0`, which DPDK reads as "use the driver's default", cannot be accepted, because the size of the ring would be unknown.
- When building a port fails, its device must be detached before the pool is freed, so that the port can be added again.
- Captures use a separate pool with a fixed number of mbufs, so a slow capture never takes mbufs from the Rx path.
