# 0008. Verify Rust code with Kani and Miri

- Status: Accepted
- Date: 2026-12-30
- Source: pull request [#25](https://github.com/totsugekitai/pktflow/pull/25), design notes

## Context

Tests only cover the inputs someone thought of. pktflow parses frames from the network and contains `unsafe` code, so it is worth checking more than that.

## Decision

- Use Kani to prove properties for all inputs within a bound. Proofs live in `#[cfg(kani)] mod proofs` at the end of the module they cover.
- Use Miri to find undefined behavior on the paths that existing tests take.

## Alternatives

- Lean, through Aeneas: rejected. It supports neither `unsafe` code nor concurrency, so it would not reach the riskiest parts of pktflow, the DPDK FFI and the shutdown sequence.

## Consequences

- Neither tool can check calls into DPDK, and Kani does not support concurrency. Those parts still depend on review and on runs with real NICs.
- A proof holds only within its bounds and assumptions.
- Some code cannot be proven at present. See [testing.md](../conventions/testing.md#known-limits).
