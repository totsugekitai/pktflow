# Testing and verification

Building and testing need DPDK installed where `pkg-config` finds `libdpdk`, but neither root nor a NIC.

## Commands

| Command | When |
|---------|------|
| `cargo fmt --check` | Every change to Rust code |
| `cargo build` | Every change |
| `cargo clippy --all-targets` | Every change to Rust code |
| `cargo test` | Every change |
| `run-clang-tidy-20` | Changes to C code, after `cargo build` |
| `cargo kani` | Changes to a proof, or to code that a proof covers |
| `MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test -- <filter>` | Changes to `unsafe` code |
| `cargo mutants` | To check that tests notice broken code |

The full procedures for `cargo mutants`, and for Miri and Kani, are in [the tdd-checklist skill](../../.claude/skills/tdd-checklist/SKILL.md) and [the formal-verifier agent](../../.claude/agents/formal-verifier.md).

To install Kani:

```shell
cargo install --locked kani-verifier --version 0.69.0
cargo kani setup
```

## Unit tests

- Tests live in `#[cfg(test)] mod tests` in the module they cover.
- What only shows in the running program, such as how `main` reads its arguments, is tested in `tests/` by starting the binary. Such a test must end before EAL is initialized.
- They must run with plain `cargo test`: no root, NIC, hugepages, or EAL initialization. The exceptions are [tests that need root](#tests-that-need-root).
- Code that calls DPDK is not unit tested. Move its decisions into pure functions and test those.
- A bug fix starts with a test that reproduces the bug.
- Check wire formats against bytes taken from the protocol definition, not only by a round trip through our own code.
- Do not delete, ignore, or weaken a test to make a change pass.

## Tests that need root

Switching to another user, as `src/capture_file.rs` does under sudo, only works as root. Such tests are marked `#[ignore = "needs root"]`, so plain `cargo test` skips them, and so does `cargo mutants`. Run them when you change the code they cover, in a throwaway container instead of on the host:

```shell
bin=$(realpath "$(cargo test --bin pktflow --no-run 2>&1 | sed -n 's/.*Executable.*(\(.*\))$/\1/p')")
dpdk=$(pkg-config --variable=libdir libdpdk)
docker run --rm --network none -v /usr:/usr:ro -v "$dpdk:$dpdk:ro" -v "$bin:/tests:ro" \
  -e LD_LIBRARY_PATH="$dpdk" debian /tests capture_file:: --include-ignored
```

The container uses the libraries of the host. One of the tests needs the sysctl `fs.protected_fifos` to be nonzero, and fails with a message otherwise.

## Kani proofs

- Proofs live in `#[cfg(kani)] mod proofs` at the end of the module they cover. They do not replace unit tests.
- Confirm that a new proof fails when the code is broken on purpose.
- Do not add assumptions only to make a proof pass.

## Known limits

- Neither Miri nor Kani can check calls into DPDK. Kani does not support concurrency or `async`.
- Kani 0.69.0 crashes on code that reaches the thread-local generator of `rand`, such as `Pattern::resolve`.
- The proof of `port_pool_size`, now split into `rx_pool_size` and `tx_pool_size`, did not finish within 60 seconds.
- Parallel runs of `cargo mutants` can fill a `/tmp` that is a tmpfs. Mutants are then counted as `unviable` without having been tested. Set `TMPDIR` to a directory on disk, and look for `No space left` or `quota exceeded` in the log.

## Real NICs

Some behavior only shows on hardware: link state, rates, large Rx rings, captures, and shutdown under load. Say in the pull request what was checked on a real NIC, and which one, since drivers differ.
