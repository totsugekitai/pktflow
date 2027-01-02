# Rust conventions

## Checks

- Apply `cargo fmt`.
- Resolve all warnings and errors from `cargo build` and `cargo clippy --all-targets`. Avoid silencing them with `#[allow(unused)]`.
- `cargo test` must pass. See [testing.md](testing.md).

## Style

- Prefer a functional style with few side effects.
- Put decisions into pure functions and keep I/O and DPDK calls around them thin. `daemon/ports.rs` is an example: planning is separate from applying, and devices sit behind a trait.
- Write comments in English. Explain why, not what.

## Types

- Turn external input into a validated type once, at the boundary, and pass that type on. Examples: `PciAddr`, `VlanId`, and `PortConfig`, whose private fields make `PortConfig::new` the only way to build one.
- Use type states where calling something in the wrong order would be a bug, as in `RxQueue<UnSetup>` and `RxQueue<Setup>`.
- Give constants a name, a unit or meaning, and one definition.

## Naming

- Follow the standard Rust naming rules.
- Name tests after the behavior they check, such as `parse_rejects_short_buffer`.
- Prefix C handles and functions seen from Rust with `dpdk_`. They are used only through the `ffi` module.

## Error handling

- Return `anyhow::Result`. Add context that names the thing that failed (`with_context`), and use `ensure!` and `bail!` for validation.
- A message about user input states the offending value and what is allowed. The exception is a config file that does not parse: the error gives the position instead, because the file may be one that the user must not read.
- Never swallow an error. Where one is deliberately ignored, a comment says why.
- Do not panic on anything that comes from the network, the REST API, or the config file.
- `unwrap` and `expect` are for conditions that the surrounding code guarantees, such as the length of a slice that was just checked, and for poisoned locks.
- Check the result of every DPDK call, and include its return code in the message.
- An error must not skip the shutdown sequence. See [runtime.md](../architecture/runtime.md#shutdown).

## Unsafe code

- Keep `unsafe` inside `src/backend/dpdk/`. The exceptions are the signal handler in `src/signal.rs`, the calls in `src/capture_file.rs` that read or change the user and groups of a thread, the calls in `src/daemon/http.rs` that read the send queue and the state of a TCP connection, for which neither the standard library nor tokio has a function, and Kani proofs that need an `Instant`, because Kani cannot read the clock.
- Give each C object one owner that frees it in `Drop`.
- State the reason next to each `unsafe impl Send` or `Sync`.
