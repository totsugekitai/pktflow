# C conventions

These apply to the DPDK adapter in `src/backend/dpdk/adapter/`.

## Checks

- Write C23. `build.rs` compiles with `-std=c2x` and treats warnings as errors.
- Apply clang-format.
- Run `run-clang-tidy-20` and resolve all reported errors and warnings. It needs `compile_commands.json`, which `cargo build` generates.
- Add include guards to `.h` files.

## The public header `dpdk_api.h`

This is the only header Rust sees.

- Do not include or expose DPDK headers.
- Do not expose the internals of structs; only declare them. Structs that carry statistics may be exposed.

## Naming

- Functions are `dpdk_<object>_<verb>`, such as `dpdk_rx_queue_setup`.
- Handles are `dpdk_<object>_t`.

## Error handling

- Functions that create something return `nullptr` on failure and release what they had already allocated.
- Other functions pass the DPDK return code on, so that Rust can report it. Results go to output parameters.
- Do not log or exit in C. Rust decides what an error means.

## DPDK pitfalls

- Check the return convention of each DPDK function. Some, such as `rte_pcapng_add_interface`, return the number of bytes written on success, so only a negative value is an error there.
- Do not rely on DPDK doc comments alone for ownership. `rte_pcapng_write_packets` is documented to free the mbufs but does not (seen in DPDK 23.11), so the caller has to.
- Use calls that do not wait in anything that answers a request. `rte_eth_link_get` can block for seconds, `rte_eth_link_get_nowait` does not.
