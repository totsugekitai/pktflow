# Architecture overview

pktflow is one process with two modes. One-shot mode sends the streams of a config file and optionally captures what arrives. Daemon mode starts idle and is driven through a REST API. Both use the same workers and the same backend.

```
      main.rs (one-shot mode)      daemon/ (daemon mode)
                 \                  /
                  v                v
                worker/   (Tx, Rx, capture and log loops)
                 |      \
                 v       v
             backend/   proto/   (wire formats)
                 |
                 v
          backend/dpdk/ (Rust) -> adapter/ (C) -> DPDK
```

## Components

| Path | Responsibility |
|------|----------------|
| `src/main.rs` | Entry point: startup and shutdown order, one-shot mode |
| `src/config.rs` | Parses and validates the TOML file. Also defines `PortConfig` and `PciAddr`, the validated port settings used by both modes |
| `src/capture_file.rs` | Creates capture files, which only their owner may access. For one-shot mode, also decides what to do with an existing path, and opens it as the user who ran sudo |
| `src/capture_format.rs` | The formats of capture files: writes pcap, and finds a slice of the packets in a pcap or pcapng file |
| `src/log.rs` | Installs the `tracing` subscriber, which formats records and queues them |
| `src/signal.rs` | Handler for the signals that request a shutdown, and its process-wide flag |
| `src/proto/` | Wire formats: parsing, building, dumping, and filtering frames, and the signature that marks the frames of a flow. No I/O |
| `src/worker/` | Long-running loops, one per lcore, and what is shared with them: the counters, the table of the flows to count, and the stop and pause flags |
| `src/backend/mod.rs` | The traits `Backend`, `Port`, and `Worker`: packet I/O at the level of frames |
| `src/backend/tx_frame.rs` | `TxFrame`, a frame to send without its long runs of zeros, and the writing of it into a reused buffer |
| `src/backend/dpdk/` | The DPDK implementation: EAL, lcores, ports, queues, mempools, mbufs, captures |
| `src/backend/dpdk/adapter/` | C wrapper around DPDK. `dpdk_api.h` is the only header Rust sees |
| `src/daemon/mod.rs` | The daemon loop: owns ports, flows, and captures, and executes commands one at a time |
| `src/daemon/ports.rs`, `flows.rs`, `patch.rs`, `memory.rs` | Decisions of the daemon loop as code that does not touch DPDK and can be unit tested |
| `src/daemon/api.rs` | OTG endpoints: turns requests into commands and replies into responses |
| `src/daemon/access.rs` | Decides from the headers of a request whether the API accepts it |
| `src/daemon/http.rs` | HTTP transport: connections, limits, timeouts, shutdown |
| `src/daemon/otg/` | OTG data model, header field patterns, frame sizes, expansion of flows into frames, capture settings, requests that change some flows, and the types that bound the memory a request takes |

## Dependency rules

- `proto` depends on no other module of pktflow.
- `backend` and `worker` do not depend on `daemon`. `backend` uses only the header lengths and the frame filter of `proto`.
- Only `backend/dpdk` uses the generated FFI bindings, which are private to it.
- `TxWorker` and `RxWorker` reach ports only through the `backend::Port` trait. `PcapWorker` is the exception: it uses the capture types of the DPDK backend directly.
- `daemon/api.rs` and `daemon/http.rs` never touch DPDK. They talk to the daemon loop through a channel.
- `async` code stays inside the API thread (see [ADR 0005](../adr/0005-hyper-http-server.md)).

`config` and `backend` depend on each other: `config` needs the default MTU and the frame length limit `MAX_FRAME_LEN`, and the DPDK backend takes a `PortConfig`.

## The boundary between Rust, C, and DPDK

- Rust calls only functions declared in `adapter/dpdk_api.h`. `build.rs` compiles the C files, finds DPDK with `pkg-config`, and generates the bindings from that header.
- The header exposes neither DPDK headers nor struct internals: Rust holds opaque pointers. Statistics structs are the exception.
- Each C object has one Rust owner that frees it in `Drop`.
- The C side is thin. Decisions belong in Rust, where they can be tested.
- `Mbuf`, `MbufBurst`, and mempools do not leave `backend/dpdk`. The rest of the code sees received frames as byte slices, and hands over frames to send as `TxFrame`.

Coding rules for this boundary are in [c.md](../conventions/c.md) and [rust.md](../conventions/rust.md).
