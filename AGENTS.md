# AGENTS.md

# Project Overview

`pktflow` is an IXIA-like Traffic Generator/Capture tool built with DPDK.
It has an interface compliant with the Open Traffic Generator (OTG) API.

# Project Structure

```
pktflow/
|- docs/            : Development documentation (see below)
|- src/             : Rust code
|   |- backend/     : Packet I/O. dpdk/adapter/ is the C wrapper around DPDK
|   |- worker/      : Worker loops (Tx, Rx, capture, log)
|   |- proto/       : Wire formats
|   +- daemon/      : Daemon mode and its OTG REST API
+- build.rs         : Builds the C wrapper and generates its Rust bindings
```

# Documentation

Read the documents that apply before you start:

| When you | Read |
|----------|------|
| Change Rust code | `docs/conventions/rust.md`, `docs/conventions/testing.md` |
| Change C code | `docs/conventions/c.md`, `docs/conventions/testing.md` |
| Add or change log messages | `docs/conventions/logging.md` |
| Add a module, or a dependency between modules | `docs/architecture/overview.md` |
| Touch workers, lcores, startup, or shutdown | `docs/architecture/runtime.md` |
| Change the REST API | `docs/specs/daemon-api.md` |
| Change the command line or the config file | `docs/specs/oneshot-config.md` |
| Question or change a design decision | `docs/adr/README.md` |

`docs/README.md` explains what belongs where. If a change makes a document untrue, say so and propose the update.

# How to Run

Refer to README.md, as it is documented there.

# Things You Must Never Do

- Do not commit without the user's explicit permission
