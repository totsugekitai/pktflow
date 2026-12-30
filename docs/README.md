# pktflow documentation

| Directory | Question it answers | Contents |
|-----------|---------------------|----------|
| [adr/](adr/README.md) | Why is it like this? | Records of design decisions, with the alternatives that were rejected |
| [architecture/](#architecture) | How do the parts fit together? | Component responsibilities, data flow, dependency constraints |
| [specs/](#specs) | What does it do, exactly? | Interfaces: inputs, outputs, errors, limits, schemas |
| [conventions/](#conventions) | How do we write and check code? | Coding rules, error handling, logging, test commands |

## architecture

- [overview.md](architecture/overview.md): components, dependency rules, the Rust/C/DPDK boundary
- [runtime.md](architecture/runtime.md): lcores and threads, data flow, startup and shutdown order

## specs

- [daemon-api.md](specs/daemon-api.md): the REST API of daemon mode
- [oneshot-config.md](specs/oneshot-config.md): the command line and the TOML config file of both modes

## conventions

- [rust.md](conventions/rust.md) and [c.md](conventions/c.md): coding rules
- [logging.md](conventions/logging.md): log levels and targets
- [testing.md](conventions/testing.md): test and verification commands

## Where to write what

- Each fact has one home. Link to it instead of repeating it.
- Unimplemented features and known bugs are tracked in the [GitHub issues](https://github.com/totsugekitai/pktflow/issues). Specs link to an issue where it affects users.
- Code-level detail belongs in doc comments. Documents here cover what no single module can explain.
