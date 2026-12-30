# Logging conventions

pktflow logs through `tracing`. Records go to stdout by way of the log worker; see [runtime.md](../architecture/runtime.md#data-flow).

## Levels

| Level | Use for |
|-------|---------|
| `error` | Something failed and the result is lost or incomplete |
| `warn` | Something unexpected that pktflow continues after, or a setting that is ignored |
| `info` | Milestones a user wants to see: started, stopped, totals |
| `debug` | Events that help find a problem, such as closed API connections |
| `trace` | Details of the hot path |

## Rules

- Do not log per frame or per burst above `trace`.
- Do not build a message outside the logging macro. Arguments inside it are not evaluated while the level is disabled.
- Print an `anyhow` error with `{e:#}`, so that its causes are included.
- Use `println!` and `eprintln!` only before logging is set up.
- `LogWorker` must not log. Its own records could be lost at shutdown.

## Using the logs

`RUST_LOG` sets the filter. The default is `info`.

```shell
# Also dump every received frame. Very verbose under load.
RUST_LOG=info,pktflow::packet=trace bash run.sh -c sample_oneshot.toml
```

The dump has its own target, `pktflow::packet`, so that it can be enabled without the other `trace` records.

Timestamps are seconds since pktflow started, not the time of day.
