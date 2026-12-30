# 0005. Serve the REST API with hyper

- Status: Accepted
- Date: 2026-12-30
- Source: commit `b320df1`

## Context

The API server used tiny_http, which has no timeouts and few limits. A single client could abort the daemon or exhaust its memory and threads.

## Decision

Serve HTTP/1 with hyper on a single-threaded tokio runtime inside the API thread. The daemon loop and all DPDK calls stay synchronous; the API thread reaches them only through a channel.

The transport, with its limits and timeouts, is in `src/daemon/http.rs`. The OTG endpoints stay in `src/daemon/api.rs`.

## Consequences

- Connections, request sizes, and waiting times are bounded. The values are in [the API limits](../specs/daemon-api.md#limits).
- pktflow depends on tokio, but `async` code must stay inside the API thread.
- All connections share one thread, so nothing in it may block. File reads go to tokio's blocking threads, and each socket read is kept small so that a flooding client does not hold up the others.
