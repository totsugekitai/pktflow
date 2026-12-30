# 0006. Leave the REST API unauthenticated

- Status: Accepted
- Date: 2026-12-30
- Source: issue [#5](https://github.com/totsugekitai/pktflow/issues/5), pull request [#26](https://github.com/totsugekitai/pktflow/pull/26), commits `f926a30`, `b7a29fc`

## Context

Anyone who can reach the API can control the daemon and download captures. One client could also hold every connection and keep the others waiting.

## Decision

- Add no authentication or encryption, and document that the API must be reachable only from trusted networks.
- Listen on 127.0.0.1 by default, and in `sample_daemon.toml`. Recommend an SSH tunnel for remote access.
- Limit the number of connections per client address.

## Alternatives

- A bearer token or mTLS: rejected. OTG v1.61.0 defines no authentication, and its standard Python client has no argument for a token or a client certificate.
- A limit on the total time of a response: rejected. The size of a capture is not bounded, and a client that keeps sending short requests would not be affected.

## Consequences

- Clients behind the same NAT, proxy, or SSH tunnel share one address, and so one connection limit.
- A client with several addresses can still occupy all connections.
