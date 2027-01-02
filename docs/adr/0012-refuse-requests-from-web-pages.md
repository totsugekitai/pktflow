# 0012. Refuse API requests that come from web pages

- Status: Accepted
- Date: 2026-12-31
- Source: pull request [#74](https://github.com/totsugekitai/pktflow/pull/74), commit `df7398a`

## Context

The API has no authentication ([ADR 0006](0006-unauthenticated-api.md)) and relies on being reachable only from trusted networks. A web page that is open in the browser of someone who can reach the API could send requests through that browser, and so control the daemon even if it listens on 127.0.0.1. A page can also reach the daemon under a host name of its own that resolves to the daemon's address.

## Decision

Check the headers of every request before its body is read, and refuse those that a web page caused. This adds to ADR 0006, which stays valid. The exact rules are in [Accepted requests](../specs/daemon-api.md#accepted-requests), and the code is in `src/daemon/access.rs`.

- Refuse every request with an `Origin` header, even one that names the daemon itself. The daemon serves no web pages, so no page has a reason to send it requests.
- Refuse a request if `Sec-Fetch-Site` says that another site caused it, because browsers leave `Origin` out of some requests.
- Accept a host name other than `localhost` only if it is listed in `allowed_hosts` in the config file. Nothing in a request reliably tells a client that uses a host name from a browser that was led to the daemon under another name.
- Do not check `Content-Type`.
- Do not support CORS.

## Alternatives

- Requiring `Content-Type: application/json`: rejected. The default of `curl -d` is a form type, so the examples in the specification would break.
- Accepting names without a dot and reserved suffixes such as `.local` without listing them: rejected. Fewer clients would need `allowed_hosts`, but it trusts the name resolution of the local network.
- Accepting only IP addresses and `localhost`: rejected. It leaves no way to use a host name.
- Supporting CORS: rejected. Nothing needs it; `pktflow-web` reaches the daemon through its own backend.

## Consequences

- Clients that are not browsers work as before, unless they address the daemon by a host name. That name must be added to `allowed_hosts`.
- A web UI needs a server of its own, which must itself refuse requests that other web pages caused.
- A `GET` that a page caused may still be answered, because browsers may send neither `Origin` nor `Sec-Fetch-Site` with it. The page cannot read the answer, but a `GET` endpoint must never change anything.
