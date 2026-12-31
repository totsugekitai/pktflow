# 0001. Use the Open Traffic Generator REST API in daemon mode

- Status: Accepted
- Date: 2026-09-27
- Source: commits `1d74dcd`, `aaeb90c`, `fff29e5`

## Context

Daemon mode had its own REST API (`POST /ports`, `POST /ports/<pci>/tx/start`, ...), which only clients written for pktflow could use.

## Decision

Replace it with a subset of the [Open Traffic Generator (OTG)](https://github.com/open-traffic-generator/models) REST API, v1.61.0, so that OTG clients such as snappi and gosnappi and conformance tools can drive pktflow.

The configuration is declarative, as in OTG: `POST /config` compares the requested ports with the existing ones, then adds and removes ports as needed.

## Consequences

- A port starts its link and an Rx worker as soon as it is added, and keeps them until it is removed. Only transmission and capture are started and stopped separately.
- Changing the queue settings of an existing port is rejected. The port has to be removed and added again.
- pktflow runs one Tx worker per port, not one per flow. Flows on the same port are sent one after another.
- Header fields can vary from packet to packet, so the frames of a flow are computed in advance as one repeating cycle. The length of that cycle is limited.
- Received frames are not matched to flows, so the Rx side of flow metrics is missing. (No longer true since [ADR 0010](0010-match-flows-by-signature.md).)
- Parts of OTG are not implemented. See [the unsupported features](../specs/daemon-api.md#unsupported-otg-features).
