# TODO

Known gaps in the daemon-mode OTG (Open Traffic Generator) REST API,
left out of the initial implementation on purpose. See
`artifacts/openapi.yaml` (open-traffic-generator/models, v1.61.0) for
the full spec these refer to.

## Flow metrics: Rx side

`Flow.Metric.frames_rx` / `bytes_rx` / `loss` are always reported as 0.
Reporting them accurately requires classifying received frames against
configured flows (e.g. by matching header fields), which `RxWorker`
does not do today (it only keeps a port-wide aggregate). `frames_tx` /
`bytes_tx` are accurate.

## Unimplemented REST endpoints

- `PATCH /config`, `PATCH /config/append`, `PATCH /config/delete`
  (incremental config updates; only the full `POST /config` /
  `GET /config` pair is implemented).
- `POST /control/action` (protocol actions such as ping; pktflow does
  not emulate protocols).
- `POST /monitor/states` (protocol/neighbor state queries).
- `Control.State` choice `protocol` (no protocol emulation).

## `traffic.flow_transmit`

- `pause` / `resume` are rejected outright. Implementing them needs the
  Tx worker to support suspending mid-stream and resuming from the same
  position, which it does not today (only start/stop).
- Stopping only some of a port's currently running flows while others
  keep running is rejected (`400`). pktflow runs one `TxWorker` per
  port covering every flow transmitting on it; stopping a subset would
  require rebuilding the running worker's frame set on the fly rather
  than a plain stop+reap.

## Flow fields

- `Flow.size`: only `choice: "fixed"` is supported (`increment`,
  `random`, `weight_pairs` are rejected).
- `Flow.duration`: only `continuous` and `fixed_packets` are supported
  (`fixed_seconds`, `burst` are rejected).
- `Flow.rate`: `percentage` is rejected (pktflow does not track a
  port's negotiated link speed).
- Pattern `metric_tags` (tagged/egress metrics) are accepted but
  ignored.

## Capture

- `Capture.filters` are accepted but ignored (logged as a warning).
- `Capture.format` only supports `pcapng` (`pcap` is rejected).
- `CaptureRequest.packets`: only `choice: "all"` is supported (`slice`
  is rejected).

# Known issues

Defects in existing code, as opposed to the intentional gaps above.
Items marked "(unconfirmed)" were found by reading the code and have not
been reproduced.

## Input validation

- The PCI part of a port `location` is not checked and reaches
  `rte_dev_probe` as is, so a client of the unauthenticated REST API may
  be able to attach other devices, e.g. a `net_af_packet` vdev on a host
  NIC (unconfirmed). Accept only the `DDDD:BB:DD.F` form.
- `rxq=0` / `txq=0` are accepted, but the workers always use queue 0 and
  may panic, which can hang the daemon (unconfirmed).
- `rxd=1` is accepted, but the port receives no frames (seen on
  ConnectX-6 Dx).
- Comma-separated `lcores` in the config file are parsed incorrectly:
  `"1,3"` yields `[1]` (unconfirmed). This also skews the mempool size.
- Listing the same PCI address twice in the config file fails with an
  unhelpful "File exists" mempool error (unconfirmed).

## Daemon

- `POST /config` is not atomic: if adding one port fails, ports added
  before it stay and keep running although the request returned an error.
- Errors from adding a port do not always name the port.

## Backend

- Setting the link `down` on mlx5 (ConnectX-6 Dx) only changes the
  reported state: frames are still sent and received, and the peer stays
  up.
- The rx queue wrapper struct is leaked when queue setup fails.
