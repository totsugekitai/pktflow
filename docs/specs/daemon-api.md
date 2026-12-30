# Daemon mode REST API

In daemon mode, `pktflow` is controlled through a subset of the [Open Traffic Generator (OTG)](https://github.com/open-traffic-generator/models) REST API (v1.61.0).

| Method | Path                    | Description                                        |
|--------|-------------------------|----------------------------------------------------|
| POST   | `/config`               | Set the whole configuration                        |
| GET    | `/config`               | Get the current configuration                      |
| POST   | `/control/state`        | Start, stop, pause, and resume traffic, start/stop captures, set the link state |
| POST   | `/monitor/metrics`      | Get port or flow metrics                           |
| POST   | `/monitor/capture`      | Download a capture (pcapng)                        |
| GET    | `/capabilities/version` | Get version information                            |

See [Unsupported OTG features](#unsupported-otg-features) for the parts of the OTG API that are not implemented.

The API has no authentication or encryption, by design. Anyone who can reach it can control the daemon and download captures, so make it reachable only from trusted networks. For remote access, listen on 127.0.0.1 and use an SSH tunnel:

```shell
ssh -L 7878:127.0.0.1:7878 <host>
```

## Accepted requests

Web pages must not control the daemon through the browser of someone who can reach it, so the API does not accept requests from web pages. Every request is checked by its headers before its body is read, and one that fails a check is refused with status 403, without any effect:

| Header | Accepted |
|--------|----------|
| `Host` | An IP address, `localhost`, or a name listed in [`allowed_hosts`](oneshot-config.md#daemon), with any port. A request without this header is also accepted |
| `Origin` | Only requests without this header, whatever its value |
| `Sec-Fetch-Site` | `none`, `same-origin`, or a request without this header |

- `curl`, OTG client libraries, and other programs that are not browsers send neither `Origin` nor `Sec-Fetch-Site`, so only the check of `Host` matters to them. `Content-Type` is not checked
- To address the daemon by a host name, such as `http://dut1:7878`, add the name to the config file and restart the daemon. IP addresses and SSH tunnels, whatever their local port, work without it:

  ```toml
  [daemon]
  allowed_hosts = ["dut1"]
  ```

- The daemon does not support CORS, so preflight requests are refused as well. A web UI needs a server of its own that sends the requests to the daemon. That server must itself refuse requests that other web pages caused, because the daemon cannot recognize them behind it. Do not use a proxy that only removes or rewrites these headers
- A browser does not say where a `GET` request comes from if it uses plain HTTP to an address other than the browser's own machine. Such a request may be answered, but `GET` changes nothing, and the browser does not let the page read the answer

# Start the daemon

```shell
bash run.sh --daemon -c sample_daemon.toml
```

`sample_daemon.toml` makes the API listen on 127.0.0.1:7878, which is also the default if `listen` is omitted.

# Walkthrough

The steps below assume a loopback setup: `p1` (0000:02:00.0) transmits and `p2` (0000:02:00.1) receives.

## 1. Set the configuration

```shell
curl -X POST localhost:7878/config -d '{
  "ports": [
    {"name": "p1", "location": "0000:02:00.0"},
    {"name": "p2", "location": "0000:02:00.1?rxq=1&txq=1&rxd=2048"}
  ],
  "captures": [
    {"name": "cap1", "port_names": ["p2"]}
  ],
  "flows": [
    {
      "name": "ipv4-flow",
      "tx_rx": {"choice": "port", "port": {"tx_name": "p1", "rx_names": ["p2"]}},
      "packet": [
        {"choice": "ethernet", "ethernet": {
          "src": {"choice": "value", "value": "00:11:22:33:44:55"},
          "dst": {"choice": "value", "value": "66:77:88:99:aa:bb"}
        }},
        {"choice": "ipv4", "ipv4": {
          "src": {"choice": "increment", "increment": {"start": "10.0.0.1", "step": "0.0.0.1", "count": 10}},
          "dst": {"choice": "value", "value": "10.0.1.1"}
        }}
      ],
      "size": {"choice": "fixed", "fixed": 128},
      "rate": {"choice": "pps", "pps": 1000},
      "duration": {"choice": "fixed_packets", "fixed_packets": {"packets": 1000}}
    },
    {
      "name": "arp-flow",
      "tx_rx": {"choice": "port", "port": {"tx_name": "p1", "rx_names": ["p2"]}},
      "packet": [
        {"choice": "ethernet", "ethernet": {
          "src": {"choice": "value", "value": "00:11:22:33:44:55"},
          "dst": {"choice": "value", "value": "ff:ff:ff:ff:ff:ff"}
        }},
        {"choice": "arp", "arp": {
          "operation": {"choice": "value", "value": 1},
          "sender_protocol_addr": {"choice": "value", "value": "10.0.0.1"},
          "target_protocol_addr": {"choice": "value", "value": "10.0.1.1"}
        }}
      ],
      "duration": {"choice": "fixed_packets", "fixed_packets": {"packets": 1}}
    },
    {
      "name": "ipv6-vlan-flow",
      "tx_rx": {"choice": "port", "port": {"tx_name": "p1", "rx_names": ["p2"]}},
      "packet": [
        {"choice": "ethernet", "ethernet": {
          "src": {"choice": "value", "value": "00:11:22:33:44:55"},
          "dst": {"choice": "value", "value": "66:77:88:99:aa:bb"}
        }},
        {"choice": "vlan", "vlan": {"id": {"choice": "value", "value": 100}}},
        {"choice": "ipv6", "ipv6": {
          "src": {"choice": "value", "value": "2001:db8::1"},
          "dst": {"choice": "value", "value": "2001:db8::2"},
          "hop_limit": {"choice": "value", "value": 32}
        }}
      ],
      "size": {"choice": "fixed", "fixed": 256},
      "rate": {"choice": "mbps", "mbps": 100},
      "duration": {"choice": "fixed_packets", "fixed_packets": {"packets": 100}}
    }
  ]
}'
# → {"warnings":[]}
```

- `POST /config` replaces the whole configuration. Always send every port, capture, and flow you want to keep; `{}` removes everything
- If the request fails, the previous configuration stays in effect. Ports that had already been removed are brought up again, so reception on them is briefly interrupted and a link set `down` is up again. If a port cannot be brought back, the error names it and `GET /config` no longer lists it (flows and captures may still refer to it)
- Adding a port brings it up and starts receiving immediately. There is no separate operation to start or stop Rx
- Stop traffic and captures before changing the configuration. Removing a port that is still transmitting, paused, or capturing is an error
- Changing or removing a flow that is transmitting or paused is also an error. To keep it, send it as returned by `GET /config`; writing out some omitted defaults (such as `size`) counts as a change. A flow that has not been stopped counts as transmitting until all flows running on its port have finished
- To change the `location` of an existing port, remove the port from the configuration first, then add it again

Check the current configuration:

```shell
curl localhost:7878/config
```

## 2. Start the capture

Start the capture before the traffic to avoid missing packets. The port must be listed in `captures`.

```shell
curl -X POST localhost:7878/control/state -d '{
  "choice": "port",
  "port": {"choice": "capture", "capture": {"port_names": ["p2"], "state": "start"}}
}'
```

If `port_names` is omitted, the operation applies to all ports, and starting fails if any port is not listed in `captures`.

## 3. Start the traffic

```shell
curl -X POST localhost:7878/control/state -d '{
  "choice": "traffic",
  "traffic": {"choice": "flow_transmit", "flow_transmit": {"state": "start"}}
}'
```

- Use `"flow_names": ["ipv4-flow"]` to select flows. If omitted, all flows are started
- Starting a flow resets its flow metrics
- Starting a flow on a port that is already transmitting restarts the flows running on that port from the beginning. The request must include those of them that are paused, otherwise it is an error
- Flows on the same port are sent one after another in the order of `flow_names`, or in no particular order if it is omitted (running flows that are not being started again go first). Flows after a `continuous` one are not sent until that one is stopped or paused
- The frames of all running flows are kept in memory. If they would need more than a quarter of the memory that was available when the daemon started (`MemAvailable` in `/proc/meminfo`), the start fails. The limit is logged at startup. A flow with 65536 frames of the maximum size takes about 100 MB
- If a flow cannot be built (for example, its `size` is too small for its headers), the start fails and running flows and flow metrics are left as they were

## 4. Get metrics

Metrics are also available while traffic is running.

```shell
curl -X POST localhost:7878/monitor/metrics -d '{"choice": "port"}'
curl -X POST localhost:7878/monitor/metrics -d '{"choice": "flow", "flow": {"flow_names": ["ipv4-flow"]}}'
# → {"choice":"flow_metrics","flow_metrics":[
#     {"name":"ipv4-flow","port_tx":"p1","port_rx":"p2","transmit":"stopped",
#      "frames_tx":1000,"frames_rx":0,"bytes_tx":124000,"bytes_rx":0,
#      "frames_tx_rate":0.0,"frames_rx_rate":0.0,"loss":0.0}]}
```

Port metrics (`port_metrics`) have these fields:

- link: `up` or `down`. Also `down` if the link status could not be read
- capture, transmit: `started` or `stopped`. `transmit` returns to `stopped` by itself once every flow on the port has finished, and stays `started` while any of them is paused
- frames_tx, frames_rx, bytes_tx, bytes_rx: totals since the port was added
- frames_tx_rate, frames_rx_rate, bytes_tx_rate, bytes_rx_rate: average per second since the previous metrics request (0 on the first request)

In flow metrics (`flow_metrics`), `transmit` is `started`, `paused`, or `stopped`. A flow that has sent all its frames stays `started` until all flows on its port have finished. If sending fails, all flows of the port become `stopped`, paused ones included.

Notes:

- `port_names` / `flow_names` select the targets. If omitted, all ports or flows are returned
- These are software counters and do not include the FCS (a 128-byte frame counts as 124 bytes)
- In flow metrics, `frames_rx`, `bytes_rx`, `frames_rx_rate`, and `loss` are always 0 because received frames are not matched to flows. Use the port metrics of the receiving port instead

## 5. Stop the traffic

Flows with `fixed_packets` stop by themselves. Use this to stop `continuous` flows or to stop early.

```shell
curl -X POST localhost:7878/control/state -d '{
  "choice": "traffic",
  "traffic": {"choice": "flow_transmit", "flow_transmit": {"state": "stop"}}
}'
```

- Use `"flow_names": ["ipv4-flow"]` to select flows. If omitted, all flows are stopped
- The other flows running on the same port continue where they are, and their metrics are kept. As they are sent one after another, stopping the flow being sent lets the next one begin
- Once the response arrives, no more frames of the stopped flows are sent
- A stopped flow keeps its metrics until it is started again

### Pause and resume

Set the state to `pause` to hold the traffic back, and to `resume` to continue:

```shell
curl -X POST localhost:7878/control/state -d '{
  "choice": "traffic",
  "traffic": {"choice": "flow_transmit", "flow_transmit": {"flow_names": ["ipv4-flow"], "state": "pause"}}
}'
```

- A resumed flow continues with the next frame of its pattern and at its configured rate. Frames sent before the pause count toward `fixed_packets`, and the time spent paused is not caught up on
- Neither operation resets flow metrics
- Use `"flow_names": ["ipv4-flow"]` to select flows. If omitted, all flows are paused or resumed. Pausing a stopped or already paused flow, or resuming one that is `started`, has no effect. This includes a flow that has sent all its frames but is still `started` (see [Get metrics](#4-get-metrics)): a resume does not send it again, and it can be paused
- The other flows running on the same port keep their state and position. As they are sent one after another, pausing the flow being sent lets the next one begin. Once resumed, it takes its turn back: a flow after it that is being sent waits, and later continues where it was
- A burst that is being sent when the pause arrives is still completed
- As OTG specifies, resuming a flow whose `transmit` is `stopped` starts it from the beginning without resetting its flow metrics. If other flows on its port are running or paused, they are not restarted, and the resumed flow is sent after them. Omitting `flow_names` also requests the stopped flows
- Paused flows keep their lcore and count toward the memory limit. They can also be stopped, all together or only some of them; the others stay paused

## 6. Download the capture

```shell
curl -X POST localhost:7878/monitor/capture -d '{"port_name": "p2"}' -o rx.pcapng
```

This stops the capture if it is still running. To stop it without downloading, set the capture state to `"stop"` as in step 2. On error, the error JSON is written to the output file; add `--fail-with-body` to make `curl` report it.

## 7. Set the link state

```shell
curl -X POST localhost:7878/control/state -d '{
  "choice": "port",
  "port": {"choice": "link", "link": {"port_names": ["p1"], "state": "down"}}
}'
```

`state` is `up` or `down`. If `port_names` is omitted, the operation applies to all ports.

- While a link is `down`, the port neither sends nor receives. Frames that arrive are discarded and appear in neither the metrics nor the capture
- Flows keep running while the link is `down`, but their frames are discarded. `frames_tx` counts only the frames that were really sent, so a `fixed_packets` flow can finish with a smaller count
- With some NICs, the peer still sees the link as up. ConnectX-6 Dx does this while its firmware settings `KEEP_ETH_LINK_UP_P1` and `KEEP_ETH_LINK_UP_P2` are 1. Set them to 0 with `mlxconfig` and reboot to make the peer see the link go down ([#7](https://github.com/totsugekitai/pktflow/issues/7))

# Configuration reference

## ports

`location` is a PCI address with optional parameters: `<pci>?rxq=N&txq=N&rxd=N`

- pci: full `DDDD:BB:DD.F` form (e.g. `0000:02:00.0`), returned in lowercase. Two ports cannot share an address
- rxq, txq: number of Rx/Tx queues, at least 1 (default: 1)
- rxd: number of descriptors per Rx queue, at least 64 (default: 1024). Increase it if packets are dropped during bursts. Adding the port fails if the NIC does not accept the value

## captures

- port_names: ports to capture on
- format: only `pcapng` (default)
- filters: accepted but ignored

## flows

- tx_rx: only `port`. `tx_name` is the transmitting port. `rx_names` is optional; its first entry is reported as `port_rx`
- packet: one `ethernet` header, an optional `vlan` header, and exactly one of `ipv4`, `ipv6`, or `arp`
- size: only `fixed`. Frame length in bytes including the FCS (default: 64, at most 1522, because the port MTU stays at the default of 1500). Ignored for ARP, but the limit still applies
- rate: `pps`, `bps`, `kbps`, `mbps`, or `gbps` (integers, at least 1). Sends at full speed if omitted. Bit rates count L2 frames without the FCS, preamble, and IFG. A `kbps` or `mbps` value must fit in an unsigned 64-bit integer when converted to bits per second
- duration: `continuous` (default) or `fixed_packets`

Header fields (all optional):

| Header   | Field                                        | Default             |
|----------|----------------------------------------------|---------------------|
| ethernet | src, dst                                     | 00:00:00:00:00:00   |
| vlan     | id                                           | 0                   |
| ipv4     | src, dst                                     | 0.0.0.0             |
| ipv4     | time_to_live                                 | 64                  |
| ipv4     | protocol                                     | 253                 |
| ipv6     | src, dst                                     | ::                  |
| ipv6     | hop_limit                                    | 64                  |
| ipv6     | next_header                                  | 253                 |
| arp      | operation (1: request, 2: reply)             | 1                   |
| arp      | sender_protocol_addr, target_protocol_addr   | 0.0.0.0             |

Each field takes one of these patterns:

```json
{"choice": "value", "value": "10.0.0.1"}
{"choice": "values", "values": ["10.0.0.1", "10.0.0.5"]}
{"choice": "increment", "increment": {"start": "10.0.0.1", "step": "0.0.0.1", "count": 10}}
{"choice": "decrement", "decrement": {"start": "10.0.0.10", "step": "0.0.0.1", "count": 10}}
{"choice": "random", "random": {"min": "10.0.0.1", "max": "10.0.0.254", "seed": 1, "count": 100}}
```

- The values repeat after `count` packets (default: 1, from 1 to 65536)
- `values` takes at most 65536 entries
- VLAN ids, including `start`, `step`, `min`, and `max`, must be at most 4095
- `increment` and `decrement` wrap around at the width of the field (for example, 4095 is followed by 0 for a VLAN id)
- `random` is not available for MAC addresses. A `seed` of 0 (default) gives a different sequence each time
- The combined cycle of all fields in a flow (the least common multiple of their lengths) must not exceed 65536
- Some errors, such as a `size` too small for the headers or a cycle that is too long, are only reported when the flow is started

# Errors

```json
{"code": 400, "kind": "validation", "errors": ["no such port \"p3\""]}
```

- 400: invalid request, or the operation failed
- 403: the request is not accepted because of its `Host`, `Origin`, or `Sec-Fetch-Site` header (see [Accepted requests](#accepted-requests)). The message names the header
- 404: unknown endpoint
- 408: the request body did not arrive in time
- 413: the request body is too large
- 500: the capture file could not be read, or an internal error
- 503: the daemon is shutting down

Requests whose request line or headers are not valid HTTP (400) or are too large (431) are answered without a JSON body.

# Limits

- Request body: 1 MiB
- Request line and headers: 64 KiB in total, at most 100 headers
- Connections: 64 at a time. Further ones wait until one is closed. A connection counts until its response has been delivered to the client
- Connections per client address: 16 at a time. Further ones are closed without a response: at once, or, while all 64 connections are taken, when one of those becomes free. Clients behind the same NAT, proxy, or SSH tunnel share one address, and so this limit
- A connection is closed if no complete request header arrives within 30 seconds, which includes idle keep-alive connections
- The whole request body must arrive within 30 seconds
- A connection is closed about 30 seconds after the client stops reading the response, for example when a download is paused. A slow download is not interrupted, unless it is so slow (a few KiB/s or less) that it looks stopped. All this also applies to a response the daemon has finished sending, except that on a keep-alive connection the 30 seconds only start once the time to wait for the next request header is over

# Unsupported OTG features

Not implemented yet:

| Feature | Issue |
|---------|-------|
| Rx side of flow metrics (`frames_rx`, `bytes_rx`, `frames_rx_rate`, `loss`) | [#8](https://github.com/totsugekitai/pktflow/issues/8) |
| `PATCH /config`, `PATCH /config/append`, `PATCH /config/delete` | [#11](https://github.com/totsugekitai/pktflow/issues/11) |
| Flow `size` other than `fixed` or above 1522, `duration` `fixed_seconds` and `burst`, `rate` `percentage`, pattern `metric_tags` | [#12](https://github.com/totsugekitai/pktflow/issues/12) |
| Capture `filters`, `format` `pcap`, downloading a `slice` of the packets | [#13](https://github.com/totsugekitai/pktflow/issues/13) |
| `POST /control/state` with the choice `protocol`, `devices` in the configuration | [#51](https://github.com/totsugekitai/pktflow/issues/51) |
| `POST /monitor/states` | [#52](https://github.com/totsugekitai/pktflow/issues/52) |
| `POST /control/action` | [#53](https://github.com/totsugekitai/pktflow/issues/53) |

Emulated protocols will be added over time. The first ones planned are ARP, IPv6 neighbor discovery, and ping (ICMP and ICMPv6 echo), in the last three issues above.

Known problems are listed in the [issues labeled `bug`](https://github.com/totsugekitai/pktflow/issues?q=is%3Aissue+is%3Aopen+label%3Abug).
