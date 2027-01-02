# Daemon mode REST API

In daemon mode, `pktflow` is controlled through a subset of the [Open Traffic Generator (OTG)](https://github.com/open-traffic-generator/models) REST API (v1.61.0).

| Method | Path                    | Description                                        |
|--------|-------------------------|----------------------------------------------------|
| POST   | `/config`               | Set the whole configuration                        |
| GET    | `/config`               | Get the current configuration                      |
| PATCH  | `/config`               | Change the rate or size of flows, also while they run |
| PATCH  | `/config/append`        | Add flows                                          |
| PATCH  | `/config/delete`        | Delete flows                                       |
| POST   | `/control/state`        | Start, stop, pause, and resume traffic, start/stop captures, set the link state |
| POST   | `/monitor/metrics`      | Get port or flow metrics                           |
| POST   | `/monitor/capture`      | Download a capture (pcap or pcapng)                |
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
    {"name": "cap1", "port_names": ["p2"], "format": "pcapng"}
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

- `warnings` names the settings that were accepted but have no effect: `metric_tags`, `gap` and `delay` of a duration, and all of `layer1` but `mtu` (and `promiscuous`: `true`). They are also logged, and `GET /config` returns them as they were sent
- `POST /config` replaces the whole configuration. Always send every port, capture, and flow you want to keep; `{}` removes everything. To change only some flows, see [Change some flows](#change-some-flows)
- If the request fails, the previous configuration stays in effect. Ports that had already been removed are brought up again, so reception on them is briefly interrupted and a link set `down` is up again. If a port cannot be brought back, the error names it and `GET /config` no longer lists it (flows, captures, and `layer1` may still refer to it)
- Adding a port brings it up and starts receiving immediately. There is no separate operation to start or stop Rx
- Stop traffic and captures before replacing the configuration. Removing a port that is still transmitting, paused, or capturing is an error
- Changing or removing a flow that is transmitting or paused is also an error. To keep it, send it as returned by `GET /config`; writing out some omitted defaults (such as `size`) counts as a change. A flow that has not been stopped counts as transmitting until all flows running on its port have finished
- To change the `location` or the MTU of an existing port, remove the port from the configuration first, then add it again

Check the current configuration:

```shell
curl localhost:7878/config
```

### Change some flows

These requests leave everything they do not name as it is, including running traffic and captures. If one fails, it has no effect. As in OTG, they only apply to flows; use `POST /config` for ports, captures, and `layer1`.

Add flows with new names. They are not started, and the response names ignored settings in `warnings`, as for `POST /config`:

```shell
curl -X PATCH localhost:7878/config/append -d '[
  {"choice": "flows", "flows": [
    {
      "name": "extra-flow",
      "tx_rx": {"choice": "port", "port": {"tx_name": "p1", "rx_names": ["p2"]}},
      "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {}}],
      "rate": {"choice": "pps", "pps": 10}
    }
  ]}
]'
```

Change the `rate`, the `size`, or both, of existing flows:

```shell
curl -X PATCH localhost:7878/config -d '{
  "choice": "flows",
  "flows": {
    "property_names": ["rate"],
    "flows": [
      {
        "name": "extra-flow",
        "tx_rx": {"choice": "port", "port": {"tx_name": "p1"}},
        "rate": {"choice": "pps", "pps": 20}
      }
    ]
  }
}'
```

- Only the properties in `property_names` are changed. OTG requires `name` and `tx_rx` in each flow, but `tx_rx` and all other fields are ignored. A property that is listed but missing in a flow goes back to its default
- A flow that is transmitting or paused stays so, and gets the new values at once. It keeps its position and its metrics, and what it has already sent counts toward its duration. Once the response arrives, no more frames with the old values are sent
- A new `size` rebuilds the frames of the flow, so `random` header fields without a `seed` get new values. For a running flow, a `size` that is too small for the headers or needs too much memory is an error
- A new `percentage` rate of a running flow uses the link speed at the time of the request, which fails while the link is down

Delete flows by name:

```shell
curl -X PATCH localhost:7878/config/delete -d '[{"choice": "flows", "flows": ["extra-flow"]}]'
```

- Deleting a flow that is transmitting or paused is an error, as with `POST /config`. Its metrics are deleted with it
- An empty list of flows changes nothing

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
- A started flow is sent from its beginning, even if it was transmitting or paused. The other flows running on the same port continue where they are, paused ones stay paused, and their metrics are kept. Those that have sent all their frames are not sent again
- Flows on the same port are sent one after another. The started ones go after the other running ones, in the order of `flow_names`, or in no particular order if it is omitted. A running flow that is started again therefore gives up its place. Flows after one without an end (`continuous`, or `burst` with 0 `bursts`) are not sent until that one is stopped or paused
- The frames of all running flows are kept in memory. If they would need more than a quarter of the memory that was available when the daemon started (`MemAvailable` in `/proc/meminfo`), the start fails. The limit is logged at startup. Each frame counts with its full length, although less is kept of it: a flow with 65536 frames of 1522 bytes counts as about 100 MB
- If a flow cannot be built (for example, its `size` is too small for its headers), the start fails and running flows and flow metrics are left as they were
- A flow whose `rate` is a `percentage`, or whose `inter_burst_gap` is in `bytes`, uses the link speed that its Tx port has at the start, so the start fails while the link is down. The link may take a few seconds to come up after a port is added. A later change of the speed does not affect a running flow, unless its `rate` is [updated](#change-some-flows), which leaves the gap as it is

## 4. Get metrics

Metrics are also available while traffic is running.

```shell
curl -X POST localhost:7878/monitor/metrics -d '{"choice": "port"}'
curl -X POST localhost:7878/monitor/metrics -d '{"choice": "flow", "flow": {"flow_names": ["ipv4-flow"]}}'
# → {"choice":"flow_metrics","flow_metrics":[
#     {"name":"ipv4-flow","port_tx":"p1","port_rx":"p2","transmit":"stopped",
#      "frames_tx":1000,"frames_rx":1000,"bytes_tx":124000,"bytes_rx":124000,
#      "frames_tx_rate":0.0,"frames_rx_rate":0.0,"loss":0.0}]}
```

Port metrics (`port_metrics`) have these fields:

- link: `up` or `down`. Also `down` if the link status could not be read
- capture, transmit: `started` or `stopped`. `transmit` returns to `stopped` by itself once every flow on the port has finished, and stays `started` while any of them is paused
- frames_tx, frames_rx, bytes_tx, bytes_rx: totals since the port was added
- frames_tx_rate, frames_rx_rate, bytes_tx_rate, bytes_rx_rate: average per second since the previous metrics request (0 on the first request)

In flow metrics (`flow_metrics`), `transmit` is `started`, `paused`, or `stopped`. A flow that has sent all its frames stays `started` until all flows on its port have finished. If sending fails, all flows of the port become `stopped`, paused ones included. These fields describe the receiving side:

- frames_rx, bytes_rx: frames of the flow received on the ports in its `rx_names`, added up over these ports. Frames are recognized by their [signature](#signature), whichever way they took
- frames_rx_rate: average per second since the previous metrics request, like `frames_tx_rate`
- loss: percentage of the sent frames that were not received, from 0 to 100. While a flow is sent, frames still on their way count as lost. If frames arrive more than once, for example on two ports of `rx_names`, this hides losses

All four are 0 for a flow without `rx_names`, because its frames are not recognized. Giving `rx_names` to a flow that had none, or taking all of them away, resets all metrics of the flow, because frames sent with and without a signature cannot be compared.

Notes:

- `port_names` / `flow_names` select the targets. If omitted, all ports or flows are returned
- These are software counters and do not include the FCS (a 128-byte frame counts as 124 bytes)
- NICs pad frames to 64 bytes on the wire. For shorter frames, such as those of ARP, `bytes_rx` is therefore larger than `bytes_tx`
- Recognizing the frames of flows costs some of the rate at which a port can receive. [ADR 0010](../adr/0010-match-flows-by-signature.md) has measurements

## 5. Stop the traffic

Flows with `fixed_packets` or `fixed_seconds`, and those with a number of `bursts`, stop by themselves. Use this to stop other flows or to stop early.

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

- A resumed flow continues with the next frame of its pattern and at its configured rate. Frames sent before the pause count toward `fixed_packets` and the current burst. The time spent paused is not caught up on, and counts neither toward `fixed_seconds` nor toward a gap between bursts
- Neither operation resets flow metrics
- Use `"flow_names": ["ipv4-flow"]` to select flows. If omitted, all flows are paused or resumed. Pausing a stopped or already paused flow, or resuming one that is `started`, has no effect. This includes a flow that has sent all its frames but is still `started` (see [Get metrics](#4-get-metrics)): a resume does not send it again, and it can be paused
- The other flows running on the same port keep their state and position. As they are sent one after another, pausing the flow being sent lets the next one begin. Once resumed, it takes its turn back: a flow after it that is being sent waits, and later continues where it was
- Up to 16 frames that are being sent when the pause arrives still go out. A `burst` of the flow can be cut in two by a pause; the resumed flow sends the rest of it
- As OTG specifies, resuming a flow whose `transmit` is `stopped` starts it from the beginning without resetting its flow metrics. If other flows on its port are running or paused, they are not restarted, and the resumed flow is sent after them. Omitting `flow_names` also requests the stopped flows
- Paused flows keep their lcore and count toward the memory limit. They can also be stopped, all together or only some of them; the others stay paused

## 6. Download the capture

```shell
curl -X POST localhost:7878/monitor/capture -d '{"port_name": "p2"}' -o rx.pcapng
```

This stops the capture if it is still running. To stop it without downloading, set the capture state to `"stop"` as in step 2. The file has the `format` that was configured when the capture was started. On error, the error JSON is written to the output file; add `--fail-with-body` to make `curl` report it.

To get only some of the packets, ask for a slice:

```shell
curl -X POST localhost:7878/monitor/capture -d '{
  "port_name": "p2",
  "packets": {"choice": "slice", "slice": {"choice": "initial", "initial": {"start": 1, "count": 100}}}
}' -o first.pcapng
```

- `start` is the position of the first packet, counted from 1 (default: 1), and `count` the largest number of packets to return (default: 100). Both must be at least 1
- The result is a complete capture file. If the capture has fewer packets, it holds those that exist, which may be none
- Packets that the `filters` left out are not in the capture, so they do not count
- A pcapng slice has no interface statistics, because those describe the whole capture
- A slice also stops a running capture. The file stays, so any number of slices can be downloaded until the next capture on the port is started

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

## layer1

Optional settings of ports. A port can be listed in only one entry.

- name: must be unique
- port_names: the ports the settings apply to
- mtu: from 64 to 14000 (default: 1500). It limits the `size` of the flows a port sends. Longer frames than that may not be received either, so set it on the receiving port too. Adding the port fails if the NIC does not accept the value
- Other settings are ignored with a warning, except `promiscuous`: `true`, which is always the case

A large MTU needs more hugepage memory, because each buffer of the port and of its capture holds a whole frame: about 65 MB for an MTU of 9000 with the default `rxd` and 8 lcores, and about 75 MB more while capturing.

With some NICs, such as those using mlx5, the MTU is a setting of the kernel's network interface. While a port exists, that interface has the MTU of the port, also if it is the default. pktflow restores the previous value when the port is removed or the daemon exits, also on a [shutdown signal](oneshot-config.md#command-line), but not if it crashes or another signal, such as SIGKILL, ends it. Linux removes the IPv6 addresses of an interface with an MTU below 1280, and the IPv4 ones below 68; restoring the MTU does not bring back addresses that were set by hand. Use a smaller MTU only on an interface the host does not need.

## captures

- name: must be unique
- port_names: ports to capture on. A port can be listed only once in all captures
- format: `pcap` (default) or `pcapng`. `pcap` is the classic format that every tool reads, with time stamps in microseconds. `pcapng` has nanoseconds, and the numbers of received and dropped packets. If the file cannot be written any more, for example because the disk is full, it ends there, and an error is logged
- filters: which frames to capture, see [Capture filters](#capture-filters) (default: all)

The settings apply from the next start of the capture. A running capture keeps those it was started with.

### Capture filters

```json
{"name": "cap1", "port_names": ["p2"], "filters": [
  {"choice": "ethernet", "ethernet": {"src": {"value": "001122334455"}}},
  {"choice": "vlan", "vlan": {"id": {"value": "64"}}},
  {"choice": "ipv4", "ipv4": {"dst": {"value": "0a000100", "mask": "ffffff00"}, "protocol": {"value": "11", "negate": true}}},
  {"choice": "custom", "custom": {"offset": 16, "bit_length": 16, "value": "0035"}}
]}
```

A frame is captured if it matches all filters, at most 32, and all fields given in them. The example captures frames from 00:11:22:33:44:55 with VLAN id 100 to 10.0.1.0/24 whose protocol is not UDP and whose third and fourth byte after the IPv4 header are 0x0035.

| Filter | Fields |
|--------|--------|
| `ethernet` | dst, src, ether_type (the one right after the addresses, so 8100 for a frame with a VLAN tag) |
| `vlan` | priority, cfi, id, protocol (the EtherType after the tag) |
| `ipv4` | version, header_length (in 32-bit words), priority (the whole byte), total_length, identification, reserved, dont_fragment, more_fragments, fragment_offset, time_to_live, protocol, header_checksum, src, dst |
| `ipv6` | version, traffic_class, flow_label, payload_length, next_header, hop_limit, src, dst |
| `custom` (default) | offset, bit_length, value, mask, negate |

- `value` and `mask` are hexadecimal numbers (default: `00`), with or without `0x`. A `value` of `64` is 100 in decimal. They must fit into the field
- Only the bits that are 1 in `mask` are compared. A mask of 0, the default, compares the whole field
- `negate`: `true` matches frames whose field has another value
- All fields are optional. A header filter without any matches the frames that have the header. A `custom` filter without any uses the defaults, so it matches frames whose first 8 bits are 0. A frame without the header, or too short for the field, never matches, also with `negate`
- The headers are found wherever they are in the frame: `ipv4` and `ipv6` also behind VLAN tags (EtherType 8100 or 88a8). The first `vlan` filter is for the outermost tag, the second for the next one, and so on
- `custom` compares `bit_length` bits (from 1 to 128, default: 8). Its `offset` is in bits (default: 0) and counts from the end of what the filter before it in the list is for: of the header, including the options of an IPv4 header, or of the bits of another `custom`. For the first filter it counts from the start of the frame
- Port metrics count all received frames, also those that are not captured
- `pfc_queue` of `ethernet` is an error, because it is not part of a frame

## flows

- tx_rx: only `port`. `tx_name` is the transmitting port. `rx_names` is optional: the ports on which the flow is received, for the [flow metrics](#4-get-metrics). Its first entry is reported as `port_rx`. The frames of a flow with `rx_names` carry a [signature](#signature)
- packet: one `ethernet` header, an optional `vlan` header, and exactly one of `ipv4`, `ipv6`, or `arp`. More than 3 headers are refused when the flow is set or appended, other combinations when it is started
- size: frame length in bytes including the FCS, see [Frame sizes](#frame-sizes) (default: `fixed`, 64)
- rate: `pps`, `bps`, `kbps`, `mbps`, or `gbps` (integers, at least 1), or `percentage` (above 0, at most 100). Sends at full speed if omitted. Bit rates count L2 frames without the FCS, preamble, and IFG. A `kbps` or `mbps` value must fit in an unsigned 64-bit integer when converted to bits per second
- A `percentage` is that of the link speed, and so counts the FCS, preamble, and IFG too, and at least 64 bytes for a frame, because shorter ones are padded on the wire: 100 is the line rate. A single core sends the frames of a port, so small frames may not reach a high rate
- duration: see [Durations](#durations) (default: `continuous`)

### Frame sizes

```json
{"choice": "fixed", "fixed": 128}
{"choice": "increment", "increment": {"start": 64, "end": 1518, "step": 1}}
{"choice": "random", "random": {"min": 64, "max": 1518}}
{"choice": "weight_pairs", "weight_pairs": {"choice": "predefined", "predefined": "imix"}}
{"choice": "weight_pairs", "weight_pairs": {"choice": "custom", "custom": [{"size": 64, "weight": 3}, {"size": 1518, "weight": 1}]}}
```

- The values shown for `increment`, `random`, and `predefined` are the defaults. In `custom`, `size` defaults to 64 and `weight` to 1; a weight of 0 leaves the size out
- No frame may be longer than the MTU of the Tx port plus 22 bytes (Ethernet header, VLAN tag, and FCS), which is 1522 by default. Raise the MTU with [`layer1`](#layer1) to send jumbo frames
- `increment` starts again at `start` instead of going beyond `end`. Its sizes count as a field in the combined cycle of the [header fields](#header-fields)
- `predefined` is `imix`, `ipsec_imix`, `ipv6_imix`, `standard_imix`, or `tcp_imix`, with the sizes and weights given by OTG
- `random` and `weight_pairs` give a different sequence at each start. It repeats after the combined cycle of the header fields, or after a multiple of it if that is shorter than 4096 frames (then 4096 to 8191). Within each repetition, the number of frames of each of the `weight_pairs` is within one of its exact share, so a size with a very small weight may never be sent
- ARP ignores the size, but the limit still applies

### Signature

Every frame of a flow with `rx_names` carries 6 bytes by which it is recognized when it is received:

- In IPv4 and IPv6 frames, they are the last 6 bytes of the IP packet. The rest of the payload is zeros. The `size` of the frames does not change, but it must leave room: at least 44 for `ipv4` and 64 for `ipv6`, and 4 more with a `vlan` header. A smaller `size` is an error when the flow is started, or updated while it runs
- In ARP frames, they follow the ARP packet, where the frame is padded on the wire. The frames count as 6 bytes longer in `bytes_tx`

A device between the ports may change MAC addresses, TTL, and VLAN tags. Frames whose payload is changed, cut, or encapsulated in another protocol are not recognized, and neither are ARP frames whose padding is replaced.

The signature is a number that a flow gets when it is started. Its value has no meaning outside the running daemon. The frames of a flow without `rx_names` carry none, and are filled with zeros.

### Durations

```json
{"choice": "continuous"}
{"choice": "fixed_packets", "fixed_packets": {"packets": 1}}
{"choice": "fixed_seconds", "fixed_seconds": {"seconds": 1}}
{"choice": "burst", "burst": {"bursts": 0, "packets": 1, "inter_burst_gap": {"choice": "microseconds", "microseconds": 100}}}
```

- `fixed_seconds`: above 0, fractions allowed. Counts only the time during which the flow is sent, not the time it is paused or waits for other flows of its port
- `burst` sends `bursts` times `packets` frames; `bursts` of 0 (default) means without end. The frames of a burst follow the flow's `rate`, and the gap comes on top. 10 packets at 1000 pps with a gap of 50 ms make a burst every 60 ms
- `inter_burst_gap` is given in `bytes`, `nanoseconds`, or `microseconds`; `bytes` are the time these take at the link speed. If omitted, there is no gap. Gaps are timed in software, so expect deviations of about a microsecond, more under load. Other flows of the port are not sent during a gap
- A gap, like `seconds`, can be at most 4294967295 seconds long
- `gap` and `delay` are ignored with a warning if they are not the default

### Header fields

All are optional:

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
- Some errors, such as a `size` too small for the headers or a cycle that is too long, are only reported when the flow is started. An update of a running flow reports them too

# Errors

```json
{"code": 400, "kind": "validation", "errors": ["no such port \"p3\""]}
```

- 400: invalid request, or the operation failed
- 403: the request is not accepted because of its `Host`, `Origin`, or `Sec-Fetch-Site` header (see [Accepted requests](#accepted-requests)). The message names the header
- 404: unknown endpoint
- 408: the request body did not arrive in time
- 413: the request body is too large
- 500: the capture file could not be read or is damaged, or an internal error
- 503: the daemon is shutting down, or two slices of captures are already being read (see [Limits](#limits)). The message says which

Requests whose request line or headers are not valid HTTP (400) or are too large (431) are answered without a JSON body.

# Limits

- Request body: 1 MiB
- Headers of a flow, and filters of a capture: see [flows](#flows) and [Capture filters](#capture-filters)
- Values that are only kept to be returned by `GET /config`: 16 KiB each as JSON without whitespace, the form `GET /config` returns them in. A key that is given twice in an object counts twice. These are the `metric_tags` of a header field (the whole list), the `device` of a `tx_rx`, and each setting of `layer1` that is not listed under [layer1](#layer1). The limit also applies to each of the `filters`
- Flows: 16 MiB in total as JSON, in the form `GET /config` returns them. Checked by `PATCH /config` and `PATCH /config/append`
- Request line and headers: 64 KiB in total, at most 100 headers
- Connections: 64 at a time. Further ones wait until one is closed. A connection counts until its response has been delivered to the client
- Connections per client address: 16 at a time. Further ones are closed without a response: at once, or, while all 64 connections are taken, when one of those becomes free. Clients behind the same NAT, proxy, or SSH tunnel share one address, and so this limit
- A connection is closed if no complete request header arrives within 30 seconds, which includes idle keep-alive connections
- The whole request body must arrive within 30 seconds
- Slices of captures: 2 are read at a time. A further request for a slice is refused with status 503. The capture is stopped all the same, so the request can simply be repeated. A slice of a large capture can take a while, because the file is read from its start
- A connection is closed about 30 seconds after the client stops reading the response, for example when a download is paused. A slow download is not interrupted, unless it is so slow (a few KiB/s or less) that it looks stopped. All this also applies to a response the daemon has finished sending, except that on a keep-alive connection the 30 seconds only start once the time to wait for the next request header is over

# Unsupported OTG features

Not implemented yet:

| Feature | Issue |
|---------|-------|
| Pattern `metric_tags` | [#12](https://github.com/totsugekitai/pktflow/issues/12) |
| `gap` and `delay` of a flow `duration` | [#75](https://github.com/totsugekitai/pktflow/issues/75) |
| `layer1` settings other than `mtu` and `promiscuous` | [#76](https://github.com/totsugekitai/pktflow/issues/76) |
| Capture `overwrite` and `packet_size` | [#81](https://github.com/totsugekitai/pktflow/issues/81) |
| `POST /control/state` and `PATCH /config` with the choice `protocol` or `protocols`, `devices` in the configuration | [#51](https://github.com/totsugekitai/pktflow/issues/51) |
| `POST /monitor/states` | [#52](https://github.com/totsugekitai/pktflow/issues/52) |
| `POST /control/action` | [#53](https://github.com/totsugekitai/pktflow/issues/53) |

Emulated protocols will be added over time. The first ones planned are ARP, IPv6 neighbor discovery, and ping (ICMP and ICMPv6 echo), in the last three issues above.

Known problems are listed in the [issues labeled `bug`](https://github.com/totsugekitai/pktflow/issues?q=is%3Aissue+is%3Aopen+label%3Abug).
