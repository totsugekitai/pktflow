# Command line and config file

## Command line

```
pktflow <config.toml>           one-shot mode
pktflow daemon <config.toml>    daemon mode
```

- The program normally runs through `run.sh`, which reserves at least 2048 hugepages of 2 MB and starts the binary as the current user with only `CAP_NET_RAW` and `CAP_NET_ADMIN`. It uses `sudo` for the preparation and to grant the capabilities. NICs that need `vfio-pci` are bound with `--bind`. See `bash run.sh --help`.
- `RUST_LOG` sets the log filter (default: `info`). See [logging.md](../conventions/logging.md).
- The shutdown signals SIGINT (Ctrl-C), SIGTERM, and SIGHUP stop both modes cleanly, with exit code 0 if nothing failed. If SIGHUP is ignored at the start, as under `nohup`, it stays ignored. They do not interrupt the wait of one-shot mode for its links, so if a link does not come up, the run only ends, with an error, once that wait times out. Depending on the driver, this can take minutes. Nor do they interrupt output that blocks, such as stdout or a capture FIFO that nobody reads: then only a signal that pktflow does not handle, such as SIGKILL, ends it.
- The exit code is 0 on success and nonzero if the config is invalid or the run fails. Without a config file argument, the usage is printed and the exit code is 1.

## One-shot mode

The first `[[dpdk.ports]]` entry transmits and the second receives. With fewer than two entries, the run fails.

1. Both ports are started, and pktflow waits for their links to come up.
2. The streams are sent one after another, in the order of the file.
3. Reception, and the capture if there is one, continues until a [shutdown signal](#command-line), also after all streams have been sent.
4. The frame and byte counts of both ports are logged.

## Config file

The file is TOML. `sample_oneshot.toml` and `sample_daemon.toml` are examples. Unknown keys are ignored without a warning.

### `[dpdk]` (required)

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `lcores` | string | required | Cores to use: comma-separated ids and ascending ranges, such as `"1,3-5"`. No core may be listed twice. Ids must be below DPDK's `RTE_MAX_LCORE` |

See [the lcores each mode needs](../architecture/runtime.md#lcores-and-threads).

### `[[dpdk.ports]]`

Used by one-shot mode. Daemon mode gets its ports from the API and does not use these entries, but still checks them.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `pci` | string | required | PCI address in the full form `DDDD:BB:DD.F`. Two entries cannot share an address |
| `rxq`, `txq` | integer | required | Number of Rx/Tx queues, at least 1. Only the first queue is used |
| `rxd` | integer | 1024 | Descriptors per Rx queue, at least 64. The port fails to start if the NIC does not accept the value |

### `[[tx.streams]]`

Used by one-shot mode. Daemon mode does not use these entries, but still checks them.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `protocol` | string | required | `"arp"`, `"ipv4"`, or `"ipv6"` |
| `src_mac`, `dst_mac` | string | required | MAC addresses of the Ethernet header |
| `src_ip`, `dst_ip` | string | required | Addresses of the IP header, or the sender and target addresses for ARP |
| `vlan` | integer | no tag | VLAN id of an 802.1Q tag, at most 4095 |
| `count` | integer | 1 | Number of frames, at least 1 |
| `rate_pps` | integer | full speed | Frames per second, at least 1 |
| `rate_mbps` | number | full speed | Megabits per second, at least 0.000001 (1 bit per second). Counts L2 frames without the FCS, preamble, and inter-frame gap |
| `payload_len` | integer | 64 | Payload bytes after the IP header (`ipv4`, `ipv6`) |
| `ttl` | integer | 64 | `ipv4` |
| `hop_limit` | integer | 64 | `ipv6` |
| `l4_protocol` | integer | 253 | Protocol (`ipv4`) or next header (`ipv6`) |
| `arp_op` | string | `"request"` | `"request"` or `"reply"` (`arp`) |

- `rate_pps` and `rate_mbps` cannot both be set.
- A frame can have at most 1518 bytes without the FCS. This allows a `payload_len` of 1484 for IPv4 and 1464 for IPv6, and 4 less with a VLAN tag.
- Keys that do not apply to the protocol of a stream are ignored.

### `[capture]`

Used by one-shot mode. Without this section nothing is captured.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `file` | string | required | pcapng file for the frames received on the second port |

At most 2048 bytes of each frame are stored.

What happens to `file` depends on what is there:

- Nothing, or a regular file: a new file with mode `0600` is created, so only its owner can read it. An existing file is removed first, not overwritten in place.
- A symlink, including `/dev/stdout`: an error. Give the real path. Symlinks in the directory part are followed.
- A device or FIFO, such as `/dev/null`: written to as it is. Its mode and owner do not change.

If pktflow itself is started with sudo, which `run.sh` does not do, the new file belongs to the user who ran sudo. If that user may not create it there, or only through a supplementary group, pktflow logs a warning and creates it as root. Whoever chooses the config file of a pktflow that runs as root can therefore create and replace files as root.

### `[daemon]`

Used by daemon mode. One-shot mode ignores the section but still checks `allowed_hosts`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `listen` | string | `"127.0.0.1:7878"` | Address of the REST API. It has no authentication, so expose it only to trusted networks |
| `pcap_dir` | string | the system's temporary directory | Directory for capture files |
| `allowed_hosts` | array of strings | `[]` | Host names that clients may use to address the REST API, without scheme or port and made of ASCII letters, digits, `-`, `_`, and `.`, in addition to IP addresses and `localhost`. See [Accepted requests](daemon-api.md#accepted-requests) |

## Errors

A config file that cannot be read or parsed, including one that lacks a required key or has a value of the wrong type or an integer that is negative or too large for its key, such as `ttl = 300`, is an error that names the file and the cause. A parse error also gives the line and column if they are known, but shows none of the file's content, since the user who starts pktflow through sudo may not be allowed to read the file:

```
Error: failed to parse config file "config.toml"

Caused by:
    line 14, column 7: expected u8
```

Other values that break the rules above are rejected before any device is touched. The path of `[capture]` is checked later, when the capture starts after link up. The message names the entry, counted from 0:

```
invalid [[tx.streams]] entry #1: rate_pps and rate_mbps are mutually exclusive
```
