# 0007. Discard frames in pktflow while a link is set down

- Status: Accepted
- Date: 2026-12-30
- Source: commit `cbe1ea8`

## Context

OTG lets a client set the link of a port down. With mlx5, `rte_eth_dev_set_link_down` only clears the up flag of the kernel interface, so frames were still sent and received.

## Decision

In addition to the driver call, gate traffic in the DPDK `Port`. While the link is set down, received frames are drained and discarded, and frames to send are dropped. `send_frames` returns how many frames were really sent.

## Consequences

- Traffic stops with every driver.
- Discarded frames appear in neither the counters nor the capture.
- Tx flows keep their pace while the link is down, so a `fixed_packets` flow still finishes, with a smaller count.
- The peer may still see the link as up ([#7](https://github.com/totsugekitai/pktflow/issues/7)).
