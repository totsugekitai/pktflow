# 0011. Write only the parts of a frame that are not zero

- Status: Accepted
- Date: 2027-01-01

## Context

Tx copied every frame as a whole into an mbuf that it had just allocated. With frames of 1518 bytes, an E-core of a Core i9-13900H spent 81 % of its time on that, and one port sent 32 Gbit/s. The NIC reads the data of an mbuf after the call that sends it has returned, so an mbuf cannot be changed or reused until the driver gives it back.

Almost all of a large frame is payload, which is zero except for the signature at its end ([ADR 0010](0010-match-flows-by-signature.md)). It is planned to compute the headers of every frame while sending ([#108](https://github.com/totsugekitai/pktflow/issues/108)), so that no two frames have to be the same.

## Decision

Only the parts of a frame that are not zero are written into an mbuf whose data is zero already.

- A frame is kept as a `TxFrame`, without the longest run of zeros in it and without the zeros at its end. Runs of less than 64 bytes are kept, because writing them is cheaper than a second copy.
- Each port has a second mempool for Tx only, whose data is zeroed when it is created. In a shared pool, received frames would be left in the payloads. This replaces [ADR 0004](0004-mempool-per-port.md), by which Rx and Tx of a port shared one pool.
- Each mbuf of that pool records in its private area which parts of it were written. The next frame first zeroes what it does not overwrite itself.
- As in ADR 0004, ports do not share pools. The size of the Rx pool follows from the Rx queues and descriptors, that of the Tx pool from the Tx queues, both with a reserve for the mbuf cache of each lcore (`rx_pool_size` and `tx_pool_size` in `src/backend/dpdk/mempool.rs`).
- Nothing else may write into the mbufs of the Tx pool, and a driver must not either. No Tx offloads are enabled.

## Alternatives

- Keeping mbufs that hold whole frames, and sending them again with a higher reference count: rejected. It needs an mbuf for every frame of a flow, of which there can be 65536, and a frame that is computed while sending could not be sent that way.
- Letting the NIC read the frames from normal memory (external buffers): rejected. Drivers differ in what they support, and pages of 4 KB cost more in the IOMMU.

## Consequences

- A frame can differ from all others for the cost of its headers.
- A payload that is not zero is sent correctly, but is copied as before.
- Each port needs more hugepage memory: with 8 lcores, about 2 MB with an MTU of 1500 and 10 MB with one of 9000.
- The rest of what ADR 0004 states still applies: the Rx ring size is rounded up to a power of two, `rxd = 0` is refused, the device is detached before its pools are freed, and captures use a separate pool.
- The frames of a flow take much less memory than the limit for them counts, which is still their full length.
- With 64-byte frames, there is nothing to leave out, and the record costs time. `dpdk_mbuf_prepare_tx` prepares a whole burst in one call and prefetches what is written and read, which makes up for it. Without the prefetches, the rate drops by 10 % or more.

The highest Tx rate of one port was measured with a ConnectX-6 Dx at 100 Gbit/s, sending on one core, with the IOMMU domain of the NIC set to `identity`. The frames of all rows but the first were received and counted by another port without loss:

| Frames | E-core before | E-core after | P-core before | P-core after |
|--------|---------------|--------------|---------------|--------------|
| 64 bytes, Tx only | 13.8 Mpps | 13.6 Mpps | 13 to 17 Mpps | 18 to 22 Mpps |
| 1518 bytes | 31 Gbit/s | 98.9 Gbit/s | 45 Gbit/s | 99.6 Gbit/s |
| 9018 bytes | 36 Gbit/s | 99.8 Gbit/s | 90 Gbit/s | 100 Gbit/s |

The contents were checked by capturing on the other port. In every captured frame the MAC and IPv4 addresses, the lengths, and the IPv4 checksum were right, and all bytes of the payload but the signature were zero. This was done with sizes that change from frame to frame, 65536 addresses, VLAN and IPv6 mixed with IPv4, a size that is changed while sending, and ports that are removed and added again.

With an IOMMU domain that translates addresses, the NIC itself reaches only 46 Gbit/s with 1518 bytes and 81 Gbit/s with 9018 bytes on this machine.
