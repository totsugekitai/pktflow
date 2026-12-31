# 0010. Match received frames to flows by a signature

- Status: Accepted
- Date: 2026-12-31

## Context

OTG flow metrics include what was received of each flow, and the loss. For this, the Rx worker has to know which flow a received frame belongs to ([#8](https://github.com/totsugekitai/pktflow/issues/8)). It looks at every frame, on the one core that also polls the port, so the match has to be cheap.

The device under test may change frames on the way. A router rewrites MAC addresses, the TTL, and the checksum, and VLAN tags may be added or removed.

## Decision

The frames of a flow with `rx_names` carry a signature of 6 bytes, which the Rx worker looks up in a table of the flows expected on its port.

- In an IP frame, the signature is at the end of the IP packet, found by the length in the IP header. Padding, VLAN tags, and IP options do not matter, and the start of the payload stays free for an L4 header.
- In an ARP frame, it follows the ARP packet, where the frame is padded on the wire anyway.
- 6 bytes is what a 64-byte IPv6 frame has room for.
- The signature is a number that counts up from a random start. A flow gets a new one whenever its counters start from zero. Late frames of an earlier start and frames of another pktflow are not counted by mistake.
- A flow with `rx_names` whose frames are too short for a signature is refused when it is started. Otherwise its loss would be reported as 100 %.

## Alternatives

- Matching by header fields: rejected. Flows with the same headers cannot be told apart, fields that the device under test changes cannot be used, and a flow can have 65536 different headers, all of which would have to be in the table.
- A fixed magic number followed by the number of the flow: rejected. In 6 bytes, both parts are short. Several pktflow instances would count each other's frames, and numbers would have to be reused with care.
- A signature at a fixed place, such as the end of the frame or the start of the payload: rejected. Padding moves the end of the frame, and the start of the payload is where an L4 header is.

## Consequences

- Payloads of flows with `rx_names` are no longer all zeros, and their ARP frames are 6 bytes longer. Frames with a VLAN tag and an IPv6 header need a size of at least 68.
- Frames that are encapsulated or whose payload is changed on the way are not recognized.
- Reading the signature is the first access to the content of a frame. The cache miss alone halved the Rx rate, so the backend prefetches the frames of a burst before it hands them on.
- Consecutive frames of one flow are added up and looked up once. pktflow sends the flows of a port one after another, so this is the usual case.

The effect on the highest Rx rate of one port was measured with a ConnectX-6 Dx at 100 Gbit/s and an E-core of a Core i9-13900H, with a load generator that sends more than the port can take:

| Frames | Without flow counting | With flow counting |
|--------|-----------------------|--------------------|
| 64 bytes, all of one flow | 23.6 Mpps | 20.8 Mpps (-12 %) |
| 64 bytes, 16 flows that alternate with every frame | 23.6 Mpps | 12.2 Mpps (-48 %) |
| 512 bytes, all of one flow | 8.5 Mpps | 8.3 Mpps (-2 %) |
| 1518 bytes, all of one flow | 3.6 Mpps | 3.5 Mpps (-3 %) |

A port on which no flow is received is not slowed down measurably (23.4 Mpps), because its frames are not looked at. pktflow itself sends about 12 Mpps of 64-byte frames from one port on this machine, which another port receives and counts at that rate.
