# 0009. Pace Tx by the cost of each frame

- Status: Accepted
- Date: 2026-12-31

## Context

[ADR 0003](0003-credit-based-tx-pacing.md) converts a bit rate to packets per second once, from the length of the frames. That requires all frames of a flow to have the same length, which no longer holds with the OTG sizes `increment`, `random`, and `weight_pairs`. OTG also has rates as a percentage of the bandwidth of the port.

## Decision

- The pacer still works by credit, spins while there is none, and takes the time from `std::time::Instant`. The credit is now counted in the unit of the rate: elapsed time multiplied by the rate, minus the cost of the frames already granted. A frame costs 1 for a packet rate and its number of bits for a bit rate.
- A bit rate still counts L2 frames without the FCS, preamble, and inter-frame gap.
- A percentage is that of the link speed and counts the bits on the wire: the frame, padded to 64 bytes with its FCS if it is shorter, preamble, and inter-frame gap. The link speed is read when the flow starts.
- The credit is computed with integers, so that a flow limited in time sends exactly the frames that are due by its end.

## Alternatives

- Converting a bit rate to packets per second from the mean frame length: rejected, because the bit rate would be right only on average over the whole cycle of sizes.
- Defining a percentage at L2 like the bit rates: rejected, because 100 % would then be more than the link can carry.

## Consequences

- A bit rate holds for any mix of frame lengths, and can still be checked against the byte counters.
- 50 % and half the link speed as a bit rate are not the same rate.
- The rest of what ADR 0003 states about bursts, spinning, and L2 bit rates still applies.
