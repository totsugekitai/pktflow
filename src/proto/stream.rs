use std::net::{Ipv4Addr, Ipv6Addr};

use crate::proto::{
    arp::{ArpHdr, ArpOp},
    ether::{EtherHdr, EtherType, FCS_LEN, MacAddr},
    ipv4::Ipv4Hdr,
    ipv6::Ipv6Hdr,
    vlan::{VlanId, VlanTag},
};

/// L3 part of a transmit stream. The L4 part is a zero-filled dummy payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L3Spec {
    Arp {
        op: ArpOp,
        sender_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
    },
    Ipv4 {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ttl: u8,
        protocol: u8,
    },
    Ipv6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        hop_limit: u8,
        next_header: u8,
    },
}

/// Bytes a frame takes on the wire beyond those built: the FCS (4), preamble
/// and SFD (8) and inter-frame gap (12).
const LINE_OVERHEAD: usize = FCS_LEN + 8 + 12;

/// Shortest frame on the wire, without the FCS. A shorter one is padded to
/// this before it is sent.
const MIN_WIRE_FRAME_LEN: usize = 60;

/// Target transmit rate of a stream. `Bps` counts the bits of the L2
/// frame as built (FCS, preamble and IFG excluded), so the achieved
/// rate matches the byte counters reported by the stats API; `LineBps` counts
/// everything the frame takes on the wire, as a share of a link speed does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rate {
    /// Frames per second.
    Pps(u64),
    /// Bits per second.
    Bps(u64),
    /// Bits per second on the wire.
    LineBps(u64),
}

impl Rate {
    /// Units of the rate that accrue in a second.
    pub fn units_per_second(self) -> u64 {
        match self {
            Rate::Pps(units) | Rate::Bps(units) | Rate::LineBps(units) => units,
        }
    }

    /// Units that sending a frame of `len` bytes uses up.
    pub fn frame_cost(self, len: usize) -> u64 {
        match self {
            Rate::Pps(_) => 1,
            Rate::Bps(_) => len as u64 * 8,
            Rate::LineBps(_) => (len.max(MIN_WIRE_FRAME_LEN) + LINE_OVERHEAD) as u64 * 8,
        }
    }
}

/// Specification of one transmit stream, resolved from the TOML config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSpec {
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    /// 802.1Q VID; when set, a VLAN tag is inserted after the Ethernet header.
    pub vlan: Option<VlanId>,
    pub l3: L3Spec,
    /// Dummy payload length appended after the L3 header (ignored for ARP).
    pub payload_len: usize,
    /// Number of frames to transmit for this stream.
    pub count: u64,
    /// Target transmit rate; `None` sends at full speed.
    pub rate: Option<Rate>,
}

impl StreamSpec {
    /// Length of the frame [`Self::build_frame`] returns (FCS excluded),
    /// computed without building it. Saturates for an absurd `payload_len`.
    pub fn frame_len(&self) -> usize {
        let vlan_len = self.vlan.map_or(0, |_| VlanTag::LEN);
        let l3_len = match self.l3 {
            L3Spec::Arp { .. } => ArpHdr::LEN,
            L3Spec::Ipv4 { .. } => Ipv4Hdr::LEN.saturating_add(self.payload_len),
            L3Spec::Ipv6 { .. } => Ipv6Hdr::LEN.saturating_add(self.payload_len),
        };
        (EtherHdr::LEN + vlan_len).saturating_add(l3_len)
    }

    /// Builds the on-wire frame. Intended to be called once at worker startup,
    /// not in the transmit hot path.
    pub fn build_frame(&self) -> Vec<u8> {
        let l3 = self.build_l3();
        let (ether_type, payload) = match self.vlan {
            Some(vid) => {
                let tag = VlanTag::new(0, false, vid, self.l3.ether_type());
                let mut payload = vec![0u8; VlanTag::LEN + l3.len()];
                tag.write_to(&mut payload[..VlanTag::LEN]);
                payload[VlanTag::LEN..].copy_from_slice(&l3);
                (EtherType::VLAN, payload)
            }
            None => (self.l3.ether_type(), l3),
        };
        let hdr = EtherHdr::new(self.dst_mac, self.src_mac, ether_type);
        let mut frame = vec![0u8; EtherHdr::LEN + payload.len()];
        hdr.write_to(&mut frame, &payload);
        frame
    }

    fn build_l3(&self) -> Vec<u8> {
        match self.l3 {
            L3Spec::Arp {
                op,
                sender_ip,
                target_ip,
            } => {
                // In a request the target MAC is unknown, so it stays zero.
                let target_mac = if op == ArpOp::REQUEST {
                    MacAddr::new([0; 6])
                } else {
                    self.dst_mac
                };
                let hdr = ArpHdr::new(op, self.src_mac, sender_ip, target_mac, target_ip);
                let mut buf = vec![0u8; ArpHdr::LEN];
                hdr.write_to(&mut buf);
                buf
            }
            L3Spec::Ipv4 {
                src,
                dst,
                ttl,
                protocol,
            } => {
                let total_len = u16::try_from(Ipv4Hdr::LEN + self.payload_len)
                    .expect("payload_len is validated at config load");
                let hdr = Ipv4Hdr::new(total_len, 0, ttl, protocol, src, dst);
                let mut buf = vec![0u8; total_len as usize];
                hdr.write_to(&mut buf[..Ipv4Hdr::LEN]);
                buf
            }
            L3Spec::Ipv6 {
                src,
                dst,
                hop_limit,
                next_header,
            } => {
                let payload_len = u16::try_from(self.payload_len)
                    .expect("payload_len is validated at config load");
                let hdr = Ipv6Hdr::new(payload_len, next_header, hop_limit, src, dst);
                let mut buf = vec![0u8; Ipv6Hdr::LEN + self.payload_len];
                hdr.write_to(&mut buf[..Ipv6Hdr::LEN]);
                buf
            }
        }
    }
}

impl L3Spec {
    fn ether_type(&self) -> EtherType {
        match self {
            Self::Arp { .. } => EtherType::ARP,
            Self::Ipv4 { .. } => EtherType::IPV4,
            Self::Ipv6 { .. } => EtherType::IPV6,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::proto::ether::EtherFrame;

    use super::*;

    const SRC_MAC: MacAddr = MacAddr::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    const DST_MAC: MacAddr = MacAddr::new([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);

    #[test]
    fn a_frame_or_bit_rate_gives_the_frames_of_a_second() {
        let pps = |rate: Rate, len| rate.units_per_second() as f64 / rate.frame_cost(len) as f64;
        assert_eq!(pps(Rate::Pps(100), 1000), 100.0);
        // 8000 bits/s over 100-byte (800-bit) frames = 10 frames/s.
        assert_eq!(pps(Rate::Bps(8_000), 100), 10.0);
    }

    #[test]
    fn a_line_rate_counts_fcs_preamble_and_gap_with_every_frame() {
        // 60 bytes, 4 of FCS, 8 of preamble and SFD and 12 of gap.
        assert_eq!(Rate::LineBps(1).frame_cost(60), 84 * 8);
        assert_eq!(Rate::LineBps(100_000).units_per_second(), 100_000);
    }

    #[test]
    fn a_line_rate_counts_a_short_frame_as_padded_on_the_wire() {
        for (len, cost) in [(42, 672), (59, 672), (60, 672), (61, 680)] {
            assert_eq!(Rate::LineBps(1).frame_cost(len), cost, "{len}");
        }
        // A bit rate counts the frame as built.
        assert_eq!(Rate::Bps(1).frame_cost(42), 42 * 8);
    }

    #[test]
    fn frame_len_is_the_length_of_the_built_frame() {
        let ipv4 = L3Spec::Ipv4 {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            ttl: 64,
            protocol: 17,
        };
        let ipv6 = L3Spec::Ipv6 {
            src: "2001:db8::1".parse().unwrap(),
            dst: "2001:db8::2".parse().unwrap(),
            hop_limit: 64,
            next_header: 17,
        };
        let arp = L3Spec::Arp {
            op: ArpOp::REQUEST,
            sender_ip: Ipv4Addr::new(10, 0, 0, 1),
            target_ip: Ipv4Addr::new(10, 0, 0, 2),
        };
        for l3 in [ipv4, ipv6, arp] {
            for vlan in [None, Some(VlanId::from_low_bits(100))] {
                for payload_len in [0, 1, 100] {
                    let spec = StreamSpec {
                        src_mac: SRC_MAC,
                        dst_mac: DST_MAC,
                        vlan,
                        l3,
                        payload_len,
                        count: 1,
                        rate: None,
                    };
                    assert_eq!(spec.frame_len(), spec.build_frame().len(), "{spec:?}");
                }
            }
        }
    }

    #[test]
    fn builds_ipv4_frame() {
        let spec = StreamSpec {
            src_mac: SRC_MAC,
            dst_mac: DST_MAC,
            vlan: None,
            l3: L3Spec::Ipv4 {
                src: Ipv4Addr::new(10, 0, 0, 1),
                dst: Ipv4Addr::new(10, 0, 0, 2),
                ttl: 64,
                protocol: 17,
            },
            payload_len: 64,
            count: 1,
            rate: None,
        };

        let frame = spec.build_frame();
        assert_eq!(frame.len(), EtherHdr::LEN + Ipv4Hdr::LEN + 64);

        let ether = EtherFrame::parse(&frame).unwrap();
        assert_eq!(ether.src_mac, SRC_MAC);
        assert_eq!(ether.dst_mac, DST_MAC);
        assert_eq!(ether.ether_type, EtherType::IPV4);

        let ip = Ipv4Hdr::parse(ether.payload).unwrap();
        assert_eq!(ip.total_len as usize, Ipv4Hdr::LEN + 64);
        assert_eq!(ip.ttl, 64);
        assert_eq!(ip.protocol, 17);
        assert_eq!(ip.src, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(ip.dst, Ipv4Addr::new(10, 0, 0, 2));
    }

    #[test]
    fn builds_arp_request_frame_with_zero_target_mac() {
        let spec = StreamSpec {
            src_mac: SRC_MAC,
            dst_mac: DST_MAC,
            vlan: None,
            l3: L3Spec::Arp {
                op: ArpOp::REQUEST,
                sender_ip: Ipv4Addr::new(10, 0, 0, 1),
                target_ip: Ipv4Addr::new(10, 0, 0, 2),
            },
            payload_len: 64, // ignored for ARP
            count: 1,
            rate: None,
        };

        let frame = spec.build_frame();
        assert_eq!(frame.len(), EtherHdr::LEN + ArpHdr::LEN);

        let ether = EtherFrame::parse(&frame).unwrap();
        assert_eq!(ether.ether_type, EtherType::ARP);

        let arp = ArpHdr::parse(ether.payload).unwrap();
        assert_eq!(arp.op, ArpOp::REQUEST);
        assert_eq!(arp.sender_mac, SRC_MAC);
        assert_eq!(arp.target_mac, MacAddr::new([0; 6]));
        assert_eq!(arp.target_ip, Ipv4Addr::new(10, 0, 0, 2));
    }

    #[test]
    fn builds_arp_reply_frame_with_dst_target_mac() {
        let spec = StreamSpec {
            src_mac: SRC_MAC,
            dst_mac: DST_MAC,
            vlan: None,
            l3: L3Spec::Arp {
                op: ArpOp::REPLY,
                sender_ip: Ipv4Addr::new(10, 0, 0, 1),
                target_ip: Ipv4Addr::new(10, 0, 0, 2),
            },
            payload_len: 0,
            count: 1,
            rate: None,
        };

        let frame = spec.build_frame();
        let ether = EtherFrame::parse(&frame).unwrap();
        let arp = ArpHdr::parse(ether.payload).unwrap();
        assert_eq!(arp.op, ArpOp::REPLY);
        assert_eq!(arp.target_mac, DST_MAC);
    }

    #[test]
    fn builds_vlan_tagged_ipv6_frame() {
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let spec = StreamSpec {
            src_mac: SRC_MAC,
            dst_mac: DST_MAC,
            vlan: Some(VlanId::try_from(100).unwrap()),
            l3: L3Spec::Ipv6 {
                src,
                dst,
                hop_limit: 64,
                next_header: 17,
            },
            payload_len: 32,
            count: 1,
            rate: None,
        };

        let frame = spec.build_frame();
        assert_eq!(
            frame.len(),
            EtherHdr::LEN + VlanTag::LEN + Ipv6Hdr::LEN + 32
        );

        let ether = EtherFrame::parse(&frame).unwrap();
        assert_eq!(ether.ether_type, EtherType::VLAN);

        let tag = VlanTag::parse(ether.payload).unwrap();
        assert_eq!(tag.vid.value(), 100);
        assert_eq!(tag.inner_ether_type, EtherType::IPV6);

        let ip = Ipv6Hdr::parse(&ether.payload[VlanTag::LEN..]).unwrap();
        assert_eq!(ip.payload_len, 32);
        assert_eq!(ip.src, src);
        assert_eq!(ip.dst, dst);
    }
}
