//! The signature by which a received frame is matched to the flow that sent
//! it.

use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};

use crate::proto::{arp::ArpHdr, ether::EtherType, filter::Layout, ipv4::Ipv4Hdr, ipv6::Ipv6Hdr};

/// Identifies the flow of a frame: 48 bits, big-endian on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature([u8; 6]);

impl Signature {
    pub const LEN: usize = 6;

    #[cfg(test)]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// The signature of `frame`.
    pub fn read(frame: &[u8]) -> Option<Self> {
        let at = position(frame)?;
        frame.get(at..at + Self::LEN)?.try_into().ok().map(Self)
    }

    /// Writes the signature into `frame`, which starts with the Ethernet header
    /// and has no FCS.
    pub fn write_to(self, frame: &mut Vec<u8>) -> Result<()> {
        let at = position(frame).context("the frame has no room for a signature")?;
        // Only an ARP frame may end before its signature does.
        if frame.len() < at + Self::LEN {
            // No more than needed: the frame tables of daemon mode are limited
            // by the lengths of their frames.
            frame.reserve_exact(at + Self::LEN - frame.len());
            frame.resize(at + Self::LEN, 0);
        }
        frame[at..at + Self::LEN].copy_from_slice(&self.0);
        Ok(())
    }
}

/// Hands out the signatures of flows, never the same one twice.
pub struct SignatureSource(AtomicU64);

impl SignatureSource {
    /// Starts at a random number, so that frames still arriving from another
    /// pktflow instance, or from an earlier start of this one, are not taken
    /// for those of a current flow.
    pub fn new() -> Self {
        // Not from zero: that is what a dummy payload holds. Below 2^47, so
        // that counting up never leaves the 48 bits.
        Self(AtomicU64::new(rand::random_range(1..1 << 47)))
    }

    pub fn next(&self) -> Signature {
        let [_, _, bytes @ ..] = self.0.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        Signature(bytes)
    }
}

impl Default for SignatureSource {
    fn default() -> Self {
        Self::new()
    }
}

/// Where the signature of `frame` starts. The only definition of the place,
/// for writing and reading alike.
///
/// In an IP frame it is the last bytes of the IP packet: its end is taken from
/// the IP header, since the frame may be padded. In an ARP frame it follows
/// the ARP packet, in what is padding on the wire, and so the frame may still
/// have to be extended to it.
fn position(frame: &[u8]) -> Option<usize> {
    let (ether_type, start) = Layout::of(frame)?.l3();
    let l3 = frame.get(start..)?;
    let be16 = |at: usize| {
        l3.get(at..at + 2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    };
    let version = l3.first().map(|b| b >> 4);
    // Both relative to the start of the L3 header.
    let (header_len, end) = if ether_type == EtherType::ARP.value() {
        return (l3.len() >= ArpHdr::LEN).then_some(start + ArpHdr::LEN);
    } else if ether_type == EtherType::IPV4.value() && version == Some(4) {
        let header_len = usize::from(l3.first()? & 0x0f) * 4;
        (
            Some(header_len).filter(|&len| len >= Ipv4Hdr::LEN)?,
            be16(2)?,
        )
    } else if ether_type == EtherType::IPV6.value() && version == Some(6) {
        (Ipv6Hdr::LEN, Ipv6Hdr::LEN + be16(4)?)
    } else {
        return None;
    };
    (header_len + Signature::LEN <= end && end <= l3.len()).then(|| start + end - Signature::LEN)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::proto::{
        arp::ArpOp,
        ether::MacAddr,
        stream::{L3Spec, StreamSpec},
        vlan::VlanId,
    };

    const SIGNATURE: Signature = Signature::new([0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6]);
    const BYTES: [u8; 6] = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6];

    fn built(l3: L3Spec, vlan: bool, payload_len: usize) -> Vec<u8> {
        StreamSpec {
            src_mac: MacAddr::new([2, 0, 0, 0, 0, 1]),
            dst_mac: MacAddr::new([2, 0, 0, 0, 0, 2]),
            vlan: vlan.then(|| VlanId::from_low_bits(100)),
            l3,
            payload_len,
            count: 1,
            rate: None,
        }
        .build_frame()
    }

    fn ipv4(vlan: bool, payload_len: usize) -> Vec<u8> {
        let l3 = L3Spec::Ipv4 {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            ttl: 64,
            protocol: 17,
        };
        built(l3, vlan, payload_len)
    }

    fn signed(mut frame: Vec<u8>) -> Vec<u8> {
        SIGNATURE.write_to(&mut frame).unwrap();
        frame
    }

    /// `frame` with `signature` expected at `at`, and nothing else changed.
    fn with_signature_at(frame: &[u8], at: usize) -> Vec<u8> {
        let mut expected = frame.to_vec();
        expected.resize(frame.len().max(at + 6), 0);
        expected[at..at + 6].copy_from_slice(&BYTES);
        expected
    }

    #[test]
    fn an_ipv4_frame_is_signed_in_the_last_6_bytes_of_the_ip_packet() {
        let plain = ipv4(false, 26);
        assert_eq!(plain.len(), 60);

        assert_eq!(signed(plain.clone()), with_signature_at(&plain, 54));
    }

    fn ipv6(vlan: bool, payload_len: usize) -> Vec<u8> {
        let l3 = L3Spec::Ipv6 {
            src: Ipv6Addr::LOCALHOST,
            dst: Ipv6Addr::LOCALHOST,
            hop_limit: 64,
            next_header: 17,
        };
        built(l3, vlan, payload_len)
    }

    #[test]
    fn ipv6_and_tagged_frames_are_signed_at_the_end_of_the_ip_packet() {
        // 14 of Ethernet, 40 of IPv6 and 6 of payload.
        let plain = ipv6(false, 6);
        assert_eq!(plain.len(), 60);
        assert_eq!(signed(plain.clone()), with_signature_at(&plain, 54));

        // 14 of Ethernet, 4 of the tag, 20 of IPv4 and 26 of payload.
        let tagged = ipv4(true, 26);
        assert_eq!(tagged.len(), 64);
        assert_eq!(tagged[12..14], [0x81, 0x00]);
        assert_eq!(signed(tagged.clone()), with_signature_at(&tagged, 58));
    }

    #[test]
    fn an_arp_frame_is_extended_by_the_signature() {
        let l3 = L3Spec::Arp {
            op: ArpOp::REQUEST,
            sender_ip: Ipv4Addr::new(10, 0, 0, 1),
            target_ip: Ipv4Addr::new(10, 0, 0, 2),
        };
        for (vlan, len) in [(false, 42), (true, 46)] {
            let plain = built(l3, vlan, 0);
            assert_eq!(plain.len(), len);

            let frame = signed(plain.clone());

            assert_eq!(frame.len(), len + 6);
            assert_eq!(frame, with_signature_at(&plain, len));
        }
    }

    #[test]
    fn writing_needs_6_bytes_after_the_ip_header_and_changes_nothing_without_them() {
        let exact = ipv6(false, 6);
        assert_eq!(signed(exact.clone()), with_signature_at(&exact, 54));

        for plain in [ipv6(false, 5), ipv4(false, 5), ipv4(true, 0)] {
            let mut frame = plain.clone();
            assert!(SIGNATURE.write_to(&mut frame).is_err(), "{plain:?}");
            assert_eq!(frame, plain);
        }
    }

    /// `frame` as a port receives it, padded to the shortest on the wire.
    fn padded(mut frame: Vec<u8>) -> Vec<u8> {
        frame.resize(frame.len().max(60), 0);
        frame
    }

    fn arp(vlan: bool) -> Vec<u8> {
        let l3 = L3Spec::Arp {
            op: ArpOp::REPLY,
            sender_ip: Ipv4Addr::new(10, 0, 0, 1),
            target_ip: Ipv4Addr::new(10, 0, 0, 2),
        };
        built(l3, vlan, 0)
    }

    #[test]
    fn a_signature_is_read_back_from_a_frame_changed_on_the_way() {
        let found = |frame: &[u8]| Signature::read(frame) == Some(SIGNATURE);

        // Padding after the packet.
        for plain in [arp(false), arp(true), ipv4(false, 10), ipv6(false, 6)] {
            let frame = padded(signed(plain));
            assert!(found(&frame), "{frame:?}");
        }
        for plain in [ipv4(false, 30), ipv6(false, 30), arp(false)] {
            // A tag added on the way, of either kind, and removed again.
            for tpid in [[0x88, 0xa8], [0x81, 0x00]] {
                let mut tagged = signed(plain.clone());
                tagged.splice(12..12, [tpid[0], tpid[1], 0x00, 0x07]);
                assert!(found(&tagged), "{tagged:?}");
            }
        }
        for plain in [ipv4(true, 30), ipv6(true, 30), arp(true)] {
            let mut untagged = signed(plain);
            untagged.drain(12..16);
            assert!(found(&untagged), "{untagged:?}");
        }

        // As a router changes them: MAC addresses, TTL and checksum.
        let mut routed = signed(ipv4(false, 30));
        routed[..12].fill(0x42);
        routed[22] -= 1;
        routed[24] ^= 0xff;
        assert!(found(&routed));

        // Four bytes of options, which IHL 6 and the total length tell.
        let mut options = signed(ipv4(false, 30));
        options.splice(34..34, [1, 1, 1, 1]);
        options[14] = 0x46;
        options[16..18].copy_from_slice(&54u16.to_be_bytes());
        assert!(found(&options));
    }

    #[test]
    fn no_signature_is_read_from_a_frame_that_does_not_hold_one() {
        let none = |frame: &[u8]| assert_eq!(Signature::read(frame), None, "{frame:?}");
        for frame in [
            ipv4(false, 6),
            ipv4(true, 10),
            ipv6(false, 6),
            arp(false),
            arp(true),
        ] {
            let frame = signed(frame);
            // Every one of these cuts into the signature, which is at the end.
            for len in 0..frame.len() {
                none(&frame[..len]);
            }
        }
        none(&[]);

        let ip4 = signed(ipv4(false, 26));
        let ip6 = signed(ipv6(false, 26));
        let with = |frame: &[u8], at: usize, bytes: &[u8]| {
            let mut frame = frame.to_vec();
            frame[at..at + bytes.len()].copy_from_slice(bytes);
            frame
        };
        // Total length beyond the frame, and too short for a signature after
        // the header.
        for total in [47u16, u16::MAX, 25, 20, 5, 0] {
            none(&with(&ip4, 16, &total.to_be_bytes()));
        }
        for payload in [27u16, u16::MAX, 5, 0] {
            none(&with(&ip6, 18, &payload.to_be_bytes()));
        }
        // IHL below 5, and one that leaves no 6 bytes.
        for version_ihl in [0x44, 0x40, 0x4f] {
            none(&with(&ip4, 14, &[version_ihl]));
        }
        // The version of the other one.
        none(&with(&ip4, 14, &[0x65]));
        none(&with(&ip6, 14, &[0x40]));
        // Other EtherTypes, a length field among them.
        for ether_type in [[0x88, 0xcc], [0x00, 0x2e], [0x81, 0x00]] {
            none(&with(&ip4, 12, &ether_type));
        }
    }

    #[test]
    fn a_source_never_repeats_or_gives_zero_and_each_starts_elsewhere() {
        let (a, b) = (SignatureSource::new(), SignatureSource::new());
        let given: Vec<Signature> = (0..1000).map(|_| a.next()).collect();

        let distinct: std::collections::HashSet<&Signature> = given.iter().collect();
        assert_eq!(distinct.len(), given.len());
        assert!(!given.contains(&Signature::new([0; 6])));
        assert!(!given.contains(&b.next()));
    }

    #[test]
    fn a_partly_padded_arp_frame_is_extended_to_hold_the_signature() {
        for len in [43, 47] {
            let mut plain = arp(false);
            plain.resize(len, 0);
            assert_eq!(
                signed(plain.clone()),
                with_signature_at(&plain, 42),
                "{len}"
            );
        }
    }

    #[test]
    fn writing_into_a_padded_frame_keeps_its_length_and_padding() {
        // With the position of the signature in each.
        for (plain, at) in [
            (arp(false), 42),
            (ipv4(false, 10), 38),
            (ipv6(false, 6), 54),
        ] {
            let mut padded = plain;
            padded.resize(padded.len().max(60) + 4, 0xee);

            let frame = signed(padded.clone());

            assert_eq!(frame, with_signature_at(&padded, at), "{at}");
        }
    }

    #[test]
    fn a_signature_is_read_behind_two_vlan_tags() {
        for plain in [ipv4(true, 30), ipv6(true, 30)] {
            let mut frame = signed(plain);
            frame.splice(12..12, [0x88, 0xa8, 0x00, 0x07]);
            assert_eq!(frame[12..14], [0x88, 0xa8]);
            assert_eq!(frame[16..18], [0x81, 0x00]);

            assert_eq!(Signature::read(&frame), Some(SIGNATURE), "{frame:?}");
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Holds two VLAN tags, an IPv6 header, a signature and some padding.
    const MAX_FRAME: usize = 72;

    /// The signature changes nothing that its place depends on. `write_to`
    /// itself is left to the tests: the backtrace of its error is beyond Kani.
    #[kani::proof]
    #[kani::unwind(16)] // at most 14 VLAN tags in MAX_FRAME
    fn a_signature_written_at_the_position_is_read_back() {
        let buf: [u8; MAX_FRAME] = kani::any();
        let len: usize = kani::any_where(|len| *len <= MAX_FRAME);
        let Some(at) = position(&buf[..len]) else {
            return;
        };
        // Only an ARP frame may end before its signature does, and even that
        // one holds the whole ARP packet.
        assert!(at <= len);
        assert!(at + Signature::LEN <= len || buf[at - 30..at - 28] == [0x08, 0x06]);
        let signature = Signature(kani::any());
        // What `write_to` leaves behind.
        let mut written = [0; MAX_FRAME + Signature::LEN];
        written[..len].copy_from_slice(&buf[..len]);
        written[at..at + Signature::LEN].copy_from_slice(&signature.0);

        let read = Signature::read(&written[..len.max(at + Signature::LEN)]);

        assert!(read == Some(signature));
    }

    /// What the wire format says `frame`, whose L3 header starts at `start`,
    /// holds as its signature.
    fn on_the_wire(frame: &[u8], start: usize, ether_type: u16) -> Option<Signature> {
        let at = |offset: usize| frame.get(start + offset).copied();
        // Where the signature ends, relative to `start`.
        let end = match ether_type {
            0x0806 => 28 + 6,
            0x0800 => {
                let ihl = usize::from(at(0)? & 0x0f) * 4;
                let total = usize::from(u16::from_be_bytes([at(2)?, at(3)?]));
                if at(0)? >> 4 != 4 || ihl < 20 || total < ihl + 6 {
                    return None;
                }
                total
            }
            0x86dd => {
                let payload = usize::from(u16::from_be_bytes([at(4)?, at(5)?]));
                if at(0)? >> 4 != 6 || payload < 6 {
                    return None;
                }
                40 + payload
            }
            _ => return None,
        };
        let bytes = frame.get(start + end - 6..start + end)?;
        Some(Signature(bytes.try_into().unwrap()))
    }

    /// Any frame with up to two VLAN tags of either kind.
    #[kani::proof]
    #[kani::unwind(16)] // at most 14 VLAN tags in MAX_FRAME
    fn the_signature_is_read_where_the_wire_format_puts_it() {
        let mut buf: [u8; MAX_FRAME] = kani::any();
        let len: usize = kani::any_where(|len| *len <= MAX_FRAME);
        let tags: usize = kani::any_where(|tags| *tags <= 2);
        for tag in 0..tags {
            let tpid: u16 = if kani::any() { 0x8100 } else { 0x88a8 };
            buf[12 + 4 * tag..][..2].copy_from_slice(&tpid.to_be_bytes());
        }
        let ether_type: u16 = kani::any_where(|t| *t != 0x8100 && *t != 0x88a8);
        buf[12 + 4 * tags..][..2].copy_from_slice(&ether_type.to_be_bytes());
        let start = 14 + 4 * tags;
        // A frame that ends within its L2 header has no signature.
        let expected = if len < start {
            None
        } else {
            on_the_wire(&buf[..len], start, ether_type)
        };

        let read = Signature::read(&buf[..len]);

        assert!(read == expected);
    }

    /// The signature handed out is the whole number of the source, so no two
    /// numbers below 2^48 give the same one and only zero gives the zero one.
    #[kani::proof]
    fn a_source_hands_out_its_number_whole() {
        let number: u64 = kani::any_where(|n| *n < 1 << 48);
        let source = SignatureSource(AtomicU64::new(number));

        let Signature([a, b, c, d, e, f]) = source.next();

        assert!(u64::from_be_bytes([0, 0, a, b, c, d, e, f]) == number);
        assert!(source.0.load(Ordering::Relaxed) == number + 1);
    }
}
