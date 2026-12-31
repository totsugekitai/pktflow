use std::fmt;

use anyhow::{Result, ensure};

use crate::proto::ether::EtherType;

/// 802.1Q VLAN identifier. Holds only values that fit in the VID field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanId(u16);

impl VlanId {
    /// Width of the VID field.
    pub const BITS: u32 = 12;
    /// Number of distinct ids; every id is below it.
    const LIMIT: u16 = 1 << Self::BITS;

    /// Keeps the low [`Self::BITS`] bits of `bits` and drops the rest.
    pub const fn from_low_bits(bits: u16) -> Self {
        Self(bits & (Self::LIMIT - 1))
    }

    pub const fn value(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for VlanId {
    type Error = anyhow::Error;

    fn try_from(vid: u16) -> Result<Self> {
        ensure!(
            vid < Self::LIMIT,
            "VLAN id {vid} must be less than {}",
            Self::LIMIT
        );
        Ok(Self(vid))
    }
}

impl fmt::Display for VlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// VLAN tag body: TCI (PCP/DEI/VID) followed by the inner EtherType. The TPID,
/// 0x8100 (IEEE 802.1Q) or 0x88a8 (802.1ad service tag), is not part of it: the
/// EtherType field before the body carries it. Both have this body format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanTag {
    pub pcp: u8,
    pub dei: bool,
    pub vid: VlanId,
    pub inner_ether_type: EtherType,
}

impl VlanTag {
    /// On-wire length of the tag body in bytes (TCI + inner EtherType).
    pub const LEN: usize = 4;

    pub const fn new(pcp: u8, dei: bool, vid: VlanId, inner_ether_type: EtherType) -> Self {
        assert!(pcp < 8, "PCP must fit in 3 bits");
        Self {
            pcp,
            dei,
            vid,
            inner_ether_type,
        }
    }

    const fn tci(&self) -> u16 {
        ((self.pcp as u16) << 13) | ((self.dei as u16) << 12) | self.vid.value()
    }

    /// Writes the tag body into `buf`, whose length must be exactly `VlanTag::LEN`.
    pub fn write_to(&self, buf: &mut [u8]) {
        assert_eq!(
            buf.len(),
            Self::LEN,
            "buffer length must match VLAN tag length"
        );
        buf[0..2].copy_from_slice(&self.tci().to_be_bytes());
        buf[2..4].copy_from_slice(&self.inner_ether_type.value().to_be_bytes());
    }

    /// Parses a tag body. Returns `None` if `buf` is shorter than the tag.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN {
            return None;
        }
        let tci = u16::from_be_bytes(buf[0..2].try_into().unwrap());
        Some(Self {
            pcp: (tci >> 13) as u8,
            dei: (tci >> 12) & 1 == 1,
            vid: VlanId::from_low_bits(tci),
            inner_ether_type: EtherType(u16::from_be_bytes(buf[2..4].try_into().unwrap())),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vid(v: u16) -> VlanId {
        v.try_into().unwrap()
    }

    #[test]
    fn vlan_id_accepts_4095_and_rejects_4096() {
        assert_eq!(VlanId::try_from(4095).unwrap().value(), 4095);
        for vid in [4096, u16::MAX] {
            let msg = VlanId::try_from(vid).unwrap_err().to_string();
            assert!(msg.contains(&format!("VLAN id {vid}")), "{msg}");
            assert!(msg.contains("4096"), "{msg}");
        }
    }

    #[test]
    fn vlan_tag_len_matches_wire_format() {
        assert_eq!(VlanTag::LEN, 4);
    }

    #[test]
    fn write_to_lays_out_tci_and_inner_type() {
        let tag = VlanTag::new(5, true, vid(100), EtherType::IPV4);
        let mut buf = [0u8; VlanTag::LEN];
        tag.write_to(&mut buf);
        // PCP=5 (101), DEI=1, VID=100 (0x064) => 0xB064
        assert_eq!(buf, [0xB0, 0x64, 0x08, 0x00]);
    }

    #[test]
    fn parse_round_trips() {
        let tag = VlanTag::new(3, false, vid(4094), EtherType::IPV6);
        let mut buf = [0u8; VlanTag::LEN];
        tag.write_to(&mut buf);
        assert_eq!(VlanTag::parse(&buf), Some(tag));
    }

    #[test]
    fn parse_keeps_dei_apart_from_its_neighbouring_bits() {
        for (pcp, dei, id) in [
            (2, true, 0),
            (5, false, 4095),
            (0, true, 0),
            (7, false, 0),
            (0, false, 4095),
            (7, true, 4095),
        ] {
            let tag = VlanTag::new(pcp, dei, vid(id), EtherType::IPV4);
            let mut buf = [0u8; VlanTag::LEN];
            tag.write_to(&mut buf);
            let parsed = VlanTag::parse(&buf).unwrap();
            assert_eq!((parsed.pcp, parsed.dei, parsed.vid), (pcp, dei, vid(id)));
        }
    }

    #[test]
    fn parse_rejects_short_buffer() {
        assert_eq!(VlanTag::parse(&[0u8; VlanTag::LEN - 1]), None);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn parse_accepts_exactly_the_buffers_with_a_whole_tag() {
        let buf: [u8; VlanTag::LEN + 4] = kani::any();
        let len: usize = kani::any_where(|len| *len <= buf.len());
        let parsed = VlanTag::parse(&buf[..len]);
        assert_eq!(parsed.is_some(), len >= VlanTag::LEN);
    }

    #[kani::proof]
    fn parse_inverts_write_to() {
        let tag = VlanTag::new(
            kani::any_where(|pcp| *pcp < 8),
            kani::any(),
            VlanId::from_low_bits(kani::any()),
            EtherType(kani::any()),
        );
        let mut buf = [0u8; VlanTag::LEN];
        tag.write_to(&mut buf);
        assert_eq!(VlanTag::parse(&buf), Some(tag));
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn write_to_inverts_parse() {
        let wire: [u8; VlanTag::LEN] = kani::any();
        let mut buf = [0u8; VlanTag::LEN];
        VlanTag::parse(&wire).unwrap().write_to(&mut buf);
        assert_eq!(buf, wire);
    }
}
