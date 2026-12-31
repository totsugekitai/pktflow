//! Matching of received frames against tests of their header fields.

use std::ops::Range;

use anyhow::{Result, ensure};

use crate::proto::{
    ether::{EtherHdr, EtherType},
    ipv4::Ipv4Hdr,
    ipv6::Ipv6Hdr,
    vlan::VlanTag,
};

/// Longest field a [`FieldTest`] compares, in bits.
pub const MAX_FIELD_BITS: u32 = u128::BITS;

/// A comparison of some bits of a frame with a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldTest {
    /// In bits from the start of the header. Bit 0 is the most significant
    /// bit of the first byte.
    offset: u32,
    /// Length of the field in bits.
    bits: u32,
    value: u128,
    mask: u128,
    negate: bool,
}

impl FieldTest {
    /// A test of the `bits` bits at `offset`, of which those of `mask` are
    /// compared with `value`. A mask of 0 compares all of them.
    pub fn new(offset: u32, bits: u32, value: u128, mask: u128, negate: bool) -> Result<Self> {
        ensure!(
            (1..=MAX_FIELD_BITS).contains(&bits),
            "a field of {bits} bits is not 1 to {MAX_FIELD_BITS} bits long"
        );
        let all = u128::MAX >> (MAX_FIELD_BITS - bits);
        for (name, number) in [("value", value), ("mask", mask)] {
            ensure!(
                number <= all,
                "{name} {number:#x} does not fit into {bits} bits"
            );
        }
        let mask = if mask == 0 { all } else { mask };
        Ok(Self {
            offset,
            bits,
            value,
            mask,
            negate,
        })
    }
}

/// A header that a [`Step`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    Ethernet,
    Vlan,
    Ipv4,
    Ipv6,
}

/// One condition of a [`FrameFilter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The header is in the frame, and all the tests on it hold.
    Header(Header, Vec<FieldTest>),
    /// A test whose offset counts from the end of the preceding step: of its
    /// header, or of the field of a custom step. From the start of the frame
    /// if it is the first step.
    Custom(FieldTest),
}

/// Selects frames: a frame matches if every step does. The default has no
/// step and matches every frame.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameFilter {
    steps: Vec<Step>,
}

impl FrameFilter {
    pub fn new(steps: Vec<Step>) -> Self {
        Self { steps }
    }

    /// Whether `frame`, which starts with the Ethernet header and has no FCS,
    /// matches.
    pub fn matches(&self, frame: &[u8]) -> bool {
        let layout = Layout::of(frame);
        // Where a custom step counts from, in bits.
        let mut position = 0;
        let mut vlan_steps = 0;
        self.steps.iter().all(|step| match step {
            Step::Header(header, tests) => {
                let nth = vlan_steps;
                vlan_steps += usize::from(*header == Header::Vlan);
                let found = layout
                    .as_ref()
                    .and_then(|layout| layout.find(*header, nth, frame));
                found.is_some_and(|found| {
                    position = found.end * 8;
                    tests.iter().all(|test| test.holds(frame, found.start * 8))
                })
            }
            Step::Custom(test) => {
                let holds = test.holds(frame, position);
                // Within the frame if the test holds; otherwise no further step
                // is looked at.
                position = position.saturating_add(test.end());
                holds
            }
        })
    }
}

/// Where the headers of a frame are.
pub(super) struct Layout {
    /// Number of whole VLAN tags.
    tags: usize,
    /// The EtherType after the last whole tag.
    ether_type: u16,
}

impl Layout {
    /// `None` if `frame` has no whole Ethernet header.
    pub(super) fn of(frame: &[u8]) -> Option<Self> {
        let header = frame.get(..EtherHdr::LEN)?;
        let mut ether_type = u16::from_be_bytes([header[12], header[13]]);
        let mut tags = 0;
        while ether_type == EtherType::VLAN.value() || ether_type == EtherType::SERVICE_VLAN.value()
        {
            let Some(tag) = frame[Self::tag_start(tags)..].get(..VlanTag::LEN) else {
                break;
            };
            ether_type = u16::from_be_bytes([tag[2], tag[3]]);
            tags += 1;
        }
        Some(Self { tags, ether_type })
    }

    /// The EtherType after the last whole tag, and where the header it names
    /// starts.
    pub(super) fn l3(&self) -> (u16, usize) {
        // The header after the last tag starts where a further tag would.
        (self.ether_type, Self::tag_start(self.tags))
    }

    /// Where the tag `nth`, counted from 0, starts: after its TPID.
    fn tag_start(nth: usize) -> usize {
        EtherHdr::LEN + nth * VlanTag::LEN
    }

    /// The bytes of `header`, if it is in `frame`. `nth` says which VLAN tag,
    /// counted from 0.
    fn find(&self, header: Header, nth: usize, frame: &[u8]) -> Option<Range<usize>> {
        let (_, start) = self.l3();
        let has = |ether_type: EtherType, len| {
            self.ether_type == ether_type.value() && frame.len() >= start + len
        };
        match header {
            Header::Ethernet => Some(0..EtherHdr::LEN),
            Header::Vlan => {
                (nth < self.tags).then(|| Self::tag_start(nth)..Self::tag_start(nth) + VlanTag::LEN)
            }
            Header::Ipv4 => has(EtherType::IPV4, Ipv4Hdr::LEN).then(|| {
                let ihl = usize::from(frame[start] & 0x0f);
                start..start + (ihl * 4).max(Ipv4Hdr::LEN)
            }),
            Header::Ipv6 => has(EtherType::IPV6, Ipv6Hdr::LEN).then(|| start..start + Ipv6Hdr::LEN),
        }
    }
}

impl FieldTest {
    /// Bits from where the offset counts to the end of the field.
    fn end(&self) -> usize {
        (self.offset as usize).saturating_add(self.bits as usize)
    }

    /// Whether the test holds with its offset counted from bit `from` of the
    /// frame. False if the frame ends before the field does, also with
    /// `negate`.
    fn holds(&self, frame: &[u8], from: usize) -> bool {
        read_bits(
            frame,
            from.saturating_add(self.offset as usize),
            self.bits as usize,
        )
        .is_some_and(|field| (field & self.mask == self.value & self.mask) != self.negate)
    }
}

/// The `len` bits (at most 128) from bit `start` of `bytes`, right-aligned, if
/// `bytes` holds all of them.
fn read_bits(bytes: &[u8], start: usize, len: usize) -> Option<u128> {
    let end = start
        .checked_add(len)
        .filter(|&end| end <= bytes.len() * 8)?;
    let mut field = 0;
    let mut bit = start;
    while bit < end {
        // The part of one byte that belongs to the field.
        let skipped = bit % 8;
        let taken = (8 - skipped).min(end - bit);
        let part = (bytes[bit / 8] >> (8 - skipped - taken)) & (u8::MAX >> (8 - taken));
        field = field << taken | u128::from(part);
        bit += taken;
    }
    Some(field)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_test_is_validated_and_a_zero_mask_compares_all_bits() {
        for (bits, value, mask) in [(0, 0, 0), (129, 0, 0), (8, 0x100, 0), (8, 0, 0x100)] {
            assert!(
                FieldTest::new(0, bits, value, mask, false).is_err(),
                "{bits} bits, value {value:#x}, mask {mask:#x}"
            );
        }
        for (bits, mask, expected) in [
            (1, 0, 1),
            (8, 0, 0xff),
            (8, 0x0f, 0x0f),
            (128, 0, u128::MAX),
        ] {
            let test = FieldTest::new(0, bits, 1, mask, false).unwrap();
            assert_eq!(test.mask, expected, "{bits} bits, mask {mask:#x}");
        }
        FieldTest::new(u32::MAX, 128, u128::MAX, u128::MAX, true).unwrap();
    }

    /// A test of a whole field with `value`.
    fn equals(offset: u32, bits: u32, value: u128) -> FieldTest {
        FieldTest::new(offset, bits, value, 0, false).unwrap()
    }

    fn filter(steps: impl IntoIterator<Item = Step>) -> FrameFilter {
        FrameFilter::new(steps.into_iter().collect())
    }

    fn ethernet(tests: impl IntoIterator<Item = FieldTest>) -> Step {
        Step::Header(Header::Ethernet, tests.into_iter().collect())
    }

    /// An Ethernet header and `payload`.
    fn frame(ether_type: u16, payload: &[u8]) -> Vec<u8> {
        let dst = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let src = [0x02, 0x66, 0x77, 0x88, 0x99, 0xaa];
        [&dst[..], &src, &ether_type.to_be_bytes(), payload].concat()
    }

    #[test]
    fn an_empty_filter_matches_every_frame() {
        for frame in [vec![], vec![0xff], frame(0x0800, &[0; 46])] {
            assert!(FrameFilter::default().matches(&frame), "{frame:02x?}");
        }
    }

    #[test]
    fn all_steps_have_to_match() {
        let frame = frame(0x1234, &[]);
        let dst = equals(0, 48, 0x0211_2233_4455);
        let ether_type = equals(96, 16, 0x1234);
        let other = equals(96, 16, 0x1235);
        let both = filter([ethernet([dst.clone()]), ethernet([ether_type.clone()])]);
        assert!(both.matches(&frame));
        for failing in [
            filter([ethernet([other.clone()]), ethernet([dst.clone()])]),
            filter([ethernet([dst.clone()]), ethernet([other.clone()])]),
            filter([ethernet([dst, other])]),
        ] {
            assert!(!failing.matches(&frame), "{failing:?}");
        }
    }

    #[test]
    fn a_field_test_compares_exactly_the_bits_of_its_field() {
        // As a custom field, the offset is from the start of the frame.
        let frame: Vec<u8> = (1..=20).map(|i: u8| i.wrapping_mul(0x37)).collect();
        // 0x37 0x6e 0xa5 0xdc 0x13 ...
        let long = u128::from_be_bytes(frame[1..17].try_into().unwrap());
        for (offset, bits, value) in [
            // Byte-aligned.
            (8, 16, 0x6ea5),
            // Inside one byte: 0x6e is 0110_1110.
            (9, 3, 0b110),
            (15, 1, 0),
            // Across bytes: 0x6e 0xa5 0xdc from the 5th bit of 0x6e.
            (12, 16, 0xea5d),
            (6, 4, 0b1101),
            (8, 128, long),
            // 128 bits that start within a byte.
            (
                4,
                128,
                u128::from_be_bytes(frame[0..16].try_into().unwrap()) << 4
                    | u128::from(frame[16] >> 4),
            ),
        ] {
            let test = |value, negate| {
                let test = FieldTest::new(offset, bits, value, 0, negate).unwrap();
                filter([ethernet([test])]).matches(&frame)
            };
            let what = format!("{bits} bits at {offset}");
            assert!(test(value, false), "{what}");
            assert!(!test(value, true), "{what}");
            // Neither the last bit of the field nor the first is ignored.
            for other in [value ^ 1, value ^ 1 << (bits - 1)] {
                assert!(!test(other, false), "{what}: {other:#x}");
                assert!(test(other, true), "{what}: {other:#x}");
            }
        }
    }

    #[test]
    fn masked_bits_are_ignored() {
        let frame = frame(0x1234, &[]);
        for (value, mask, equal) in [
            (0x12ff, 0xff00, true),
            (0xff34, 0x00ff, true),
            (0xff3f, 0x00f0, true),
            (0x1244, 0x00f0, false),
        ] {
            for negate in [false, true] {
                let test = FieldTest::new(96, 16, value, mask, negate).unwrap();
                assert_eq!(
                    filter([ethernet([test])]).matches(&frame),
                    equal != negate,
                    "{value:#x}/{mask:#x}, negate {negate}"
                );
            }
        }
    }

    #[test]
    fn a_field_beyond_the_end_of_the_frame_does_not_match_also_with_negate() {
        let frame = frame(0x1234, &[]);
        // Partly and wholly beyond the end, and as far as an offset can point.
        for (offset, bits) in [(105, 8), (112, 1), (0, 128), (u32::MAX, 128)] {
            for negate in [false, true] {
                let test = FieldTest::new(offset, bits, 0, 0, negate).unwrap();
                assert!(
                    !filter([ethernet([test])]).matches(&frame),
                    "{bits} bits at {offset}, negate {negate}"
                );
            }
        }
    }

    #[test]
    fn a_frame_too_short_for_the_header_of_a_step_does_not_match() {
        let frame = frame(0x1234, &[]);
        assert!(filter([ethernet([])]).matches(&frame));
        for len in 0..frame.len() {
            assert!(!filter([ethernet([])]).matches(&frame[..len]), "{len}");
            for negate in [false, true] {
                let test = FieldTest::new(0, 8, 0x02, 0, negate).unwrap();
                assert!(
                    !filter([ethernet([test])]).matches(&frame[..len]),
                    "{len}, negate {negate}"
                );
            }
        }
    }

    fn header(header: Header, tests: impl IntoIterator<Item = FieldTest>) -> Step {
        Step::Header(header, tests.into_iter().collect())
    }

    /// A frame with a tag of each `(TPID, TCI)` before `ether_type`.
    fn tagged(tags: &[(u16, u16)], ether_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut types_and_tags = Vec::new();
        for &(tpid, tci) in tags {
            types_and_tags.extend(tpid.to_be_bytes());
            types_and_tags.extend(tci.to_be_bytes());
        }
        types_and_tags.extend(ether_type.to_be_bytes());
        types_and_tags.extend(payload);
        let mut frame = frame(0, &[]);
        frame.truncate(12);
        frame.extend(types_and_tags);
        frame
    }

    const TAGS: [&[(u16, u16)]; 4] = [
        &[],
        &[(0x8100, 0x0001)],
        &[(0x88a8, 0x0001)],
        &[(0x88a8, 0x0001), (0x8100, 0x0002)],
    ];

    #[test]
    fn ip_headers_are_found_behind_vlan_tags() {
        for (ip, other, ether_type, len) in [
            (Header::Ipv4, Header::Ipv6, 0x0800, 20),
            (Header::Ipv6, Header::Ipv4, 0x86dd, 40),
        ] {
            // Version and IHL are not checked.
            let mut ip_header = vec![0; len];
            ip_header[len - 1] = 0x99;
            let last = equals((len as u32 - 1) * 8, 8, 0x99);
            for tags in TAGS {
                let found = filter([header(ip, [last.clone()])]);
                let frame = tagged(tags, ether_type, &ip_header);
                assert!(found.matches(&frame), "{ip:?} behind {tags:?}");
                assert!(!filter([header(other, [])]).matches(&frame), "{tags:?}");
                // The fixed header is not whole.
                assert!(
                    !filter([header(ip, [])]).matches(&frame[..frame.len() - 1]),
                    "{ip:?} behind {tags:?}"
                );
                let not_ip = tagged(tags, 0x0806, &ip_header);
                assert!(!filter([header(ip, [])]).matches(&not_ip), "{tags:?}");
            }
        }
    }

    #[test]
    fn the_nth_vlan_step_tests_the_nth_tag() {
        let frame = tagged(&[(0x88a8, 0x0001), (0x8100, 0x0002)], 0x0800, &[0; 20]);
        let vlan = |tci| header(Header::Vlan, [equals(0, 16, tci)]);
        let next_type = |ether_type| header(Header::Vlan, [equals(16, 16, ether_type)]);
        assert!(filter([vlan(1)]).matches(&frame));
        assert!(filter([vlan(1), vlan(2)]).matches(&frame));
        assert!(filter([next_type(0x8100), next_type(0x0800)]).matches(&frame));
        // Whatever stands between the VLAN steps.
        assert!(filter([vlan(1), header(Header::Ipv4, []), vlan(2)]).matches(&frame));
        for failing in [
            filter([vlan(2)]),
            filter([vlan(1), vlan(1)]),
            filter([vlan(1), vlan(2), header(Header::Vlan, [])]),
        ] {
            assert!(!failing.matches(&frame), "{failing:?}");
        }
        // No tag, and a tag that is not whole.
        let untagged = tagged(&[], 0x0800, &[0; 20]);
        assert!(!filter([header(Header::Vlan, [])]).matches(&untagged));
        let tag = tagged(&[(0x8100, 1)], 0x0800, &[]);
        assert!(filter([vlan(1)]).matches(&tag));
        for len in 12..tag.len() {
            assert!(
                !filter([header(Header::Vlan, [])]).matches(&tag[..len]),
                "{len}"
            );
        }
    }

    fn custom(offset: u32, bits: u32, value: u128) -> Step {
        Step::Custom(equals(offset, bits, value))
    }

    #[test]
    fn custom_after_ethernet_counts_from_before_the_vlan_tags() {
        let frame = tagged(&[(0x8100, 0xa123)], 0x0800, &[0xb1; 20]);
        assert!(filter([ethernet([]), custom(0, 16, 0xa123)]).matches(&frame));
    }

    #[test]
    fn a_custom_offset_counts_from_the_end_of_the_preceding_step() {
        // Nothing before it.
        let plain = frame(0x1234, &[0xa1, 0xa2, 0xa3, 0xa4]);
        assert!(filter([custom(96, 16, 0x1234)]).matches(&plain));
        assert!(filter([custom(0, 8, 0x02)]).matches(&plain));
        assert!(filter([custom(0, 8, 0x5a)]).matches(&[0x5a]));

        let after_ethernet = filter([ethernet([]), custom(8, 8, 0xa2)]);
        assert!(after_ethernet.matches(&plain));

        let tags = [(0x88a8, 1), (0x8100, 2)];
        let double = tagged(&tags, 0x1234, &[0xa1, 0xa2]);
        // After the first tag: the TCI of the second. After the second: the
        // payload.
        let vlan = || header(Header::Vlan, []);
        assert!(filter([vlan(), custom(0, 16, 2)]).matches(&double));
        assert!(filter([vlan(), vlan(), custom(0, 16, 0xa1a2)]).matches(&double));

        // IHL 6: one word of options.
        let mut ip = vec![0; 24];
        ip[0] = 0x46;
        ip[20..].copy_from_slice(&[0xb1, 0xb2, 0xb3, 0xb4]);
        ip.extend([0xc1, 0xc2]);
        let ipv4 = tagged(&tags[..1], 0x0800, &ip);
        let after_ipv4 = filter([header(Header::Ipv4, []), custom(0, 16, 0xc1c2)]);
        assert!(after_ipv4.matches(&ipv4));
        // An IHL below 5 counts as 5.
        ip[0] = 0x40;
        let short_ihl = tagged(&[], 0x0800, &ip);
        let after_header = filter([header(Header::Ipv4, []), custom(0, 16, 0xb1b2)]);
        assert!(after_header.matches(&short_ihl));

        // IHL 15, the longest header.
        let mut ip = vec![0; 60];
        ip[0] = 0x4f;
        ip.extend([0xe1, 0xe2]);
        let longest = tagged(&[], 0x0800, &ip);
        let after_longest = filter([header(Header::Ipv4, []), custom(0, 16, 0xe1e2)]);
        assert!(after_longest.matches(&longest));

        let mut ip = vec![0; 40];
        ip.extend([0xd1, 0xd2]);
        let ipv6 = tagged(&[], 0x86dd, &ip);
        let after_ipv6 = filter([header(Header::Ipv6, []), custom(0, 16, 0xd1d2)]);
        assert!(after_ipv6.matches(&ipv6));

        // After another custom step, which ends within a byte.
        let chained = filter([ethernet([]), custom(8, 4, 0xa), custom(0, 8, 0x2a)]);
        assert!(chained.matches(&plain));
        // The position is that of the preceding step, not of the furthest one.
        let back = filter([custom(112, 8, 0xa1), ethernet([]), custom(0, 8, 0xa1)]);
        assert!(back.matches(&plain));
        // Beyond the end.
        assert!(!filter([ethernet([]), custom(u32::MAX, 128, 0)]).matches(&plain));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // 20 bytes hold a 128-bit field that starts within a byte. Such a field
    // spans 17 bytes.
    #[kani::proof]
    #[kani::unwind(19)]
    fn read_bits_gives_the_bits_of_a_field_within_the_frame_and_no_others() {
        let buf: [u8; 20] = kani::any();
        let size: usize = kani::any_where(|size| *size <= buf.len());
        let start: usize = kani::any();
        // As `FieldTest::new` allows.
        let len: usize = kani::any_where(|len| (1..=MAX_FIELD_BITS as usize).contains(len));
        let end = start as u128 + len as u128;
        match read_bits(&buf[..size], start, len) {
            None => assert!(end > size as u128 * 8),
            Some(field) => {
                assert!(end <= size as u128 * 8);
                assert!(len == 128 || field >> len == 0);
                // Any bit, in network order.
                let i: usize = kani::any_where(|i| *i < len);
                let at = start + i;
                let expected = buf[at / 8] >> (7 - at % 8) & 1;
                assert_eq!((field >> (len - 1 - i)) as u8 & 1, expected);
            }
        }
    }

    // Frames of up to 62 bytes: an IPv6 header behind two tags, or up to 12
    // tags.
    #[kani::proof]
    #[kani::unwind(14)]
    fn headers_are_found_where_the_wire_format_has_them() {
        let buf: [u8; 62] = kani::any();
        let len: usize = kani::any_where(|len| *len <= buf.len());
        let frame = &buf[..len];
        let layout = Layout::of(frame);
        if len < 14 {
            assert!(layout.is_none());
            return;
        }
        let type_at = |at: usize| u16::from_be_bytes([frame[at], frame[at + 1]]);
        let whole_tag =
            |k: usize| len >= 18 + 4 * k && matches!(type_at(12 + 4 * k), 0x8100 | 0x88a8);
        // The frame has exactly `tags` whole tags.
        let tags: usize = kani::any_where(|tags| *tags <= 12);
        for k in 0..12 {
            if k < tags {
                kani::assume(whole_tag(k));
            }
        }
        kani::assume(!whole_tag(tags));

        let layout = layout.unwrap();
        let nth: usize = kani::any_where(|nth| *nth <= 32);
        assert_eq!(layout.find(Header::Ethernet, nth, frame), Some(0..14));
        let vlan = (nth < tags).then(|| 14 + 4 * nth..18 + 4 * nth);
        assert_eq!(layout.find(Header::Vlan, nth, frame), vlan);

        let ip = 14 + 4 * tags;
        let ether_type = type_at(12 + 4 * tags);
        let ipv4 = (ether_type == 0x0800 && len >= ip + 20)
            .then(|| ip..ip + (usize::from(frame[ip] & 0x0f) * 4).max(20));
        assert_eq!(layout.find(Header::Ipv4, nth, frame), ipv4);
        let ipv6 = (ether_type == 0x86dd && len >= ip + 40).then(|| ip..ip + 40);
        assert_eq!(layout.find(Header::Ipv6, nth, frame), ipv6);
    }

    /// Any test of 1 to 8 bits, at any offset, that `FieldTest::new` allows.
    fn any_test() -> FieldTest {
        let offset: u32 = kani::any();
        let bits: u32 = kani::any_where(|bits| (1..=8).contains(bits));
        let value: u8 = kani::any();
        let mask: u8 = kani::any();
        let all = u8::MAX >> (8 - bits);
        kani::assume(value <= all && mask <= all);
        FieldTest {
            offset,
            bits,
            value: value.into(),
            mask: (if mask == 0 { all } else { mask }).into(),
            negate: kani::any(),
        }
    }

    /// Whether `test`, counted from bit `from` of `frame`, holds, according to
    /// a 16-bit window of the frame.
    fn holds(frame: &[u8], from: u64, test: &FieldTest) -> bool {
        let at = from + u64::from(test.offset);
        if at + u64::from(test.bits) > frame.len() as u64 * 8 {
            return false;
        }
        let byte = (at / 8) as usize;
        let next = if byte + 1 < frame.len() {
            frame[byte + 1]
        } else {
            0
        };
        let window = u16::from_be_bytes([frame[byte], next]);
        let all = u16::MAX >> (16 - test.bits);
        let field = u128::from((window >> (16 - (at % 8) as u32 - test.bits)) & all);
        (field & test.mask == test.value & test.mask) != test.negate
    }

    // Frames of up to 40 bytes: an IPv4 header behind one tag, or an IPv6
    // header behind none. A custom field of up to 8 bits.
    #[kani::proof]
    #[kani::unwind(8)]
    fn a_custom_offset_counts_from_the_end_of_the_header_of_the_preceding_step() {
        let buf: [u8; 40] = kani::any();
        let len: usize = kani::any_where(|len| *len <= buf.len());
        let frame = &buf[..len];
        let kind: u8 = kani::any_where(|kind| *kind < 4);
        let header = [Header::Ethernet, Header::Vlan, Header::Ipv4, Header::Ipv6][kind as usize];
        let test = any_test();
        let filter = FrameFilter::new(vec![
            Step::Header(header, Vec::new()),
            Step::Custom(test.clone()),
        ]);

        // Where the wire format has the end of the header.
        let type_at = |at: usize| u16::from_be_bytes([frame[at], frame[at + 1]]);
        let end: Option<usize> = if len < 14 {
            None
        } else {
            let mut at = 12;
            while matches!(type_at(at), 0x8100 | 0x88a8) && len >= at + 6 {
                at += 4;
            }
            let ip = at + 2;
            match header {
                Header::Ethernet => Some(14),
                Header::Vlan => (at > 12).then_some(18),
                Header::Ipv4 => (type_at(at) == 0x0800 && len >= ip + 20)
                    .then(|| ip + (usize::from(frame[ip] & 0x0f) * 4).max(20)),
                Header::Ipv6 => (type_at(at) == 0x86dd && len >= ip + 40).then(|| ip + 40),
            }
        };
        let expected = end.is_some_and(|end| holds(frame, end as u64 * 8, &test));
        kani::cover!(expected && header == Header::Ipv4);
        assert_eq!(filter.matches(frame), expected);
    }

    // Frames of up to 17 bytes, which hold no tag. Two custom fields of up to
    // 8 bits.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_custom_offset_counts_from_the_end_of_the_preceding_custom_field() {
        let buf: [u8; 17] = kani::any();
        let len: usize = kani::any_where(|len| *len <= buf.len());
        let frame = &buf[..len];
        let (a, b) = (any_test(), any_test());
        let filter = FrameFilter::new(vec![
            Step::Header(Header::Ethernet, Vec::new()),
            Step::Custom(a.clone()),
            Step::Custom(b.clone()),
        ]);

        let after_ethernet = 14 * 8;
        let after_a = after_ethernet + u64::from(a.offset) + u64::from(a.bits);
        let expected = len >= 14 && holds(frame, after_ethernet, &a) && holds(frame, after_a, &b);
        kani::cover!(expected);
        assert_eq!(filter.matches(frame), expected);
    }
}
