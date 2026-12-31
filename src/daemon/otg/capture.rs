//! OTG capture settings and requests, turned into validated types.

use std::num::NonZeroU64;

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{
    backend::CaptureSettings,
    capture_format::{CaptureFormat, Slice},
    daemon::otg::{
        bounded::KeptJson,
        model::{self, MAX_FILTERS},
    },
    proto::filter::{FieldTest, FrameFilter, Header, MAX_FIELD_BITS, Step},
};

/// The fields of each header that can be tested, as (name, bit offset, bits).
type Fields = &'static [(&'static str, u32, u32)];

const ETHERNET_FIELDS: Fields = &[("dst", 0, 48), ("src", 48, 48), ("ether_type", 96, 16)];
const VLAN_FIELDS: Fields = &[
    ("priority", 0, 3),
    ("cfi", 3, 1),
    ("id", 4, 12),
    ("protocol", 16, 16),
];
const IPV4_FIELDS: Fields = &[
    ("version", 0, 4),
    ("header_length", 4, 4),
    ("priority", 8, 8),
    ("total_length", 16, 16),
    ("identification", 32, 16),
    ("reserved", 48, 1),
    ("dont_fragment", 49, 1),
    ("more_fragments", 50, 1),
    ("fragment_offset", 51, 13),
    ("time_to_live", 64, 8),
    ("protocol", 72, 8),
    ("header_checksum", 80, 16),
    ("src", 96, 32),
    ("dst", 128, 32),
];
const IPV6_FIELDS: Fields = &[
    ("version", 0, 4),
    ("traffic_class", 4, 8),
    ("flow_label", 12, 20),
    ("payload_length", 32, 16),
    ("next_header", 48, 8),
    ("hop_limit", 56, 8),
    ("src", 64, 128),
    ("dst", 192, 128),
];

/// Bits of a custom field that does not say its length.
const DEFAULT_BIT_LENGTH: u32 = 8;

/// One entry of `Capture.filters`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    choice: Option<String>,
    custom: Option<Custom>,
    ethernet: Option<Map<String, Value>>,
    vlan: Option<Map<String, Value>>,
    ipv4: Option<Map<String, Value>>,
    ipv6: Option<Map<String, Value>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Custom {
    // Converted one by one, so that an error can name the setting.
    offset: Option<Value>,
    bit_length: Option<Value>,
    value: Option<String>,
    mask: Option<String>,
    negate: Option<bool>,
}

/// The test of one field of a named header.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldSettings {
    value: Option<String>,
    mask: Option<String>,
    negate: Option<bool>,
}

/// Which packets of a capture are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packets {
    All,
    Slice(Slice),
}

/// A validated `CaptureRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureQuery {
    pub port_name: String,
    pub packets: Packets,
}

impl TryFrom<model::CaptureRequest> for CaptureQuery {
    type Error = anyhow::Error;

    fn try_from(request: model::CaptureRequest) -> Result<Self> {
        let packets = match request.packets {
            Some(packets) => packets_of(packets)?,
            None => Packets::All,
        };
        Ok(Self {
            port_name: request.port_name,
            packets,
        })
    }
}

fn packets_of(packets: model::CaptureRequestPackets) -> Result<Packets> {
    let choice = packets.choice.as_deref().unwrap_or("all");
    match choice {
        "all" => {
            ensure!(
                packets.slice.is_none(),
                "capture request: \"slice\" is set but choice is {choice:?}"
            );
            Ok(Packets::All)
        }
        "slice" => Ok(Packets::Slice(slice_of(packets.slice.unwrap_or_default())?)),
        other => bail!(
            "capture request: packets choice {other:?} is not supported (\"all\" or \"slice\")"
        ),
    }
}

/// The defaults of OTG's `initial` slice.
const DEFAULT_START: u64 = 1;
const DEFAULT_COUNT: u64 = 100;

fn slice_of(slice: model::CaptureRequestSlice) -> Result<Slice> {
    let choice = slice.choice.as_deref().unwrap_or("initial");
    ensure!(
        choice == "initial",
        "capture request: slice choice {choice:?} is not supported (only \"initial\")"
    );
    let initial = slice.initial.unwrap_or_default();
    let number = |name: &str, value: Option<u64>, default| {
        let value = value.unwrap_or(default);
        NonZeroU64::new(value).with_context(|| {
            format!("capture request: {name} {value} is not supported (at least 1)")
        })
    };
    Ok(Slice {
        start: number("start", initial.start, DEFAULT_START)?,
        count: number("count", initial.count, DEFAULT_COUNT)?,
    })
}

impl TryFrom<&model::Capture> for CaptureSettings {
    type Error = anyhow::Error;

    fn try_from(capture: &model::Capture) -> Result<Self> {
        let format = match capture.format.as_str() {
            "pcap" => CaptureFormat::Pcap,
            "pcapng" => CaptureFormat::Pcapng,
            other => bail!(
                "capture {:?}: format {other:?} is not supported (only \"pcap\" and \"pcapng\")",
                capture.name
            ),
        };
        Ok(Self {
            format,
            filter: frame_filter(&capture.name, &capture.filters)?,
        })
    }
}

/// The frames that the `filters` of the capture `capture` select.
pub fn frame_filter(capture: &str, filters: &[KeptJson]) -> Result<FrameFilter> {
    let steps = || {
        // The number given is not stated: reading a longer list keeps only one
        // filter more than this.
        ensure!(
            filters.len() <= MAX_FILTERS,
            "more than {MAX_FILTERS} filters"
        );
        filters
            .iter()
            .enumerate()
            // One tree at a time, which is dropped before the next is parsed.
            .map(|(i, filter)| step(&filter.value()).with_context(|| format!("filter {i}")))
            .collect()
    };
    let steps = steps().with_context(|| format!("capture {capture:?}"))?;
    Ok(FrameFilter::new(steps))
}

fn step(filter: &Value) -> Result<Step> {
    let filter = Filter::deserialize(filter)?;
    let choice = filter.choice.as_deref().unwrap_or("custom");
    let settings_set = [
        ("custom", filter.custom.is_some()),
        ("ethernet", filter.ethernet.is_some()),
        ("vlan", filter.vlan.is_some()),
        ("ipv4", filter.ipv4.is_some()),
        ("ipv6", filter.ipv6.is_some()),
    ];
    let known = settings_set.iter().any(|&(name, _)| name == choice);
    if let Some((other, _)) = settings_set
        .iter()
        .find(|&&(name, set)| known && set && name != choice)
    {
        bail!("{other:?} is set but choice is {choice:?}");
    }
    match choice {
        "custom" => custom_step(filter.custom.unwrap_or_default()),
        "ethernet" => named_step(Header::Ethernet, choice, ETHERNET_FIELDS, filter.ethernet),
        "vlan" => named_step(Header::Vlan, choice, VLAN_FIELDS, filter.vlan),
        "ipv4" => named_step(Header::Ipv4, choice, IPV4_FIELDS, filter.ipv4),
        "ipv6" => named_step(Header::Ipv6, choice, IPV6_FIELDS, filter.ipv6),
        _ => bail!(
            "unknown choice {choice:?} (one of {:?})",
            settings_set.map(|(name, _)| name)
        ),
    }
}

/// The step of a filter on the header `header`, called `choice` in OTG.
fn named_step(
    header: Header,
    choice: &str,
    fields: Fields,
    settings: Option<Map<String, Value>>,
) -> Result<Step> {
    let tests = settings
        .unwrap_or_default()
        .iter()
        .filter_map(|(name, settings)| {
            if choice == "ethernet" && name == "pfc_queue" {
                return (!settings.is_null()).then(|| {
                    Err(anyhow!(
                        "ethernet.pfc_queue is not supported because it is not part of a frame"
                    ))
                });
            }
            let Some(&(_, offset, bits)) = fields.iter().find(|field| field.0 == name) else {
                let known: Vec<&str> = fields.iter().map(|field| field.0).collect();
                return Some(Err(anyhow!(
                    "{choice}: unknown field {name:?} (one of {known:?})"
                )));
            };
            (!settings.is_null()).then(|| {
                FieldSettings::deserialize(settings)
                    .map_err(anyhow::Error::from)
                    .and_then(|s| field_test(offset, bits, s.value, s.mask, s.negate))
                    .with_context(|| format!("{choice}.{name}"))
            })
        })
        .collect::<Result<_>>()?;
    Ok(Step::Header(header, tests))
}

fn custom_step(custom: Custom) -> Result<Step> {
    let number = |name: &str, value: Option<Value>, default| {
        value
            .map_or(Ok(default), u32::deserialize)
            .with_context(|| name.to_string())
    };
    let test = || {
        let offset = number("offset", custom.offset, 0)?;
        let bits = number("bit_length", custom.bit_length, DEFAULT_BIT_LENGTH)?;
        ensure!(
            (1..=MAX_FIELD_BITS).contains(&bits),
            "bit_length {bits} is not supported (1 to {MAX_FIELD_BITS})"
        );
        field_test(offset, bits, custom.value, custom.mask, custom.negate)
    };
    Ok(Step::Custom(test().context("custom")?))
}

/// The test of the `bits` bits (1 to [`MAX_FIELD_BITS`]) at `offset`.
fn field_test(
    offset: u32,
    bits: u32,
    value: Option<String>,
    mask: Option<String>,
    negate: Option<bool>,
) -> Result<FieldTest> {
    let number = |name: &str, hex: Option<String>| hex_field(name, hex.as_deref(), bits);
    FieldTest::new(
        offset,
        bits,
        number("value", value)?,
        number("mask", mask)?,
        negate.unwrap_or(false),
    )
}

/// The number of the hex string `hex`, 0 if there is none, for a field of
/// `bits` bits.
fn hex_field(name: &str, hex: Option<&str>, bits: u32) -> Result<u128> {
    let Some(hex) = hex else {
        return Ok(0);
    };
    let digits = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);
    // `from_str_radix` would also take a sign.
    ensure!(
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "{name} {hex:?} is not a hexadecimal number (digits, with an optional 0x prefix)"
    );
    // Only overflow can make this fail.
    u128::from_str_radix(digits, 16)
        .ok()
        .filter(|number| number.checked_shr(bits).is_none_or(|beyond| beyond == 0))
        .with_context(|| format!("{name} {hex:?} does not fit into {bits} bits"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// An Ethernet header, a VLAN tag, and an IPv4 header with one word of
    /// options.
    const IPV4_FRAME: [u8; 42] = [
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // dst
        0x02, 0x66, 0x77, 0x88, 0x99, 0xaa, // src
        0x81, 0x00, // TPID
        0xb2, 0x34, // priority 5, cfi 1, id 0x234
        0x08, 0x00, // protocol
        0x46, 0xb8, // version 4, IHL 6, priority
        0x01, 0x23, // total length
        0x45, 0x67, // identification
        0xaa, 0xbc, // reserved 1, DF 0, MF 1, fragment offset 0xabc
        0x3f, 0x11, // TTL, protocol
        0xbe, 0xef, // checksum
        0xc0, 0x00, 0x02, 0x01, // src
        0xc6, 0x33, 0x64, 0x02, // dst
        0x00, 0x00, 0x00, 0x00, // options
    ];

    /// An Ethernet header and an IPv6 header.
    const IPV6_FRAME: [u8; 54] = [
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // dst
        0x02, 0x66, 0x77, 0x88, 0x99, 0xaa, // src
        0x86, 0xdd, // EtherType
        0x6a, 0xbc, 0xde, 0xf1, // version 6, traffic class 0xab, flow label
        0x12, 0x34, 0x3a, 0x40, // payload length, next header, hop limit
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, // src
        0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, // dst
    ];

    /// [`super::frame_filter`] of filters given as trees.
    fn frame_filter(capture: &str, filters: &[Value]) -> Result<FrameFilter> {
        let filters: Vec<KeptJson> = filters
            .iter()
            .map(|filter| serde_json::from_value(filter.clone()).unwrap())
            .collect();
        super::frame_filter(capture, &filters)
    }

    fn matches(filter: Value, frame: &[u8]) -> bool {
        frame_filter("c1", std::slice::from_ref(&filter))
            .unwrap_or_else(|e| panic!("{filter}: {e:#}"))
            .matches(frame)
    }

    #[test]
    fn each_header_field_filter_tests_the_bits_of_its_field() {
        let ipv4 = &IPV4_FRAME[..];
        let ipv6 = &IPV6_FRAME[..];
        for (frame, header, field, bits, value) in [
            (ipv4, "ethernet", "dst", 48, "021122334455"),
            (ipv4, "ethernet", "src", 48, "0266778899aa"),
            (ipv4, "ethernet", "ether_type", 16, "8100"),
            (ipv4, "vlan", "priority", 3, "5"),
            (ipv4, "vlan", "cfi", 1, "1"),
            (ipv4, "vlan", "id", 12, "234"),
            (ipv4, "vlan", "protocol", 16, "0800"),
            (ipv4, "ipv4", "version", 4, "4"),
            (ipv4, "ipv4", "header_length", 4, "6"),
            (ipv4, "ipv4", "priority", 8, "b8"),
            (ipv4, "ipv4", "total_length", 16, "0123"),
            (ipv4, "ipv4", "identification", 16, "4567"),
            (ipv4, "ipv4", "reserved", 1, "1"),
            (ipv4, "ipv4", "dont_fragment", 1, "0"),
            (ipv4, "ipv4", "more_fragments", 1, "1"),
            (ipv4, "ipv4", "fragment_offset", 13, "0abc"),
            (ipv4, "ipv4", "time_to_live", 8, "3f"),
            (ipv4, "ipv4", "protocol", 8, "11"),
            (ipv4, "ipv4", "header_checksum", 16, "beef"),
            (ipv4, "ipv4", "src", 32, "c0000201"),
            (ipv4, "ipv4", "dst", 32, "c6336402"),
            (ipv6, "ipv6", "version", 4, "6"),
            (ipv6, "ipv6", "traffic_class", 8, "ab"),
            (ipv6, "ipv6", "flow_label", 20, "cdef1"),
            (ipv6, "ipv6", "payload_length", 16, "1234"),
            (ipv6, "ipv6", "next_header", 8, "3a"),
            (ipv6, "ipv6", "hop_limit", 8, "40"),
            (ipv6, "ipv6", "src", 128, "20010db8000000000000000000000001"),
            (ipv6, "ipv6", "dst", 128, "20010db8ffff00000000000000000002"),
        ] {
            let filter = |test: Value| json!({"choice": header, header: {field: test}});
            let what = format!("{header}.{field}");
            assert!(matches(filter(json!({"value": value})), frame), "{what}");
            assert!(
                !matches(filter(json!({"value": value, "negate": true})), frame),
                "{what}"
            );
            // The field is exactly this wide.
            let all = u128::MAX >> (128 - bits);
            let widest = format!("{all:x}");
            frame_filter("c1", &[filter(json!({"value": widest, "mask": widest}))])
                .unwrap_or_else(|e| panic!("{what}: {e:#}"));
            let too_wide = match all.checked_add(1) {
                Some(number) => format!("{number:x}"),
                None => format!("1{widest}"),
            };
            for key in ["value", "mask"] {
                assert!(
                    frame_filter("c1", &[filter(json!({key: too_wide}))]).is_err(),
                    "{what}: {key} {too_wide}"
                );
            }
        }
    }

    #[test]
    fn a_capture_is_accepted_in_pcap_and_pcapng_and_is_pcap_by_default() {
        let capture = |extra: serde_json::Value| {
            let mut capture = json!({"name": "c1", "port_names": ["p1"]});
            capture
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<model::Capture>(capture).unwrap()
        };
        for (extra, format) in [
            (json!({}), CaptureFormat::Pcap),
            (json!({"format": "pcap"}), CaptureFormat::Pcap),
            (json!({"format": "pcapng"}), CaptureFormat::Pcapng),
        ] {
            let settings = CaptureSettings::try_from(&capture(extra.clone()))
                .unwrap_or_else(|e| panic!("{extra}: {e:#}"));
            assert_eq!(settings.format, format, "{extra}");
        }
        assert_eq!(capture(json!({})).format, "pcap");
        for format in ["PCAP", "erf", ""] {
            let msg = CaptureSettings::try_from(&capture(json!({"format": format})))
                .expect_err(format)
                .to_string();
            assert!(msg.contains("capture \"c1\""), "{msg}");
            assert!(msg.contains(&format!("{format:?}")), "{msg}");
            assert!(msg.contains("\"pcap\" and \"pcapng\""), "{msg}");
        }
    }

    #[test]
    fn one_bit_fields_are_told_apart_from_their_neighbors() {
        let set =
            |header: &str, field: &str| json!({"choice": header, header: {field: {"value": "1"}}});
        // The flags are in byte 6 of the IPv4 header, at byte 24 of the frame.
        let flags = |flags: u8| {
            let mut frame = IPV4_FRAME;
            frame[24] = flags;
            frame[25] = 0;
            frame
        };
        for (field, own) in [
            ("reserved", 0x80),
            ("dont_fragment", 0x40),
            ("more_fragments", 0x20),
        ] {
            for byte in [0x80, 0x40, 0x20] {
                assert_eq!(
                    matches(set("ipv4", field), &flags(byte)),
                    byte == own,
                    "{field}, flags {byte:#x}"
                );
            }
        }
        // The CFI is the fourth bit of the TCI, at byte 14 of the frame.
        for (tci, cfi) in [(0x10, true), (0xe0, false)] {
            let mut frame = IPV4_FRAME;
            frame[14..16].copy_from_slice(&[tci, 0x00]);
            assert_eq!(matches(set("vlan", "cfi"), &frame), cfi, "TCI {tci:#x}00");
        }
    }

    #[test]
    fn missing_filter_settings_take_their_defaults() {
        // Custom, 8 bits at offset 0, value 0.
        for filter in [
            json!({}),
            json!({"choice": "custom"}),
            json!({"choice": null, "custom": null}),
            json!({"custom": {"offset": null, "bit_length": null, "value": null,
                              "mask": null, "negate": null}}),
        ] {
            assert!(matches(filter.clone(), &[0x00, 0xff]), "{filter}");
            assert!(!matches(filter.clone(), &[0x01, 0x00]), "{filter}");
            assert!(!matches(filter.clone(), &[]), "{filter}");
        }
        let custom = |custom: Value| json!({"choice": "custom", "custom": custom});
        assert!(matches(custom(json!({"value": "02"})), &IPV4_FRAME));
        assert!(matches(
            custom(json!({"offset": 112, "bit_length": 4, "value": "b"})),
            &IPV4_FRAME
        ));
        assert!(matches(
            custom(json!({"value": "f2", "mask": "0f"})),
            &IPV4_FRAME
        ));
        assert!(!matches(
            custom(json!({"value": "02", "negate": true})),
            &IPV4_FRAME
        ));

        // A header without field tests only has to be there.
        for (header, present, absent) in [
            ("ethernet", &IPV4_FRAME[..], &IPV4_FRAME[..13]),
            ("vlan", &IPV4_FRAME, &IPV6_FRAME),
            ("ipv4", &IPV4_FRAME, &IPV6_FRAME),
            ("ipv6", &IPV6_FRAME, &IPV4_FRAME),
        ] {
            for filter in [
                json!({"choice": header}),
                json!({"choice": header, header: null}),
                json!({"choice": header, header: {}}),
            ] {
                assert!(matches(filter.clone(), present), "{filter}");
                assert!(!matches(filter.clone(), absent), "{filter}");
            }
        }
        // A field test without a value compares with 0.
        let id = json!({"choice": "vlan", "vlan": {"id": {}, "priority": null}});
        assert!(!matches(id.clone(), &IPV4_FRAME));
        let mut untagged_id = IPV4_FRAME;
        untagged_id[14..16].copy_from_slice(&[0xb0, 0x00]);
        assert!(matches(id, &untagged_id));
    }

    #[test]
    fn hex_is_accepted_with_and_without_prefix_and_in_either_case() {
        for value in ["beef", "BEEF", "0xbeef", "0XBeEf", "0000beef", "0x00BEEF"] {
            for negate in [false, true] {
                let filter = json!({"choice": "ipv4", "ipv4": {"header_checksum":
                    {"value": value, "mask": "0xFfFf", "negate": negate}}});
                assert_eq!(matches(filter, &IPV4_FRAME), !negate, "{value}");
            }
        }
    }

    #[test]
    fn the_filters_of_a_capture_are_applied_in_their_order() {
        let frame = [&IPV4_FRAME[..], &[0x00, 0x00, 0x12, 0x34]].concat();
        let ipv4 = json!({"choice": "ipv4", "ipv4": {}});
        let custom = json!({"choice": "custom",
            "custom": {"offset": 16, "bit_length": 16, "value": "1234"}});
        let matches = |filters: &[Value]| frame_filter("c1", filters).unwrap().matches(&frame);
        // The custom offset counts from the end of the IPv4 header only if that
        // filter comes first.
        assert!(matches(&[ipv4.clone(), custom.clone()]));
        assert!(!matches(&[custom, ipv4]));
    }

    #[test]
    fn all_filters_of_a_capture_have_to_match() {
        let filters = |id: &str| {
            [
                json!({"choice": "vlan", "vlan": {"id": {"value": "234"}}}),
                json!({"choice": "ipv4", "ipv4": {"protocol": {"value": "11"}}}),
                json!({"choice": "vlan", "vlan": {"id": {"value": id}}}),
            ]
        };
        // There is no second tag.
        assert!(
            !frame_filter("c1", &filters("234"))
                .unwrap()
                .matches(&IPV4_FRAME)
        );
        let [vlan, ipv4, _] = filters("234");
        let both = frame_filter("c1", &[vlan, ipv4]).unwrap();
        assert!(both.matches(&IPV4_FRAME));
        assert!(!both.matches(&IPV6_FRAME));
    }

    /// The error of the filters `first` (which is valid) and `filter`.
    fn error(filter: Value) -> String {
        let first = json!({"choice": "ethernet"});
        let result = frame_filter("c1", &[first, filter.clone()]);
        format!("{:#}", result.expect_err(&filter.to_string()))
    }

    #[test]
    fn a_value_that_does_not_fit_its_field_is_reported() {
        let filter = json!({"choice": "ipv4", "ipv4": {"src": {"value": "1ffffffff"}}});
        assert_eq!(
            error(filter),
            "capture \"c1\": filter 1: ipv4.src: value \"1ffffffff\" does not fit into 32 bits"
        );
        let filter = json!({"choice": "vlan", "vlan": {"cfi": {"mask": "0x2"}}});
        assert_eq!(
            error(filter),
            "capture \"c1\": filter 1: vlan.cfi: mask \"0x2\" does not fit into 1 bits"
        );
        // Beyond 128 bits.
        let long = format!("1{}", "0".repeat(32));
        let filter = json!({"choice": "custom", "custom": {"bit_length": 128, "value": long}});
        assert_eq!(
            error(filter),
            format!(
                "capture \"c1\": filter 1: custom: value \"{long}\" does not fit into 128 bits"
            )
        );
    }

    #[test]
    fn a_number_that_is_not_hexadecimal_is_reported() {
        for hex in [
            "", "0x", "0X", "xyz", "+1", "-1", "0a:0b", "1 2", " 1", "0x0x1",
        ] {
            for key in ["value", "mask"] {
                let msg = error(json!({"choice": "ethernet", "ethernet": {"dst": {key: hex}}}));
                let expected = format!(
                    "capture \"c1\": filter 1: ethernet.dst: {key} {hex:?} is not a hexadecimal \
                     number (digits, with an optional 0x prefix)"
                );
                assert_eq!(msg, expected);
                let msg = error(json!({"custom": {key: hex}}));
                assert!(
                    msg.contains(&format!("custom: {key} {hex:?} is not")),
                    "{msg}"
                );
            }
        }
    }

    #[test]
    fn a_bit_length_out_of_range_is_reported() {
        for length in [0, 129] {
            assert_eq!(
                error(json!({"custom": {"bit_length": length}})),
                format!(
                    "capture \"c1\": filter 1: custom: bit_length {length} is not supported \
                     (1 to 128)"
                )
            );
        }
    }

    #[test]
    fn unknown_or_misplaced_filter_settings_are_reported() {
        for (filter, parts) in [
            (
                json!({"choice": "tcp"}),
                &["unknown choice \"tcp\"", "\"ipv6\""][..],
            ),
            (
                json!({"choice": "tcp", "vlan": {}}),
                &["unknown choice \"tcp\""],
            ),
            (json!({"choise": "vlan"}), &["unknown field `choise`"]),
            (
                json!({"custom": {"length": 8}}),
                &["unknown field `length`"],
            ),
            (
                json!({"choice": "ipv4", "ipv4": {"ttl": {}}}),
                &["ipv4: unknown field \"ttl\"", "time_to_live"],
            ),
            (
                json!({"choice": "ipv4", "ipv4": {"ttl": null}}),
                &["ipv4: unknown field \"ttl\""],
            ),
            (
                json!({"choice": "vlan", "vlan": {"id": {"count": 1}}}),
                &["vlan.id: ", "unknown field `count`"],
            ),
            (
                json!({"choice": "vlan", "vlan": {"id": {"value": 5}}}),
                &["vlan.id: ", "`5`", "string"],
            ),
            (
                json!({"choice": "ipv4", "ipv6": {}}),
                &["\"ipv6\" is set but choice is \"ipv4\""],
            ),
            (
                json!({"ethernet": {}}),
                &["\"ethernet\" is set but choice is \"custom\""],
            ),
            (
                json!({"choice": "vlan", "custom": {}}),
                &["\"custom\" is set but choice is \"vlan\""],
            ),
            (
                json!({"choice": "ethernet", "ethernet": {"pfc_queue": {"value": "1"}}}),
                &["ethernet.pfc_queue is not supported", "not part of a frame"],
            ),
            (json!("vlan"), &["invalid type"]),
            (
                json!({"custom": {"offset": -1}}),
                &["custom: offset: ", "`-1`", "u32"],
            ),
            (
                json!({"custom": {"bit_length": "8"}}),
                &["custom: bit_length: ", "\"8\"", "u32"],
            ),
        ] {
            let msg = error(filter.clone());
            assert!(msg.starts_with("capture \"c1\": filter 1: "), "{msg}");
            for part in parts {
                assert!(msg.contains(part), "{filter}: {msg}");
            }
        }
        // Null is as if it were not there.
        let nulls = json!({"choice": "ethernet", "custom": null, "vlan": null, "ipv4": null,
            "ipv6": null, "ethernet": {"pfc_queue": null}});
        assert!(matches(nulls, &IPV4_FRAME));
    }

    #[test]
    fn a_capture_has_at_most_32_filters() {
        let filters = |count| vec![json!({"choice": "ethernet"}); count];
        assert!(
            frame_filter("c1", &filters(32))
                .unwrap()
                .matches(&IPV4_FRAME)
        );
        assert_eq!(
            format!("{:#}", frame_filter("c1", &filters(33)).unwrap_err()),
            "capture \"c1\": more than 32 filters"
        );
    }

    #[test]
    fn a_capture_read_with_too_many_filters_is_refused() {
        for count in [33, 1000] {
            let filters = vec![r#"{"choice":"ethernet"}"#; count].join(",");
            let text = format!(r#"{{"name":"c1","port_names":[],"filters":[{filters}]}}"#);
            let capture: model::Capture = serde_json::from_str(&text).unwrap();
            let Err(err) = CaptureSettings::try_from(&capture) else {
                panic!("accepted {count} filters");
            };
            assert_eq!(format!("{err:#}"), "capture \"c1\": more than 32 filters");
        }
    }

    fn query(packets: Value) -> Result<CaptureQuery> {
        let request = json!({"port_name": "p1", "packets": packets});
        let request: model::CaptureRequest = serde_json::from_value(request).unwrap();
        CaptureQuery::try_from(request)
    }

    fn slice(start: u64, count: u64) -> Packets {
        Packets::Slice(Slice {
            start: start.try_into().unwrap(),
            count: count.try_into().unwrap(),
        })
    }

    #[test]
    fn a_capture_request_asks_for_all_packets_or_a_slice() {
        for (packets, expected) in [
            (json!(null), Packets::All),
            (json!({}), Packets::All),
            (json!({"choice": null}), Packets::All),
            (json!({"choice": "all"}), Packets::All),
            (json!({"choice": "slice"}), slice(1, 100)),
            (json!({"choice": "slice", "slice": null}), slice(1, 100)),
            (json!({"choice": "slice", "slice": {}}), slice(1, 100)),
            (
                json!({"choice": "slice", "slice": {"choice": "initial", "initial": null}}),
                slice(1, 100),
            ),
            (
                json!({"choice": "slice", "slice": {"initial": {"start": null, "count": 7}}}),
                slice(1, 7),
            ),
            (
                json!({"choice": "slice", "slice": {"choice": "initial",
                    "initial": {"start": 5, "count": null}}}),
                slice(5, 100),
            ),
            (
                json!({"choice": "slice", "slice": {"choice": "initial",
                    "initial": {"start": u64::MAX, "count": u64::MAX}}}),
                slice(u64::MAX, u64::MAX),
            ),
        ] {
            let got = query(packets.clone()).unwrap_or_else(|e| panic!("{packets}: {e:#}"));
            assert_eq!(got.port_name, "p1");
            assert_eq!(got.packets, expected, "{packets}");
        }
        let without: model::CaptureRequest =
            serde_json::from_value(json!({"port_name": "p1"})).unwrap();
        let without = CaptureQuery::try_from(without).unwrap();
        assert_eq!(without.packets, Packets::All);
    }

    #[test]
    fn a_slice_without_the_choice_of_it_is_an_error() {
        for (packets, choice) in [
            (json!({"slice": {}}), "all"),
            (json!({"choice": null, "slice": {}}), "all"),
            (
                json!({"choice": "all", "slice": {"initial": {"count": 5}}}),
                "all",
            ),
        ] {
            let msg = format!("{:#}", query(packets.clone()).unwrap_err());
            assert_eq!(
                msg,
                format!("capture request: \"slice\" is set but choice is {choice:?}"),
                "{packets}"
            );
        }
        let null = query(json!({"choice": "all", "slice": null})).unwrap();
        assert_eq!(null.packets, Packets::All);
    }

    #[test]
    fn an_invalid_capture_request_is_an_error() {
        let initial = |initial: Value| json!({"choice": "slice", "slice": {"choice": "initial", "initial": initial}});
        for (packets, part) in [
            (initial(json!({"start": 0})), "start 0"),
            (initial(json!({"count": 0})), "count 0"),
            (json!({"choice": "last"}), "packets choice \"last\""),
            (
                json!({"choice": "slice", "slice": {"choice": "final"}}),
                "slice choice \"final\"",
            ),
        ] {
            let msg = format!("{:#}", query(packets.clone()).unwrap_err());
            assert!(msg.contains(part), "{packets}: {msg}");
        }
    }
}
