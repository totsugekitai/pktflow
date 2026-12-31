//! OTG "Pattern" semantics for packet header fields: a field can be a
//! fixed value, an explicit list, or a bounded counter/random walk over
//! a fixed-width integer. Every choice is materialized once into a
//! finite, cyclic sequence of concrete values ([`Resolved`]) so the hot
//! Tx path only ever indexes a precomputed array.

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, bail, ensure};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    daemon::otg::bounded::{KeptJson, in_field},
    proto::{ether::MacAddr, vlan::VlanId},
};

/// A fixed-width field value that can be stepped and randomized modulo
/// its own bit width (48 for MAC, 32 for IPv4, 128 for IPv6, ...).
pub trait PatternStep: Copy {
    const BITS: u32;
    fn to_u128(self) -> u128;
    fn from_u128(v: u128) -> Self;
}

fn mask(bits: u32) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

impl PatternStep for MacAddr {
    const BITS: u32 = 48;

    fn to_u128(self) -> u128 {
        let mut buf = [0u8; 16];
        buf[10..16].copy_from_slice(&self.octets());
        u128::from_be_bytes(buf)
    }

    fn from_u128(v: u128) -> Self {
        let bytes = v.to_be_bytes();
        MacAddr::new(bytes[10..16].try_into().unwrap())
    }
}

impl PatternStep for Ipv4Addr {
    const BITS: u32 = 32;

    fn to_u128(self) -> u128 {
        u32::from(self) as u128
    }

    fn from_u128(v: u128) -> Self {
        Ipv4Addr::from((v & mask(Self::BITS)) as u32)
    }
}

impl PatternStep for Ipv6Addr {
    const BITS: u32 = 128;

    fn to_u128(self) -> u128 {
        u128::from(self)
    }

    fn from_u128(v: u128) -> Self {
        Ipv6Addr::from(v)
    }
}

impl PatternStep for u8 {
    const BITS: u32 = 8;

    fn to_u128(self) -> u128 {
        self as u128
    }

    fn from_u128(v: u128) -> Self {
        (v & mask(Self::BITS)) as u8
    }
}

impl PatternStep for u16 {
    const BITS: u32 = 16;

    fn to_u128(self) -> u128 {
        self as u128
    }

    fn from_u128(v: u128) -> Self {
        (v & mask(Self::BITS)) as u16
    }
}

impl PatternStep for VlanId {
    const BITS: u32 = VlanId::BITS;

    fn to_u128(self) -> u128 {
        u128::from(self.value())
    }

    fn from_u128(v: u128) -> Self {
        VlanId::from_low_bits(u16::from_u128(v))
    }
}

/// Longest supported cycle of values: of one field, and of all fields of
/// a flow combined. Bounds the size and build time of the frame table.
pub const MAX_PATTERN_PERIOD: u64 = 65536;

/// The `count` of a counting pattern, in `1..=MAX_PATTERN_PERIOD`.
#[derive(Debug, Clone, Copy)]
pub struct PatternCount(u32);

impl TryFrom<u32> for PatternCount {
    type Error = anyhow::Error;

    fn try_from(count: u32) -> Result<Self> {
        ensure!(
            (1..=MAX_PATTERN_PERIOD).contains(&u64::from(count)),
            "pattern count ({count}) must be between 1 and {MAX_PATTERN_PERIOD}"
        );
        Ok(Self(count))
    }
}

/// One OTG `Pattern.*` choice for a header field of type `T`. `auto` is
/// intentionally absent: it only makes sense for `Flow.Router` (device)
/// endpoints, which pktflow does not support (flows only use
/// `Flow.Port` endpoints).
#[derive(Debug, Clone)]
pub enum Pattern<T> {
    Value(T),
    Values(Vec<T>),
    Increment {
        start: T,
        step: T,
        count: PatternCount,
    },
    Decrement {
        start: T,
        step: T,
        count: PatternCount,
    },
    Random {
        min: T,
        max: T,
        seed: u32,
        count: PatternCount,
    },
}

/// A materialized, finite cycle of values for one header field.
#[derive(Debug, Clone)]
pub struct Resolved<T> {
    values: Vec<T>,
}

impl<T: Copy> Resolved<T> {
    /// Length of the repeating cycle.
    #[cfg(test)]
    pub fn period(&self) -> usize {
        self.values.len()
    }

    /// The value at cycle position `i`, wrapping around `period()`.
    pub fn at(&self, i: usize) -> T {
        self.values[i % self.values.len()]
    }
}

impl<T: PatternStep> Pattern<T> {
    /// Length of the cycle [`Self::resolve`] returns, without building it.
    pub fn period(&self) -> u64 {
        match self {
            Pattern::Value(_) => 1,
            Pattern::Values(vs) => vs.len() as u64,
            Pattern::Increment { count, .. }
            | Pattern::Decrement { count, .. }
            | Pattern::Random { count, .. } => u64::from(count.0),
        }
    }

    pub fn resolve(&self) -> Result<Resolved<T>> {
        let values = match self {
            Pattern::Value(v) => vec![*v],
            Pattern::Values(vs) => {
                ensure!(!vs.is_empty(), "pattern \"values\" must not be empty");
                vs.clone()
            }
            Pattern::Increment { start, step, count } => {
                let m = mask(T::BITS);
                let base = start.to_u128() & m;
                let delta = step.to_u128() & m;
                (0..count.0)
                    .map(|i| T::from_u128(base.wrapping_add(delta.wrapping_mul(i as u128)) & m))
                    .collect()
            }
            Pattern::Decrement { start, step, count } => {
                let m = mask(T::BITS);
                let base = start.to_u128() & m;
                let delta = step.to_u128() & m;
                (0..count.0)
                    .map(|i| T::from_u128(base.wrapping_sub(delta.wrapping_mul(i as u128)) & m))
                    .collect()
            }
            Pattern::Random {
                min,
                max,
                seed,
                count,
            } => {
                let lo = min.to_u128();
                let hi = max.to_u128();
                ensure!(lo <= hi, "pattern random \"min\" must not exceed \"max\"");
                // A seed of 0 asks for a non-deterministic sequence; any
                // other value must reproduce the same sequence every time.
                if *seed == 0 {
                    let mut rng = rand::rng();
                    (0..count.0)
                        .map(|_| T::from_u128(rng.random_range(lo..=hi)))
                        .collect()
                } else {
                    let mut rng = StdRng::seed_from_u64(*seed as u64);
                    (0..count.0)
                        .map(|_| T::from_u128(rng.random_range(lo..=hi)))
                        .collect()
                }
            }
        };
        Ok(Resolved { values })
    }
}

/// Wire representation of an OTG `Pattern.*` object: a `choice` tag plus
/// one optional field per choice, exactly mirroring the JSON shape.
/// `S` is the wire scalar type (`String` for mac/ipv4/ipv6, `u8`/`u16`
/// for plain integer fields).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawPattern<S> {
    #[serde(default = "default_choice_value")]
    pub choice: String,
    pub value: Option<S>,
    pub values: Option<Vec<S>>,
    pub increment: Option<RawCounter<S>>,
    pub decrement: Option<RawCounter<S>>,
    pub random: Option<RawRandom<S>>,
    /// Kept for `GET /config`; metrics per tag are not implemented.
    #[serde(
        default,
        deserialize_with = "tag_list",
        skip_serializing_if = "Option::is_none"
    )]
    pub metric_tags: Option<KeptJson>,
}

/// Reads the `metric_tags` list, kept as a whole. `None` for `null` and for an
/// empty list.
fn tag_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<KeptJson>, D::Error> {
    let read = Option::<KeptJson>::deserialize(deserializer);
    let Some(tags) = read.map_err(in_field("metric_tags"))? else {
        return Ok(None);
    };
    match tags.value() {
        serde_json::Value::Array(list) => Ok((!list.is_empty()).then_some(tags)),
        _ => Err(serde::de::Error::custom("\"metric_tags\" must be an array")),
    }
}

fn default_choice_value() -> String {
    "value".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawCounter<S> {
    pub start: S,
    pub step: S,
    #[serde(default = "one_u32")]
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawRandom<S> {
    pub min: S,
    pub max: S,
    #[serde(default)]
    pub seed: u32,
    #[serde(default = "one_u32")]
    pub count: u32,
}

fn one_u32() -> u32 {
    1
}

/// Converts a wire-shaped [`RawPattern`] into a [`Pattern`], applying
/// `convert` to every scalar (parses a MAC/IPv4/IPv6 string, or is the
/// identity for fields whose wire type already is `T`). `allow_random`
/// is `false` for MAC fields, which the OTG spec does not define a
/// `random` choice for.
pub fn from_raw<S, T>(
    raw: RawPattern<S>,
    convert: impl Fn(S) -> Result<T>,
    allow_random: bool,
) -> Result<Pattern<T>>
where
    T: PatternStep,
{
    Ok(match raw.choice.as_str() {
        "value" => Pattern::Value(convert(
            raw.value
                .context("pattern choice \"value\" requires a \"value\" field")?,
        )?),
        "values" => {
            let values = raw
                .values
                .context("pattern choice \"values\" requires a \"values\" field")?;
            ensure!(!values.is_empty(), "pattern \"values\" must not be empty");
            ensure!(
                values.len() as u64 <= MAX_PATTERN_PERIOD,
                "pattern \"values\" has {} entries, more than the limit of {MAX_PATTERN_PERIOD}",
                values.len()
            );
            Pattern::Values(
                values
                    .into_iter()
                    .map(convert)
                    .collect::<Result<Vec<_>>>()?,
            )
        }
        "increment" => {
            let c = raw
                .increment
                .context("pattern choice \"increment\" requires an \"increment\" field")?;
            Pattern::Increment {
                start: convert(c.start)?,
                step: convert(c.step)?,
                count: c.count.try_into().context("pattern choice \"increment\"")?,
            }
        }
        "decrement" => {
            let c = raw
                .decrement
                .context("pattern choice \"decrement\" requires a \"decrement\" field")?;
            Pattern::Decrement {
                start: convert(c.start)?,
                step: convert(c.step)?,
                count: c.count.try_into().context("pattern choice \"decrement\"")?,
            }
        }
        "random" => {
            ensure!(
                allow_random,
                "pattern choice \"random\" is not supported for this field"
            );
            let r = raw
                .random
                .context("pattern choice \"random\" requires a \"random\" field")?;
            Pattern::Random {
                min: convert(r.min)?,
                max: convert(r.max)?,
                seed: r.seed,
                count: r.count.try_into().context("pattern choice \"random\"")?,
            }
        }
        "auto" => bail!(
            "pattern choice \"auto\" is not supported (flows only use Flow.Port endpoints, not Flow.Router devices)"
        ),
        other => bail!("unsupported pattern choice {other:?}"),
    })
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// Least common multiple of two positive periods; `None` on overflow.
pub fn lcm(a: u64, b: u64) -> Option<u64> {
    (a / gcd(a, b)).checked_mul(b)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn count(n: u32) -> PatternCount {
        n.try_into().unwrap()
    }

    #[test]
    fn value_pattern_has_period_one() {
        let p = Pattern::Value(7u16).resolve().unwrap();
        assert_eq!(p.period(), 1);
        assert_eq!(p.at(0), 7);
        assert_eq!(p.at(5), 7);
    }

    #[test]
    fn values_pattern_cycles_through_the_list() {
        let p = Pattern::Values(vec![1u8, 2, 3]).resolve().unwrap();
        assert_eq!(p.period(), 3);
        assert_eq!((0..5).map(|i| p.at(i)).collect::<Vec<_>>(), [1, 2, 3, 1, 2]);
    }

    #[test]
    fn period_is_known_without_resolving() {
        let patterns = [
            Pattern::Value(7u8),
            Pattern::Values(vec![1, 2, 3]),
            Pattern::Increment {
                start: 0,
                step: 1,
                count: count(4),
            },
            Pattern::Decrement {
                start: 0,
                step: 1,
                count: count(5),
            },
            Pattern::Random {
                min: 0,
                max: 1,
                seed: 1,
                count: count(6),
            },
        ];
        for (pattern, expected) in patterns.iter().zip([1, 3, 4, 5, 6]) {
            assert_eq!(pattern.period(), expected, "{pattern:?}");
            assert_eq!(pattern.resolve().unwrap().period() as u64, expected);
        }
    }

    #[test]
    fn increment_wraps_at_the_field_width() {
        let p = Pattern::Increment {
            start: 254u8,
            step: 1,
            count: count(4),
        }
        .resolve()
        .unwrap();
        assert_eq!(
            (0..4).map(|i| p.at(i)).collect::<Vec<_>>(),
            [254, 255, 0, 1]
        );
    }

    #[test]
    fn decrement_wraps_at_the_field_width() {
        let p = Pattern::Decrement {
            start: 1u8,
            step: 1,
            count: count(3),
        }
        .resolve()
        .unwrap();
        assert_eq!((0..3).map(|i| p.at(i)).collect::<Vec<_>>(), [1, 0, 255]);
    }

    #[test]
    fn increment_on_ipv4_matches_dotted_decimal_expectation() {
        let p = Pattern::Increment {
            start: Ipv4Addr::new(10, 0, 0, 1),
            step: Ipv4Addr::new(0, 0, 0, 1),
            count: count(3),
        }
        .resolve()
        .unwrap();
        assert_eq!(p.at(0), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(p.at(1), Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(p.at(2), Ipv4Addr::new(10, 0, 0, 3));
    }

    #[test]
    fn random_is_deterministic_for_a_nonzero_seed() {
        let pattern = Pattern::Random {
            min: 0u16,
            max: 1000,
            seed: 42,
            count: count(5),
        };
        let a = pattern.resolve().unwrap();
        let b = pattern.resolve().unwrap();
        assert_eq!(
            (0..5).map(|i| a.at(i)).collect::<Vec<_>>(),
            (0..5).map(|i| b.at(i)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn random_rejects_min_greater_than_max() {
        let err = Pattern::Random {
            min: 10u8,
            max: 5,
            seed: 1,
            count: count(1),
        }
        .resolve()
        .unwrap_err();
        assert!(err.to_string().contains("min"));
    }

    #[test]
    fn lcm_combines_independent_periods() {
        assert_eq!(lcm(4, 3), Some(12));
        assert_eq!(lcm(1, 5), Some(5));
        assert_eq!(lcm(6, 4), Some(12));
    }

    /// Parses a counting pattern as a client sends it.
    fn parse_counter(choice: &str, count: u32) -> Result<Pattern<u8>> {
        let body = match choice {
            "random" => json!({"min": 0, "max": 1, "count": count}),
            _ => json!({"start": 0, "step": 1, "count": count}),
        };
        let raw = serde_json::from_value(json!({"choice": choice, choice: body})).unwrap();
        from_raw(raw, |v: u8| Ok(v), true)
    }

    #[test]
    fn parsing_limits_the_count_of_a_pattern() {
        for choice in ["increment", "decrement", "random"] {
            for count in [1, 65536] {
                parse_counter(choice, count).unwrap();
            }
            for count in [0, 65537, u32::MAX] {
                let msg = format!("{:#}", parse_counter(choice, count).unwrap_err());
                assert!(msg.contains(choice), "{msg}");
                assert!(msg.contains(&format!("count ({count})")), "{msg}");
                assert!(msg.contains("65536"), "{msg}");
            }
        }
    }

    #[test]
    fn parsing_limits_the_length_of_values() {
        let parse = |len: usize| {
            let raw = serde_json::from_value(json!({"choice": "values", "values": vec![0; len]}));
            from_raw(raw.unwrap(), |v: u8| Ok(v), true)
        };
        parse(65536).unwrap();
        let msg = parse(65537).unwrap_err().to_string();
        assert!(msg.contains("values"), "{msg}");
        assert!(msg.contains("65537"), "{msg}");
        assert!(msg.contains("65536"), "{msg}");
    }

    fn raw(json: &str) -> serde_json::Result<RawPattern<u8>> {
        serde_json::from_str(json)
    }

    #[test]
    fn metric_tags_are_returned_as_they_were_sent() {
        let sent = r#"{"metric_tags":[{"name":"t","length":8},null,1,"a"]}"#;
        let returned = serde_json::to_value(raw(sent).unwrap()).unwrap();
        let sent: serde_json::Value = serde_json::from_str(sent).unwrap();
        assert_eq!(returned["metric_tags"], sent["metric_tags"]);
    }

    #[test]
    fn no_metric_tags_are_the_same_however_they_are_written() {
        let absent = raw("{}").unwrap();
        for sent in [
            r#"{"metric_tags":null}"#,
            r#"{"metric_tags":[]}"#,
            r#"{"metric_tags":[ ]}"#,
        ] {
            let pattern = raw(sent).unwrap();
            assert_eq!(pattern, absent, "{sent}");
            let returned = serde_json::to_value(pattern).unwrap();
            assert_eq!(returned.get("metric_tags"), None, "{sent}");
        }
    }

    #[test]
    fn metric_tags_that_are_not_a_list_are_refused() {
        for tags in ["{}", "1", "true", r#""[]""#] {
            let sent = format!(r#"{{"metric_tags":{tags}}}"#);
            assert!(raw(&sent).is_err(), "{sent}");
        }
    }

    #[test]
    fn metric_tags_of_more_than_16_kib_are_refused() {
        let tags = format!("[\"{}\"]", "a".repeat(16 * 1024));
        let err = raw(&format!(r#"{{"metric_tags":{tags}}}"#)).unwrap_err();
        assert!(err.to_string().contains("limit of 16384"), "{err}");
    }
}
