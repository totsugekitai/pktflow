//! Wire-shaped types for the subset of the OTG REST API pktflow
//! implements (`artifacts/openapi.yaml` v1.61.0 in
//! open-traffic-generator/models). Every `pub struct`/`pub enum` here
//! mirrors a JSON object of the spec field-for-field, including the
//! `{"choice": "x", "x": {...}}` shape OTG uses for tagged unions
//! (modeled as a `choice: String` plus one `Option<T>` per variant,
//! since only one is ever populated). The capture request takes its
//! `choice`s as `Option`s, whose defaults are in `capture.rs`, and so do the
//! `PATCH` requests, where `patch.rs` requires them.
//!
//! [`Config`] is stored verbatim (it round-trips through `GET /config`
//! unchanged); everything that is actually *executed* is converted,
//! on demand, into the tighter internal types next to the logic that
//! uses them (see `flow.rs`, `control.rs`, `metrics.rs`).

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};

use crate::{
    config::{DEFAULT_RX_DESC, PortConfig, validate_mtu},
    daemon::otg::{
        bounded::{self, KeptJson, in_field},
        pattern::{self, Pattern, RawPattern},
    },
    proto::{ether::MacAddr, vlan::VlanId},
};

// ---------------------------------------------------------------------
// Config (stored verbatim; round-trips through GET /config)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub ports: Vec<Port>,
    #[serde(default)]
    pub captures: Vec<Capture>,
    #[serde(default)]
    pub flows: Vec<Flow>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub layer1: Vec<Layer1>,
}

/// Reads `null` as the default value, which `#[serde(default)]` alone does for
/// an absent field only.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// Layer 1 settings of some ports. Only `mtu` is applied.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Layer1 {
    pub name: String,
    pub port_names: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// The settings pktflow has no field for, kept for `GET /config`.
    #[serde(flatten)]
    pub other: BTreeMap<String, KeptJson>,
}

// By hand, because a derived `flatten` first reads the whole object into a
// tree, which takes many times the memory of its text.
impl<'de> Deserialize<'de> for Layer1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// Reads the value of `field` into `slot`, unless it has one already.
        fn read_once<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
            map: &mut A,
            slot: &mut Option<T>,
            field: &'static str,
        ) -> Result<(), A::Error> {
            if slot.is_some() {
                return Err(de::Error::duplicate_field(field));
            }
            *slot = Some(map.next_value()?);
            Ok(())
        }

        struct Entry;

        impl<'de> Visitor<'de> for Entry {
            type Value = Layer1;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a layer1 object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Layer1, A::Error> {
                let mut name = None;
                let mut port_names = None;
                let mut mtu: Option<Option<u32>> = None;
                let mut other = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => read_once(&mut map, &mut name, "name")?,
                        "port_names" => read_once(&mut map, &mut port_names, "port_names")?,
                        "mtu" => read_once(&mut map, &mut mtu, "mtu")?,
                        // The last of a key given twice counts.
                        _ => {
                            let value = map.next_value().map_err(in_field(&key))?;
                            other.insert(key, value);
                        }
                    }
                }
                Ok(Layer1 {
                    name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                    port_names: port_names.ok_or_else(|| de::Error::missing_field("port_names"))?,
                    mtu: mtu.flatten(),
                    other,
                })
            }
        }

        deserializer.deserialize_map(Entry)
    }
}

impl Config {
    /// What of the config is accepted but ignored, one message each.
    pub fn warnings(&self) -> Vec<String> {
        flow_warnings(&self.flows)
            .chain(self.layer1.iter().filter_map(Layer1::warning))
            .collect()
    }
}

/// What of the `flows` is accepted but ignored, one message each.
pub fn flow_warnings(flows: &[Flow]) -> impl Iterator<Item = String> {
    flows.iter().flat_map(Flow::warnings)
}

/// The OTG default of the `gap` of a duration, in bytes.
const DEFAULT_GAP: u32 = 12;

impl Flow {
    fn warnings(&self) -> Vec<String> {
        let name = &self.name;
        let tags =
            self.packet.iter().any(Header::has_metric_tags).then(|| {
                format!("flow {name:?}: \"metric_tags\" is not implemented and is ignored")
            });
        let ignored = self.duration.iter().flat_map(|duration| {
            let (gap, delay) = duration.gap_and_delay();
            let gap = gap.filter(|&gap| gap != DEFAULT_GAP).map(|_| "gap");
            let delay = delay.filter(|delay| !delay.is_none()).map(|_| "delay");
            gap.into_iter().chain(delay).map(move |field| {
                format!(
                    "flow {name:?}: duration {}.{field} is not implemented and is ignored",
                    duration.choice
                )
            })
        });
        tags.into_iter().chain(ignored).collect()
    }
}

impl Header {
    fn has_metric_tags(&self) -> bool {
        fn tagged<S>(pattern: &Option<Box<RawPattern<S>>>) -> bool {
            pattern.as_ref().is_some_and(|p| p.metric_tags.is_some())
        }
        // No `..` in any of these, so that a field added later is not missed.
        let Self {
            choice: _,
            ethernet,
            vlan,
            ipv4,
            ipv6,
            arp,
        } = self;
        ethernet
            .as_ref()
            .is_some_and(|EthernetHeader { dst, src }| tagged(dst) || tagged(src))
            || vlan.as_ref().is_some_and(|VlanHeader { id }| tagged(id))
            || ipv4.as_ref().is_some_and(
                |Ipv4Header {
                     src,
                     dst,
                     time_to_live,
                     protocol,
                 }| {
                    tagged(src) || tagged(dst) || tagged(time_to_live) || tagged(protocol)
                },
            )
            || ipv6.as_ref().is_some_and(
                |Ipv6Header {
                     src,
                     dst,
                     hop_limit,
                     next_header,
                 }| {
                    tagged(src) || tagged(dst) || tagged(hop_limit) || tagged(next_header)
                },
            )
            || arp.as_ref().is_some_and(
                |ArpHeader {
                     operation,
                     sender_protocol_addr,
                     target_protocol_addr,
                 }| {
                    tagged(operation)
                        || tagged(sender_protocol_addr)
                        || tagged(target_protocol_addr)
                },
            )
    }
}

impl Duration {
    /// `gap` and `delay` of the chosen duration.
    fn gap_and_delay(&self) -> (Option<u32>, Option<&Delay>) {
        match self.choice.as_str() {
            "fixed_packets" => self
                .fixed_packets
                .as_ref()
                .map(|d| (d.gap, d.delay.as_ref())),
            "fixed_seconds" => self
                .fixed_seconds
                .as_ref()
                .map(|d| (d.gap, d.delay.as_ref())),
            "continuous" => self.continuous.as_ref().map(|d| (d.gap, d.delay.as_ref())),
            "burst" => self.burst.as_ref().map(|d| (d.gap, None)),
            _ => None,
        }
        .unwrap_or_default()
    }
}

impl Delay {
    /// Whether this asks for no delay, as the default does.
    fn is_none(&self) -> bool {
        let value = match self.choice.as_str() {
            "bytes" => self.bytes,
            "nanoseconds" => self.nanoseconds,
            "microseconds" => self.microseconds,
            _ => return false,
        };
        value.unwrap_or(0.0) == 0.0
    }
}

impl Layer1 {
    /// Names the settings that are ignored, if any.
    fn warning(&self) -> Option<String> {
        // The keys come from the client, so they are escaped: one with a line
        // break would forge a line of the log.
        let ignored: Vec<String> = self
            .other
            .iter()
            .filter(|(key, value)| {
                let value = value.value();
                // Ports are promiscuous anyway.
                let done = key.as_str() == "promiscuous" && value.as_bool() == Some(true);
                !value.is_null() && !done
            })
            .map(|(key, _)| format!("{key:?}"))
            .collect();
        (!ignored.is_empty()).then(|| {
            format!(
                "layer1 {:?}: not implemented and ignored: {}",
                self.name,
                ignored.join(", ")
            )
        })
    }
}

/// Applies `layer1` to the `ports` it lists. A port may be listed only once.
pub fn apply_layer1(layer1: &[Layer1], ports: &mut HashMap<String, PortConfig>) -> Result<()> {
    let mut names = HashSet::new();
    let mut listed = HashSet::new();
    for entry in layer1 {
        let name = &entry.name;
        ensure!(names.insert(name), "duplicate layer1 name {name:?}");
        let mtu = entry
            .mtu
            .map(validate_mtu)
            .transpose()
            .with_context(|| format!("layer1 {name:?}"))?;
        for port_name in &entry.port_names {
            let port = ports
                .get_mut(port_name)
                .with_context(|| format!("layer1 {name:?}: unknown port {port_name:?}"))?;
            ensure!(
                listed.insert(port_name),
                "layer1 {name:?}: port {port_name:?} is listed more than once in layer1"
            );
            if let Some(mtu) = mtu {
                *port = port.clone().with_mtu(mtu.into())?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub name: String,
    /// Implementation-specific: `"<pci>"` or `"<pci>?rxq=N&txq=N&rxd=N"`.
    pub location: String,
}

impl Port {
    /// Parses and validates [`Port::location`].
    pub fn parsed_location(&self) -> Result<PortConfig> {
        let mut rxq = 1u16;
        let mut txq = 1u16;
        let mut rxd = DEFAULT_RX_DESC;
        let pci = match self.location.split_once('?') {
            None => self.location.as_str(),
            Some((pci, query)) => {
                for kv in query.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = kv.split_once('=').with_context(|| {
                        format!(
                            "invalid location query parameter {kv:?} on port {:?}",
                            self.name
                        )
                    })?;
                    let v: u16 = v.parse().with_context(|| {
                        format!("invalid value {v:?} for {k:?} on port {:?}", self.name)
                    })?;
                    match k {
                        "rxq" => rxq = v,
                        "txq" => txq = v,
                        "rxd" => rxd = v,
                        other => bail!(
                            "unknown location parameter {other:?} on port {:?}",
                            self.name
                        ),
                    }
                }
                pci
            }
        };
        PortConfig::new(pci, rxq, txq, rxd)
            .with_context(|| format!("invalid location on port {:?}", self.name))
    }
}

impl PortConfig {
    /// Canonical [`Port::location`] notation.
    pub fn to_location_string(&self) -> String {
        format!(
            "{}?rxq={}&txq={}&rxd={}",
            self.pci(),
            self.nb_rxq(),
            self.nb_txq(),
            self.nb_rxd()
        )
    }
}

/// The most filters of one capture. Each is evaluated for every received frame.
pub(super) const MAX_FILTERS: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capture {
    pub name: String,
    pub port_names: Vec<String>,
    #[serde(default = "default_format")]
    pub format: String,
    /// At most [`MAX_FILTERS`], which `frame_filter` refuses more than.
    #[serde(default, deserialize_with = "filters")]
    pub filters: Vec<KeptJson>,
}

fn filters<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<KeptJson>, D::Error> {
    bounded::at_most_one_beyond::<_, _, MAX_FILTERS>(deserializer).map_err(in_field("filters"))
}

/// The OTG default.
fn default_format() -> String {
    "pcap".into()
}

/// The most headers of one flow: one ethernet, an optional vlan, and one of
/// ipv4, ipv6 and arp.
pub(super) const MAX_HEADERS: usize = 3;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Flow {
    pub name: String,
    pub tx_rx: TxRx,
    /// At most [`MAX_HEADERS`], which `FlowConfig` refuses more than.
    #[serde(
        default,
        deserialize_with = "bounded::at_most_one_beyond::<_, _, MAX_HEADERS>"
    )]
    pub packet: Vec<Header>,
    // Boxed, like `duration`: a request can list very short flows, so what
    // an absent member takes must be small.
    #[serde(default)]
    pub size: Option<Box<Size>>,
    #[serde(default)]
    pub rate: Option<Rate>,
    #[serde(default)]
    pub duration: Option<Box<Duration>>,
}

impl Flow {
    /// The ports that are to receive the frames of the flow.
    pub fn rx_names(&self) -> &[String] {
        self.tx_rx
            .port
            .as_ref()
            .map_or(&[], |port| port.rx_names.as_slice())
    }
}

/// Whether the frames of a flow with these `rx_names` are signed, so that those
/// received are counted.
pub fn is_signed(rx_names: &[String]) -> bool {
    !rx_names.is_empty()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxRx {
    #[serde(default = "default_choice_port")]
    pub choice: String,
    pub port: Option<FlowPort>,
    #[serde(default, deserialize_with = "device")]
    pub device: Option<KeptJson>,
}

fn device<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<KeptJson>, D::Error> {
    Option::deserialize(deserializer).map_err(in_field("device"))
}

fn default_choice_port() -> String {
    "port".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowPort {
    pub tx_name: String,
    #[serde(default)]
    pub rx_names: Vec<String>,
}

// ---------------------------------------------------------------------
// Packet headers (Flow.packet[])
// ---------------------------------------------------------------------

pub type PatternMac = RawPattern<String>;
pub type PatternIpv4 = RawPattern<String>;
pub type PatternIpv6 = RawPattern<String>;
pub type PatternU8 = RawPattern<u8>;
pub type PatternU16 = RawPattern<u16>;

fn parse_mac(s: String) -> Result<MacAddr> {
    s.parse()
        .with_context(|| format!("invalid MAC address {s:?}"))
}

fn parse_ipv4(s: String) -> Result<Ipv4Addr> {
    s.parse()
        .with_context(|| format!("invalid IPv4 address {s:?}"))
}

fn parse_ipv6(s: String) -> Result<Ipv6Addr> {
    s.parse()
        .with_context(|| format!("invalid IPv6 address {s:?}"))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Header {
    #[serde(default = "default_choice_ethernet")]
    pub choice: String,
    #[serde(default)]
    pub ethernet: Option<EthernetHeader>,
    #[serde(default)]
    pub vlan: Option<VlanHeader>,
    #[serde(default)]
    pub ipv4: Option<Ipv4Header>,
    #[serde(default)]
    pub ipv6: Option<Ipv6Header>,
    #[serde(default)]
    pub arp: Option<ArpHeader>,
}

fn default_choice_ethernet() -> String {
    "ethernet".into()
}

// The patterns of these are boxed: a header holds one of each kind of header,
// and a request can list very short ones, so what an absent pattern takes must
// be small.

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EthernetHeader {
    pub dst: Option<Box<PatternMac>>,
    pub src: Option<Box<PatternMac>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VlanHeader {
    pub id: Option<Box<PatternU16>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ipv4Header {
    pub src: Option<Box<PatternIpv4>>,
    pub dst: Option<Box<PatternIpv4>>,
    pub time_to_live: Option<Box<PatternU8>>,
    pub protocol: Option<Box<PatternU8>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ipv6Header {
    pub src: Option<Box<PatternIpv6>>,
    pub dst: Option<Box<PatternIpv6>>,
    pub hop_limit: Option<Box<PatternU8>>,
    pub next_header: Option<Box<PatternU8>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArpHeader {
    pub operation: Option<Box<PatternU16>>,
    pub sender_protocol_addr: Option<Box<PatternIpv4>>,
    pub target_protocol_addr: Option<Box<PatternIpv4>>,
}

/// Internal, resolved form of one [`Header`] entry.
pub enum ResolvedHeader {
    Ethernet {
        dst: Pattern<MacAddr>,
        src: Pattern<MacAddr>,
    },
    Vlan {
        id: Pattern<VlanId>,
    },
    Ipv4 {
        src: Pattern<Ipv4Addr>,
        dst: Pattern<Ipv4Addr>,
        ttl: Pattern<u8>,
        protocol: Pattern<u8>,
    },
    Ipv6 {
        src: Pattern<Ipv6Addr>,
        dst: Pattern<Ipv6Addr>,
        hop_limit: Pattern<u8>,
        next_header: Pattern<u8>,
    },
    Arp {
        operation: Pattern<u16>,
        sender_protocol_addr: Pattern<Ipv4Addr>,
        target_protocol_addr: Pattern<Ipv4Addr>,
    },
}

fn default_mac(octets: [u8; 6]) -> Pattern<MacAddr> {
    Pattern::Value(MacAddr::new(octets))
}

impl TryFrom<Header> for ResolvedHeader {
    type Error = anyhow::Error;

    fn try_from(h: Header) -> Result<Self> {
        Ok(match h.choice.as_str() {
            "ethernet" => {
                let e = h.ethernet.unwrap_or(EthernetHeader {
                    dst: None,
                    src: None,
                });
                Self::Ethernet {
                    dst: match e.dst {
                        Some(p) => pattern::from_raw(*p, parse_mac, false)?,
                        None => default_mac([0; 6]),
                    },
                    src: match e.src {
                        Some(p) => pattern::from_raw(*p, parse_mac, false)?,
                        None => default_mac([0; 6]),
                    },
                }
            }
            "vlan" => {
                let v = h
                    .vlan
                    .context("header choice \"vlan\" requires a \"vlan\" field")?;
                let id = match v.id {
                    Some(p) => pattern::from_raw(*p, VlanId::try_from, true)?,
                    None => Pattern::Value(VlanId::from_low_bits(0)),
                };
                Self::Vlan { id }
            }
            "ipv4" => {
                let v = h
                    .ipv4
                    .context("header choice \"ipv4\" requires an \"ipv4\" field")?;
                Self::Ipv4 {
                    src: match v.src {
                        Some(p) => pattern::from_raw(*p, parse_ipv4, true)?,
                        None => Pattern::Value(Ipv4Addr::UNSPECIFIED),
                    },
                    dst: match v.dst {
                        Some(p) => pattern::from_raw(*p, parse_ipv4, true)?,
                        None => Pattern::Value(Ipv4Addr::UNSPECIFIED),
                    },
                    ttl: match v.time_to_live {
                        Some(p) => pattern::from_raw(*p, |v: u8| Ok(v), true)?,
                        None => Pattern::Value(64),
                    },
                    protocol: match v.protocol {
                        Some(p) => pattern::from_raw(*p, |v: u8| Ok(v), true)?,
                        None => Pattern::Value(253),
                    },
                }
            }
            "ipv6" => {
                let v = h
                    .ipv6
                    .context("header choice \"ipv6\" requires an \"ipv6\" field")?;
                Self::Ipv6 {
                    src: match v.src {
                        Some(p) => pattern::from_raw(*p, parse_ipv6, true)?,
                        None => Pattern::Value(Ipv6Addr::UNSPECIFIED),
                    },
                    dst: match v.dst {
                        Some(p) => pattern::from_raw(*p, parse_ipv6, true)?,
                        None => Pattern::Value(Ipv6Addr::UNSPECIFIED),
                    },
                    hop_limit: match v.hop_limit {
                        Some(p) => pattern::from_raw(*p, |v: u8| Ok(v), true)?,
                        None => Pattern::Value(64),
                    },
                    next_header: match v.next_header {
                        Some(p) => pattern::from_raw(*p, |v: u8| Ok(v), true)?,
                        None => Pattern::Value(253),
                    },
                }
            }
            "arp" => {
                let v = h
                    .arp
                    .context("header choice \"arp\" requires an \"arp\" field")?;
                Self::Arp {
                    operation: match v.operation {
                        Some(p) => pattern::from_raw(*p, |v: u16| Ok(v), true)?,
                        None => Pattern::Value(1),
                    },
                    sender_protocol_addr: match v.sender_protocol_addr {
                        Some(p) => pattern::from_raw(*p, parse_ipv4, true)?,
                        None => Pattern::Value(Ipv4Addr::UNSPECIFIED),
                    },
                    target_protocol_addr: match v.target_protocol_addr {
                        Some(p) => pattern::from_raw(*p, parse_ipv4, true)?,
                        None => Pattern::Value(Ipv4Addr::UNSPECIFIED),
                    },
                }
            }
            other => bail!(
                "unsupported packet header choice {other:?} (pktflow only supports ethernet, vlan, ipv4, ipv6, arp)"
            ),
        })
    }
}

// ---------------------------------------------------------------------
// Flow.size / Flow.rate / Flow.duration
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Size {
    #[serde(default = "default_choice_fixed")]
    pub choice: String,
    pub fixed: Option<u32>,
    pub increment: Option<SizeIncrement>,
    pub random: Option<SizeRandom>,
    pub weight_pairs: Option<SizeWeightPairs>,
}

impl Default for Size {
    fn default() -> Self {
        Self {
            choice: default_choice_fixed(),
            fixed: None,
            increment: None,
            random: None,
            weight_pairs: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SizeIncrement {
    pub start: Option<u32>,
    pub end: Option<u32>,
    pub step: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SizeRandom {
    pub min: Option<u32>,
    pub max: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SizeWeightPairs {
    #[serde(default = "default_choice_predefined")]
    pub choice: String,
    pub predefined: Option<String>,
    pub custom: Option<Vec<SizeWeightPair>>,
}

fn default_choice_predefined() -> String {
    "predefined".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SizeWeightPair {
    pub size: Option<u32>,
    pub weight: Option<f32>,
}

fn default_choice_fixed() -> String {
    "fixed".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rate {
    #[serde(default = "default_choice_pps")]
    pub choice: String,
    pub pps: Option<u64>,
    pub bps: Option<u64>,
    pub kbps: Option<u64>,
    pub mbps: Option<u64>,
    pub gbps: Option<u32>,
    pub percentage: Option<f32>,
}

fn default_choice_pps() -> String {
    "pps".into()
}

/// Rejects a rate of 0, which never sends.
fn at_least_one(choice: &str, value: u64) -> Result<u64> {
    ensure!(
        value >= 1,
        "flow rate {choice} must be at least 1, got {value}"
    );
    Ok(value)
}

/// Converts a rate given in units of `bits` bits per second.
fn to_bps(choice: &str, value: u64, bits: u64) -> Result<u64> {
    at_least_one(choice, value)?
        .checked_mul(bits)
        .with_context(|| {
            format!("flow rate {choice} ({value}) does not fit in u64 bits per second")
        })
}

/// Why a setting that is a share of the link speed cannot be applied.
const UNKNOWN_LINK_SPEED: &str = "the link speed is not known, e.g. because the link is down";

/// A validated `Flow.rate`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RateSpec {
    Absolute(crate::proto::stream::Rate),
    /// Percent of the link speed of the Tx port.
    Percentage(f32),
}

impl RateSpec {
    pub fn needs_link_speed(&self) -> bool {
        matches!(self, Self::Percentage(_))
    }

    /// The rate on a link of `link_speed` Mbit/s, which only a percentage
    /// needs.
    pub fn resolve(self, link_speed: Option<u32>) -> Result<crate::proto::stream::Rate> {
        Ok(match self {
            Self::Absolute(rate) => rate,
            Self::Percentage(percentage) => {
                let speed = link_speed.context(UNKNOWN_LINK_SPEED)?;
                // Mbit/s times 10^6, divided by the 100 of a percentage.
                let bps = (f64::from(percentage) * f64::from(speed) * 10_000.0) as u64;
                ensure!(
                    bps >= 1,
                    "flow rate percentage ({percentage}) of {speed} Mbit/s is less than 1 bit \
                     per second"
                );
                crate::proto::stream::Rate::LineBps(bps)
            }
        })
    }
}

impl TryFrom<Rate> for RateSpec {
    type Error = anyhow::Error;

    fn try_from(r: Rate) -> Result<Self> {
        use crate::proto::stream::Rate as R;
        let absolute = match r.choice.as_str() {
            "pps" => R::Pps(at_least_one("pps", r.pps.unwrap_or(1000))?),
            "bps" => R::Bps(at_least_one("bps", r.bps.unwrap_or(1_000_000_000))?),
            "kbps" => R::Bps(to_bps("kbps", r.kbps.unwrap_or(1_000_000), 1_000)?),
            "mbps" => R::Bps(to_bps("mbps", r.mbps.unwrap_or(1_000), 1_000_000)?),
            "gbps" => R::Bps(at_least_one("gbps", r.gbps.unwrap_or(1).into())? * 1_000_000_000),
            "percentage" => {
                let percentage = r.percentage.unwrap_or(100.0);
                ensure!(
                    percentage > 0.0 && percentage <= 100.0,
                    "flow rate percentage ({percentage}) must be above 0 and at most 100"
                );
                return Ok(Self::Percentage(percentage));
            }
            other => bail!("unsupported flow rate choice {other:?}"),
        };
        Ok(Self::Absolute(absolute))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Duration {
    #[serde(default = "default_choice_continuous")]
    pub choice: String,
    pub fixed_packets: Option<FixedPackets>,
    pub continuous: Option<Continuous>,
    pub fixed_seconds: Option<FixedSeconds>,
    pub burst: Option<Burst>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Burst {
    pub bursts: Option<u32>,
    pub packets: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<u32>,
    pub inter_burst_gap: Option<InterBurstGap>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterBurstGap {
    #[serde(default = "default_choice_bytes")]
    pub choice: String,
    pub bytes: Option<f64>,
    pub nanoseconds: Option<f64>,
    pub microseconds: Option<f64>,
}

/// A validated `Flow.duration`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DurationSpec {
    pub count: crate::worker::tx::TxCount,
    pub burst: Option<BurstSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BurstSpec {
    /// Frames of each burst.
    pub packets: NonZeroU32,
    pub gap: GapSpec,
}

/// The time between two bursts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GapSpec {
    Time(std::time::Duration),
    /// The time this many bytes take at the link speed.
    Bytes(f64),
}

impl GapSpec {
    pub fn needs_link_speed(&self) -> bool {
        matches!(self, Self::Bytes(bytes) if *bytes > 0.0)
    }

    /// The gap on a link of `link_speed` Mbit/s, which only bytes need.
    pub fn resolve(self, link_speed: Option<u32>) -> Result<std::time::Duration> {
        Ok(match self {
            Self::Time(gap) => gap,
            Self::Bytes(0.0) => std::time::Duration::ZERO,
            Self::Bytes(bytes) => {
                let speed = link_speed.context(UNKNOWN_LINK_SPEED)?;
                gap_time(bytes * 8.0 / (f64::from(speed) * 1e6))
                    .with_context(|| format!("{bytes} bytes at {speed} Mbit/s"))?
            }
        })
    }
}

/// A gap of `seconds`, which are at least 0.
fn gap_time(seconds: f64) -> Result<std::time::Duration> {
    // Also false for infinity, which `Duration` cannot hold.
    ensure!(
        seconds <= MAX_SECONDS,
        "a burst gap of {seconds} s is longer than {MAX_SECONDS} s"
    );
    Ok(std::time::Duration::from_secs_f64(seconds))
}

impl TryFrom<InterBurstGap> for GapSpec {
    type Error = anyhow::Error;

    fn try_from(g: InterBurstGap) -> Result<Self> {
        let (value, per_second) = match g.choice.as_str() {
            "bytes" => (g.bytes.unwrap_or(12.0), None),
            "nanoseconds" => (g.nanoseconds.unwrap_or(96.0), Some(1e9)),
            "microseconds" => (g.microseconds.unwrap_or(0.096), Some(1e6)),
            other => bail!("duration burst.inter_burst_gap choice {other:?} is not supported"),
        };
        ensure!(
            value >= 0.0,
            "duration burst.inter_burst_gap.{} ({value}) must be at least 0",
            g.choice
        );
        Ok(match per_second {
            None => Self::Bytes(value),
            Some(per_second) => Self::Time(gap_time(value / per_second)?),
        })
    }
}

impl TryFrom<Burst> for DurationSpec {
    type Error = anyhow::Error;

    fn try_from(b: Burst) -> Result<Self> {
        use crate::worker::tx::TxCount;
        let packets = NonZeroU32::new(b.packets.unwrap_or(1))
            .context("duration burst.packets must be at least 1")?;
        let count = match b.bursts.unwrap_or(0) {
            0 => TxCount::Continuous,
            bursts => TxCount::Fixed(u64::from(bursts) * u64::from(packets.get())),
        };
        let gap = b
            .inter_burst_gap
            .map(GapSpec::try_from)
            .transpose()?
            .unwrap_or(GapSpec::Time(std::time::Duration::ZERO));
        Ok(Self {
            count,
            burst: Some(BurstSpec { packets, gap }),
        })
    }
}

/// Longest time a duration or a gap may take, about 136 years.
const MAX_SECONDS: f64 = u32::MAX as f64;

fn default_choice_continuous() -> String {
    "continuous".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FixedPackets {
    #[serde(default = "default_packets")]
    pub packets: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay: Option<Delay>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Continuous {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay: Option<Delay>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FixedSeconds {
    pub seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay: Option<Delay>,
}

/// `Flow.Delay`, which is not implemented.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Delay {
    #[serde(default = "default_choice_bytes")]
    pub choice: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nanoseconds: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub microseconds: Option<f32>,
}

fn default_choice_bytes() -> String {
    "bytes".into()
}

fn default_packets() -> u64 {
    1
}

impl TryFrom<Duration> for DurationSpec {
    type Error = anyhow::Error;

    fn try_from(d: Duration) -> Result<Self> {
        use crate::worker::tx::TxCount;
        let count = match d.choice.as_str() {
            "continuous" => TxCount::Continuous,
            "fixed_packets" => {
                let packets = d.fixed_packets.map_or_else(default_packets, |p| p.packets);
                ensure!(
                    packets >= 1,
                    "duration fixed_packets.packets must be at least 1"
                );
                TxCount::Fixed(packets)
            }
            "fixed_seconds" => {
                let seconds = d.fixed_seconds.and_then(|f| f.seconds).unwrap_or(1.0);
                ensure!(
                    seconds > 0.0 && seconds <= MAX_SECONDS,
                    "duration fixed_seconds.seconds ({seconds}) must be above 0 and at most \
                     {MAX_SECONDS}"
                );
                TxCount::Time(std::time::Duration::from_secs_f64(seconds))
            }
            "burst" => return d.burst.unwrap_or_default().try_into(),
            other => bail!(
                "flow duration choice {other:?} is not supported (only \"continuous\", \"fixed_packets\", \"fixed_seconds\" and \"burst\")"
            ),
        };
        Ok(Self { count, burst: None })
    }
}

// ---------------------------------------------------------------------
// Config.Update, Config.Append and Config.Delete (validated in `patch.rs`)
// ---------------------------------------------------------------------

/// `Config.Update`, the body of `PATCH /config`.
#[derive(Debug, Deserialize)]
pub struct ConfigUpdate {
    pub choice: Option<String>,
    pub flows: Option<ConfigUpdateFlows>,
}

/// `Flows.Update`.
#[derive(Debug, Deserialize)]
pub struct ConfigUpdateFlows {
    // An omitted list is refused like an empty one.
    #[serde(default)]
    pub property_names: Vec<String>,
    pub flows: Vec<Flow>,
}

/// One entry of the array that is the body of an append or a delete.
#[derive(Debug, Deserialize)]
pub struct ConfigResources<T> {
    pub choice: Option<String>,
    pub flows: Option<Vec<T>>,
}

/// `Config.AppendResources`, of which `Config.Append` is an array.
pub type ConfigAppendResources = ConfigResources<Flow>;

/// `Config.DeleteResources`, of which `Config.Delete` is an array.
pub type ConfigDeleteResources = ConfigResources<String>;

// ---------------------------------------------------------------------
// Control.State
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ControlState {
    pub choice: String,
    pub port: Option<StatePort>,
    pub traffic: Option<StateTraffic>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatePort {
    pub choice: String,
    pub link: Option<StatePortLink>,
    pub capture: Option<StatePortCapture>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatePortLink {
    #[serde(default)]
    pub port_names: Vec<String>,
    pub state: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatePortCapture {
    #[serde(default)]
    pub port_names: Vec<String>,
    pub state: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateTraffic {
    pub choice: String,
    pub flow_transmit: Option<StateFlowTransmit>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateFlowTransmit {
    #[serde(default)]
    pub flow_names: Vec<String>,
    pub state: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransmitState {
    Start,
    Stop,
    Pause,
    Resume,
}

pub enum ControlAction {
    PortLink {
        port_names: Vec<String>,
        up: bool,
    },
    PortCapture {
        port_names: Vec<String>,
        start: bool,
    },
    FlowTransmit {
        flow_names: Vec<String>,
        state: TransmitState,
    },
}

impl TryFrom<ControlState> for ControlAction {
    type Error = anyhow::Error;

    fn try_from(s: ControlState) -> Result<Self> {
        Ok(match s.choice.as_str() {
            "port" => {
                let p = s
                    .port
                    .context("choice \"port\" requires a \"port\" field")?;
                match p.choice.as_str() {
                    "link" => {
                        let l = p
                            .link
                            .context("choice \"link\" requires a \"link\" field")?;
                        let up = match l.state.as_str() {
                            "up" => true,
                            "down" => false,
                            other => bail!("unsupported link state {other:?}"),
                        };
                        ControlAction::PortLink {
                            port_names: l.port_names,
                            up,
                        }
                    }
                    "capture" => {
                        let c = p
                            .capture
                            .context("choice \"capture\" requires a \"capture\" field")?;
                        let start = match c.state.as_str() {
                            "start" => true,
                            "stop" => false,
                            other => bail!("unsupported capture state {other:?}"),
                        };
                        ControlAction::PortCapture {
                            port_names: c.port_names,
                            start,
                        }
                    }
                    other => bail!("unsupported port state choice {other:?}"),
                }
            }
            "traffic" => {
                let t = s
                    .traffic
                    .context("choice \"traffic\" requires a \"traffic\" field")?;
                ensure!(
                    t.choice == "flow_transmit",
                    "unsupported traffic state choice {:?}",
                    t.choice
                );
                let f = t
                    .flow_transmit
                    .context("choice \"flow_transmit\" requires a \"flow_transmit\" field")?;
                let state = match f.state.as_str() {
                    "start" => TransmitState::Start,
                    "stop" => TransmitState::Stop,
                    "pause" => TransmitState::Pause,
                    "resume" => TransmitState::Resume,
                    other => bail!("unsupported transmit state {other:?}"),
                };
                ControlAction::FlowTransmit {
                    flow_names: f.flow_names,
                    state,
                }
            }
            "protocol" => {
                bail!("control state choice \"protocol\" is not supported yet")
            }
            other => bail!("unsupported control state choice {other:?}"),
        })
    }
}

// ---------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct MetricsRequest {
    pub choice: String,
    pub port: Option<PortMetricsRequest>,
    pub flow: Option<FlowMetricsRequest>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PortMetricsRequest {
    #[serde(default)]
    pub port_names: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FlowMetricsRequest {
    #[serde(default)]
    pub flow_names: Vec<String>,
}

pub enum MetricsSelector {
    Port(Vec<String>),
    Flow(Vec<String>),
}

impl TryFrom<MetricsRequest> for MetricsSelector {
    type Error = anyhow::Error;

    fn try_from(r: MetricsRequest) -> Result<Self> {
        Ok(match r.choice.as_str() {
            "port" => MetricsSelector::Port(r.port.unwrap_or_default().port_names),
            "flow" => MetricsSelector::Flow(r.flow.unwrap_or_default().flow_names),
            other => bail!(
                "unsupported metrics choice {other:?} (only \"port\" and \"flow\" are supported)"
            ),
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PortMetric {
    pub name: String,
    pub location: String,
    pub link: &'static str,
    pub capture: &'static str,
    pub transmit: &'static str,
    pub frames_tx: u64,
    pub frames_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub frames_tx_rate: f64,
    pub frames_rx_rate: f64,
    pub bytes_tx_rate: f64,
    pub bytes_rx_rate: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowMetric {
    pub name: String,
    pub port_tx: String,
    pub port_rx: String,
    pub transmit: &'static str,
    pub frames_tx: u64,
    pub frames_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub frames_tx_rate: f64,
    pub frames_rx_rate: f64,
    pub loss: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsResponse {
    pub choice: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_metrics: Option<Vec<PortMetric>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_metrics: Option<Vec<FlowMetric>>,
}

// ---------------------------------------------------------------------
// Capture retrieval
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct CaptureRequest {
    pub port_name: String,
    pub packets: Option<CaptureRequestPackets>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaptureRequestPackets {
    pub choice: Option<String>,
    pub slice: Option<CaptureRequestSlice>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CaptureRequestSlice {
    pub choice: Option<String>,
    pub initial: Option<CaptureRequestInitial>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CaptureRequestInitial {
    pub start: Option<u64>,
    pub count: Option<u64>,
}

// ---------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Warning {
    pub warnings: Vec<String>,
}

impl Warning {
    pub fn none() -> Self {
        Self {
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorBody {
    pub code: u16,
    pub kind: &'static str,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Version {
    pub api_spec_version: String,
    pub sdk_version: String,
    pub app_version: String,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::worker::tx::TxCount;

    fn port(location: &str) -> Port {
        Port {
            name: "p1".into(),
            location: location.into(),
        }
    }

    #[test]
    fn the_warnings_of_flows_are_those_a_config_with_them_has() {
        let flow = |name: &str, gap: u32| {
            json!({
                "name": name,
                "tx_rx": {"choice": "port", "port": {"tx_name": "p1"}},
                "duration": {"choice": "continuous", "continuous": {"gap": gap}},
            })
        };
        let flows = json!([flow("a", 20), flow("b", 12), flow("c", 0)]);

        let warnings: Vec<String> =
            flow_warnings(&serde_json::from_value::<Vec<Flow>>(flows.clone()).unwrap()).collect();

        assert_eq!(warnings.len(), 2, "{warnings:?}");
        let config = json!({"flows": flows});
        assert_eq!(
            warnings,
            serde_json::from_value::<Config>(config).unwrap().warnings()
        );
    }

    #[test]
    fn location_is_validated_with_port_name_in_error() {
        for (location, reason) in [
            ("net_af_packet0,iface=eth0", "invalid PCI address"),
            ("0000:02:00.0?rxq=0", "rxq"),
            ("0000:02:00.0?txq=0", "txq"),
            ("0000:02:00.0?rxd=63", "at least 64"),
        ] {
            let err = port(location).parsed_location().expect_err(location);
            let msg = format!("{err:#}");
            assert!(msg.contains("port \"p1\""), "{msg}");
            assert!(msg.contains(reason), "{msg}");
        }
    }

    #[test]
    fn location_defaults_and_canonical_notation_are_kept() {
        let parsed = port("0000:02:00.0").parsed_location().unwrap();
        assert_eq!(
            parsed.to_location_string(),
            "0000:02:00.0?rxq=1&txq=1&rxd=1024"
        );
        let parsed = port("0000:0A:00.1?rxd=64&txq=2&rxq=4")
            .parsed_location()
            .unwrap();
        assert_eq!(
            parsed.to_location_string(),
            "0000:0a:00.1?rxq=4&txq=2&rxd=64"
        );
    }

    fn layer1(value: serde_json::Value) -> Vec<Layer1> {
        serde_json::from_value(value).unwrap()
    }

    fn two_ports() -> HashMap<String, PortConfig> {
        [("p1", "0000:02:00.0"), ("p2", "0000:02:00.1")]
            .into_iter()
            .map(|(name, pci)| (name.into(), port(pci).parsed_location().unwrap()))
            .collect()
    }

    #[test]
    fn layer1_is_returned_as_it_was_sent() {
        let sent = json!({"layer1": [{
            "name": "l1", "port_names": ["p1"], "mtu": 9000,
            "speed": "speed_100_gbps", "promiscuous": true,
        }]});
        let config: Config = serde_json::from_value(sent.clone()).unwrap();
        assert_eq!(config.layer1[0].mtu, Some(9000));
        let returned = serde_json::to_value(&config).unwrap();
        assert_eq!(returned["layer1"], sent["layer1"]);

        let sent = json!({"layer1": [{"name": "l1", "port_names": ["p1"]}]});
        let config: Config = serde_json::from_value(sent.clone()).unwrap();
        let returned = serde_json::to_value(&config).unwrap();
        assert_eq!(returned["layer1"], sent["layer1"]);
    }

    #[test]
    fn layer1_sets_the_mtu_of_the_listed_ports_only() {
        for (mtu, expected) in [(json!(9000), 9000), (json!(null), 1500)] {
            let mut ports = two_ports();
            let entries = json!([{"name": "l1", "port_names": ["p2"], "mtu": mtu}]);
            apply_layer1(&layer1(entries), &mut ports).unwrap();
            assert_eq!(ports["p1"].mtu(), 1500);
            assert_eq!(ports["p2"].mtu(), expected);
        }
    }

    #[test]
    fn layer1_that_cannot_be_applied_is_an_error() {
        let entry = |name: &str, ports: &[&str]| json!({"name": name, "port_names": ports});
        for (entries, expected) in [
            (
                json!([entry("l1", &["p3"])]),
                &["\"l1\"", "unknown port \"p3\""][..],
            ),
            (
                json!([entry("l1", &["p1", "p1"])]),
                &["\"p1\"", "more than once"],
            ),
            (
                json!([entry("l1", &["p1"]), entry("l2", &["p1"])]),
                &["\"p1\"", "more than once"],
            ),
            (
                json!([entry("l1", &["p1"]), entry("l1", &["p2"])]),
                &["duplicate layer1 name \"l1\""],
            ),
            (
                json!([{"name": "l1", "port_names": [], "mtu": 63}]),
                &["\"l1\"", "mtu 63 ", "64..=14000"],
            ),
            (
                json!([{"name": "l1", "port_names": ["p1"], "mtu": 14001}]),
                &["\"l1\"", "mtu 14001 ", "64..=14000"],
            ),
        ] {
            let err = apply_layer1(&layer1(entries.clone()), &mut two_ports())
                .expect_err(&entries.to_string());
            let msg = format!("{err:#}");
            for part in expected {
                assert!(msg.contains(part), "{msg}");
            }
        }
    }

    fn rate_spec(rate: serde_json::Value) -> Result<RateSpec> {
        RateSpec::try_from(serde_json::from_value::<Rate>(rate).unwrap())
    }

    fn warnings(config: serde_json::Value) -> Vec<String> {
        serde_json::from_value::<Config>(config).unwrap().warnings()
    }

    fn flow_with(extra: serde_json::Value) -> serde_json::Value {
        let mut flow = json!({
            "name": "f1",
            "tx_rx": {"choice": "port", "port": {"tx_name": "p1"}},
            "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {}}],
        });
        flow.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({"flows": [flow]})
    }

    #[test]
    fn a_flow_with_metric_tags_gets_one_warning() {
        let tagged = json!({"value": "00:00:00:00:00:01", "metric_tags": [{"name": "t"}]});
        let plain = json!({"value": "00:00:00:00:00:01", "metric_tags": []});
        let ip = json!({"value": "10.0.0.1", "metric_tags": [{"name": "i"}]});
        let number = json!({"value": 1, "metric_tags": [{"name": "n"}]});
        let ip6 = json!({"value": "::1", "metric_tags": [{"name": "s"}]});
        let packets = [
            json!([{"choice": "ethernet", "ethernet": {"dst": tagged, "src": tagged}}]),
            json!([{"choice": "ethernet", "ethernet": {"src": tagged}}]),
            json!([{"choice": "ethernet", "ethernet": {"dst": tagged}}]),
            json!([{"choice": "vlan", "vlan": {"id": number}}]),
            json!([{"choice": "ipv4", "ipv4": {"src": ip}}]),
            json!([{"choice": "ipv4", "ipv4": {"dst": ip}}]),
            json!([{"choice": "ipv4", "ipv4": {"time_to_live": number}}]),
            json!([{"choice": "ipv4", "ipv4": {"protocol": number}}]),
            json!([{"choice": "ipv6", "ipv6": {"src": ip6}}]),
            json!([{"choice": "ipv6", "ipv6": {"dst": ip6}}]),
            json!([{"choice": "ipv6", "ipv6": {"hop_limit": number}}]),
            json!([{"choice": "ipv6", "ipv6": {"next_header": number}}]),
            json!([{"choice": "arp", "arp": {"operation": number}}]),
            json!([{"choice": "arp", "arp": {"sender_protocol_addr": ip}}]),
            json!([{"choice": "arp", "arp": {"target_protocol_addr": ip}}]),
        ];
        for packet in packets {
            let got = warnings(flow_with(json!({"packet": packet})));
            assert_eq!(got.len(), 1, "{packet}: {got:?}");
            assert!(got[0].contains("flow \"f1\""), "{got:?}");
            assert!(got[0].contains("metric_tags"), "{got:?}");
        }
        let packet = json!([{"choice": "ethernet", "ethernet": {"src": plain}}]);
        assert_eq!(
            warnings(flow_with(json!({"packet": packet}))),
            Vec::<String>::new()
        );
    }

    /// The durations of every choice, with `members` in the chosen object.
    fn durations(members: serde_json::Value) -> [(&'static str, serde_json::Value); 4] {
        ["fixed_packets", "fixed_seconds", "continuous", "burst"]
            .map(|choice| (choice, json!({"choice": choice, choice: members.clone()})))
    }

    #[test]
    fn a_gap_or_delay_other_than_the_default_gets_a_warning_each() {
        let delay = json!({"choice": "nanoseconds", "nanoseconds": 5});
        for (choice, duration) in durations(json!({"gap": 20, "delay": delay})) {
            let got = warnings(flow_with(json!({"duration": duration})));
            // A burst has no delay.
            let fields: &[&str] = if choice == "burst" {
                &["gap"]
            } else {
                &["gap", "delay"]
            };
            assert_eq!(got.len(), fields.len(), "{choice}: {got:?}");
            for (warning, field) in got.iter().zip(fields) {
                assert!(warning.contains("flow \"f1\""), "{warning}");
                assert!(warning.contains(&format!("{choice}.{field} ")), "{warning}");
            }
        }
        for delay in [
            json!({"bytes": 1}),
            json!({"choice": "microseconds", "microseconds": 0.5}),
            json!({"choice": "seconds"}),
        ] {
            let duration = json!({"choice": "continuous", "continuous": {"delay": delay}});
            assert_eq!(warnings(flow_with(json!({"duration": duration}))).len(), 1);
        }
    }

    #[test]
    fn default_settings_get_no_warning() {
        let mut members = vec![json!({}), json!({"gap": 12})];
        for delay in [
            json!({}),
            json!({"bytes": 0}),
            // Only the chosen unit counts.
            json!({"choice": "nanoseconds", "bytes": 5}),
            json!({"choice": "microseconds", "microseconds": 0}),
        ] {
            members.push(json!({"delay": delay}));
        }
        for member in members {
            for (_, duration) in durations(member.clone()) {
                let got = warnings(flow_with(json!({"duration": duration})));
                assert_eq!(got, Vec::<String>::new(), "{member}");
            }
        }
        // Settings of a choice that is not the chosen one play no part.
        let duration = json!({"continuous": {}, "fixed_packets": {"gap": 20}});
        assert_eq!(
            warnings(flow_with(json!({"duration": duration}))),
            Vec::<String>::new()
        );
        let layer1 = json!({"layer1": [{"name": "l1", "port_names": [], "mtu": 9000,
                                        "promiscuous": true, "speed": null}]});
        assert_eq!(warnings(layer1), Vec::<String>::new());
    }

    #[test]
    fn ignored_layer1_settings_get_one_warning_for_each_entry() {
        let got = warnings(json!({"layer1": [
            {"name": "l1", "port_names": [], "speed": "speed_100_gbps", "media": "fiber",
             "promiscuous": true},
            {"name": "l2", "port_names": [], "promiscuous": false},
        ]}));
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].contains("layer1 \"l1\""), "{got:?}");
        assert!(got[0].contains(r#""media", "speed""#), "{got:?}");
        assert!(!got[0].contains("promiscuous"), "{got:?}");
        assert!(got[1].contains("layer1 \"l2\""), "{got:?}");
        assert!(got[1].contains("promiscuous"), "{got:?}");
    }

    #[test]
    fn an_ignored_layer1_key_cannot_forge_a_log_line() {
        let got = warnings(json!({"layer1": [
            {"name": "l1", "port_names": [], "a\nERROR forged": 1},
        ]}));
        assert!(!got[0].contains('\n'), "{got:?}");
        assert!(got[0].contains(r#""a\nERROR forged""#), "{got:?}");
    }

    #[test]
    fn a_null_layer1_or_metric_tags_is_like_an_absent_one() {
        let null = flow_with(json!({"packet": [
            {"choice": "ethernet", "ethernet": {"src": {"metric_tags": null}}},
        ]}));
        let absent = flow_with(json!({"packet": [
            {"choice": "ethernet", "ethernet": {"src": {}}},
        ]}));
        let parse = |mut config: serde_json::Value, layer1: Option<serde_json::Value>| {
            if let Some(layer1) = layer1 {
                config["layer1"] = layer1;
            }
            let config: Config = serde_json::from_value(config).unwrap();
            serde_json::to_value(config).unwrap()
        };
        assert_eq!(parse(null, Some(json!(null))), parse(absent, None));
    }

    #[test]
    fn captures_with_filters_give_no_warnings_and_are_returned_as_sent() {
        let sent = json!({"captures": [
            {"name": "c1", "port_names": ["p1"], "format": "pcapng", "filters": [
                {"choice": "custom"},
                {"choice": "ethernet", "ethernet": {"dst": {"value": "0xFF"}}},
            ]},
            {"name": "c2", "port_names": [], "format": "pcap", "filters": []},
        ]});
        assert_eq!(warnings(sent.clone()), Vec::<String>::new());
        let config: Config = serde_json::from_value(sent.clone()).unwrap();
        let returned = serde_json::to_value(&config).unwrap();
        assert_eq!(returned["captures"], sent["captures"]);
    }

    #[test]
    fn metric_tags_gap_and_delay_are_returned_as_they_were_sent() {
        let delay = json!({"choice": "nanoseconds", "nanoseconds": 5.5});
        let tags = json!([{"name": "t", "length": 8}]);
        for (choice, duration) in durations(json!({"gap": 20, "delay": delay})) {
            let mut sent = flow_with(json!({"duration": duration, "packet": [
                {"choice": "ethernet", "ethernet": {"src": {"metric_tags": tags}}},
            ]}));
            if choice == "burst" {
                sent["flows"][0]["duration"]["burst"]
                    .as_object_mut()
                    .unwrap()
                    .remove("delay");
            }
            let config: Config = serde_json::from_value(sent.clone()).unwrap();
            let returned = &serde_json::to_value(&config).unwrap()["flows"][0];
            let sent = &sent["flows"][0];
            for key in ["gap", "delay"] {
                assert_eq!(
                    returned["duration"][choice].get(key),
                    sent["duration"][choice].get(key),
                    "{choice}"
                );
            }
            assert_eq!(
                returned["packet"][0]["ethernet"]["src"]["metric_tags"],
                tags
            );
        }
    }

    fn parse_rate(choice: &str, value: u64) -> Result<crate::proto::stream::Rate> {
        rate_spec(json!({"choice": choice, choice: value}))?.resolve(None)
    }

    #[test]
    fn a_percentage_is_100_by_default_and_within_the_link() {
        for (rate, expected) in [
            (json!({"choice": "percentage"}), 100.0),
            (json!({"choice": "percentage", "percentage": 100}), 100.0),
            (json!({"choice": "percentage", "percentage": 0.5}), 0.5),
        ] {
            assert_eq!(rate_spec(rate).unwrap(), RateSpec::Percentage(expected));
        }
        // 1e39 is infinite as an f32.
        for bad in [json!(0), json!(-1), json!(100.5), json!(1e39)] {
            let msg = rate_spec(json!({"choice": "percentage", "percentage": bad}))
                .expect_err(&bad.to_string())
                .to_string();
            assert!(msg.contains("percentage"), "{msg}");
            assert!(msg.contains("above 0 and at most 100"), "{msg}");
        }
    }

    #[test]
    fn a_percentage_is_that_share_of_the_line_rate() {
        use crate::proto::stream::Rate as R;
        let half = RateSpec::Percentage(50.0);
        assert!(half.needs_link_speed());
        assert_eq!(
            half.resolve(Some(100_000)).unwrap(),
            R::LineBps(50_000_000_000)
        );
        let msg = half.resolve(None).unwrap_err().to_string();
        assert!(msg.contains("link speed"), "{msg}");
        assert!(!RateSpec::Absolute(R::Pps(1)).needs_link_speed());
    }

    #[test]
    fn a_percentage_that_gives_less_than_1_bit_per_second_is_an_error() {
        // 1e-7 % of 1 Gbit/s is 1 bit/s.
        let smallest = RateSpec::Percentage(1e-7).resolve(Some(1_000)).unwrap();
        assert_eq!(smallest, crate::proto::stream::Rate::LineBps(1));
        let msg = RateSpec::Percentage(1e-8)
            .resolve(Some(1_000))
            .unwrap_err()
            .to_string();
        assert!(msg.contains("less than 1 bit per second"), "{msg}");
    }

    fn duration_spec(duration: serde_json::Value) -> Result<DurationSpec> {
        DurationSpec::try_from(serde_json::from_value::<Duration>(duration).unwrap())
    }

    fn tx_count(duration: serde_json::Value) -> Result<TxCount> {
        duration_spec(duration).map(|d| d.count)
    }

    fn burst(burst: serde_json::Value) -> Result<DurationSpec> {
        duration_spec(json!({"choice": "burst", "burst": burst}))
    }

    fn gap(inter_burst_gap: serde_json::Value) -> Result<GapSpec> {
        burst(json!({"inter_burst_gap": inter_burst_gap})).map(|d| d.burst.unwrap().gap)
    }

    const fn nanos(n: u64) -> GapSpec {
        GapSpec::Time(std::time::Duration::from_nanos(n))
    }

    #[test]
    fn a_burst_is_endless_bursts_of_1_packet_without_a_gap_by_default() {
        let expected = DurationSpec {
            count: TxCount::Continuous,
            burst: Some(BurstSpec {
                packets: NonZeroU32::MIN,
                gap: nanos(0),
            }),
        };
        for duration in [
            json!({"choice": "burst"}),
            json!({"choice": "burst", "burst": {}}),
        ] {
            assert_eq!(
                duration_spec(duration.clone()).unwrap(),
                expected,
                "{duration}"
            );
        }
    }

    #[test]
    fn a_number_of_bursts_fixes_the_number_of_packets() {
        let spec = burst(json!({"bursts": 3, "packets": 7})).unwrap();
        assert_eq!(spec.count, TxCount::Fixed(21));
        assert_eq!(spec.burst.unwrap().packets.get(), 7);
        let largest = burst(json!({"bursts": u32::MAX, "packets": u32::MAX})).unwrap();
        assert_eq!(
            largest.count,
            TxCount::Fixed(u64::from(u32::MAX) * u64::from(u32::MAX))
        );
        assert_eq!(
            burst(json!({"bursts": 0, "packets": 7})).unwrap().count,
            TxCount::Continuous
        );
    }

    #[test]
    fn a_gap_is_given_in_bytes_nanoseconds_or_microseconds() {
        for (sent, expected) in [
            (json!({}), GapSpec::Bytes(12.0)),
            (
                json!({"choice": "bytes", "bytes": 100}),
                GapSpec::Bytes(100.0),
            ),
            (json!({"choice": "nanoseconds"}), nanos(96)),
            (
                json!({"choice": "nanoseconds", "nanoseconds": 1500}),
                nanos(1500),
            ),
            (json!({"choice": "microseconds"}), nanos(96)),
            (
                json!({"choice": "microseconds", "microseconds": 2.5}),
                nanos(2500),
            ),
            (json!({"choice": "nanoseconds", "nanoseconds": 0}), nanos(0)),
        ] {
            assert_eq!(gap(sent.clone()).unwrap(), expected, "{sent}");
        }
    }

    #[test]
    fn a_burst_that_cannot_be_sent_is_an_error() {
        let msg = burst(json!({"packets": 0})).unwrap_err().to_string();
        assert!(msg.contains("burst.packets must be at least 1"), "{msg}");
        let with_gap = |choice: &str, value: f64| json!({"choice": choice, choice: value});
        for (sent, expected) in [
            (with_gap("bytes", -1.0), "at least 0"),
            (with_gap("nanoseconds", -1.0), "at least 0"),
            (with_gap("microseconds", -0.5), "at least 0"),
            // 4294967296 s.
            (with_gap("nanoseconds", 4294967296e9), "4294967295"),
            (with_gap("microseconds", 1e300), "4294967295"),
            (json!({"choice": "seconds"}), "\"seconds\" is not supported"),
        ] {
            let msg = gap(sent.clone()).expect_err(&sent.to_string()).to_string();
            assert!(msg.contains(expected), "{sent}: {msg}");
        }
    }

    #[test]
    fn a_gap_in_bytes_takes_their_time_at_the_link_speed() {
        use std::time::Duration;
        let bytes = GapSpec::Bytes(1250.0);
        assert!(bytes.needs_link_speed());
        // 10000 bits at 100 Mbit/s.
        assert_eq!(
            bytes.resolve(Some(100)).unwrap(),
            Duration::from_micros(100)
        );
        let msg = bytes.resolve(None).unwrap_err().to_string();
        assert!(msg.contains("link speed"), "{msg}");
        for gap in [GapSpec::Bytes(0.0), nanos(96)] {
            assert!(!gap.needs_link_speed(), "{gap:?}");
        }
        assert_eq!(GapSpec::Bytes(0.0).resolve(None).unwrap(), Duration::ZERO);
        for too_long in [1e18, f64::MAX] {
            let err = GapSpec::Bytes(too_long).resolve(Some(1)).unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("4294967295"), "{msg}");
        }
    }

    #[test]
    fn fixed_seconds_is_1_second_by_default() {
        let seconds = |s| TxCount::Time(std::time::Duration::from_secs_f64(s));
        for (duration, expected) in [
            (json!({"choice": "fixed_seconds"}), 1.0),
            (json!({"choice": "fixed_seconds", "fixed_seconds": {}}), 1.0),
            (
                json!({"choice": "fixed_seconds", "fixed_seconds": {"seconds": 2.5}}),
                2.5,
            ),
            (
                json!({"choice": "fixed_seconds", "fixed_seconds": {"seconds": 4294967295.0}}),
                4294967295.0,
            ),
        ] {
            assert_eq!(
                tx_count(duration.clone()).unwrap(),
                seconds(expected),
                "{duration}"
            );
        }
    }

    #[test]
    fn fixed_seconds_must_be_above_0_and_fit_in_32_bits() {
        for bad in [0.0, -1.0, 4294967296.0, 1e300] {
            let duration = json!({"choice": "fixed_seconds", "fixed_seconds": {"seconds": bad}});
            let msg = tx_count(duration).expect_err(&bad.to_string()).to_string();
            assert!(msg.contains("fixed_seconds.seconds"), "{msg}");
            assert!(msg.contains("above 0 and at most 4294967295"), "{msg}");
        }
    }

    #[test]
    fn a_rate_must_fit_in_u64_bits_per_second() {
        use crate::proto::stream::Rate as R;
        for (choice, unit) in [("kbps", 1_000), ("mbps", 1_000_000)] {
            let largest = u64::MAX / unit;
            assert_eq!(parse_rate(choice, largest).unwrap(), R::Bps(largest * unit));
            let msg = parse_rate(choice, largest + 1).unwrap_err().to_string();
            assert!(msg.contains(choice), "{msg}");
            assert!(msg.contains(&(largest + 1).to_string()), "{msg}");
        }
    }

    #[test]
    fn a_rate_must_be_at_least_one_in_every_unit() {
        use crate::proto::stream::Rate as R;
        for (choice, smallest) in [
            ("pps", R::Pps(1)),
            ("bps", R::Bps(1)),
            ("kbps", R::Bps(1_000)),
            ("mbps", R::Bps(1_000_000)),
            ("gbps", R::Bps(1_000_000_000)),
        ] {
            assert_eq!(parse_rate(choice, 1).unwrap(), smallest);
            let msg = parse_rate(choice, 0).expect_err(choice).to_string();
            assert_eq!(msg, format!("flow rate {choice} must be at least 1, got 0"));
        }
    }

    #[test]
    fn a_header_or_a_flow_without_settings_is_small() {
        // A request can list a header in a few bytes, `{}`, so what one takes
        // without settings must not grow with what its settings would take.
        assert!(size_of::<Header>() <= 256, "{}", size_of::<Header>());
        // The same goes for a flow.
        assert!(size_of::<Flow>() <= 320, "{}", size_of::<Flow>());
    }

    #[test]
    fn a_flow_keeps_one_header_more_than_it_can_have() {
        for (sent, kept) in [(3, 3), (4, 4), (1000, 4)] {
            let headers = vec![r#"{"choice":"ethernet"}"#; sent].join(",");
            let text =
                format!(r#"{{"name":"f1","tx_rx":{{"choice":"port"}},"packet":[{headers}]}}"#);
            let flow: Flow = serde_json::from_str(&text).unwrap();
            assert_eq!(flow.packet.len(), kept, "{sent}");
        }
    }

    #[test]
    fn a_device_is_returned_as_it_was_sent() {
        let device = json!({"tx_names": ["d1"], "rx_names": [], "mode": null});
        for (sent, returned) in [
            (json!({"device": device}), device.clone()),
            (json!({"device": null}), json!(null)),
            (json!({}), json!(null)),
        ] {
            let tx_rx: TxRx = serde_json::from_value(sent.clone()).unwrap();
            let got = serde_json::to_value(tx_rx).unwrap();
            assert_eq!(got.get("device"), Some(&returned), "{sent}");
        }
    }

    #[test]
    fn a_device_of_more_than_16_kib_is_refused() {
        let sent = json!({"device": "a".repeat(16 * 1024)});
        let err = serde_json::from_value::<TxRx>(sent).unwrap_err();
        assert!(err.to_string().contains("limit of 16384"), "{err}");
    }

    #[test]
    fn a_capture_keeps_one_filter_more_than_it_can_have() {
        for (sent, kept) in [(32, 32), (33, 33), (1000, 33)] {
            let filters = vec![r#"{"choice":"ethernet"}"#; sent].join(",");
            let text = format!(r#"{{"name":"c1","port_names":[],"filters":[{filters}]}}"#);
            let capture: Capture = serde_json::from_str(&text).unwrap();
            assert_eq!(capture.filters.len(), kept, "{sent}");
        }
    }

    fn read_layer1(text: &str) -> serde_json::Result<Layer1> {
        serde_json::from_str(text)
    }

    #[test]
    fn unknown_layer1_settings_are_returned_as_they_were_sent() {
        let sent = json!({
            "name": "l1", "port_names": ["p1"], "speed": null,
            "flow_control": {"choice": "ieee_802_1qbb", "list": [1, null, {"a": "\n"}]},
            "ieee_media_defaults": false,
        });
        let entry = read_layer1(&sent.to_string()).unwrap();
        assert_eq!(serde_json::to_value(entry).unwrap(), sent);

        let entry = read_layer1(r#"{"name":"l1","port_names":[],"mtu":null}"#).unwrap();
        assert_eq!(entry.mtu, None);
        assert!(entry.other.is_empty());
    }

    #[test]
    fn a_layer1_setting_given_twice_keeps_the_last() {
        let text = r#"{"name":"l1","speed":1,"port_names":[],"speed":{"a":2}}"#;
        let returned = serde_json::to_value(read_layer1(text).unwrap()).unwrap();
        assert_eq!(returned["speed"], json!({"a": 2}));
    }

    #[test]
    fn a_layer1_entry_without_its_required_fields_or_with_them_twice_is_refused() {
        for (text, expected) in [
            (r#"{"port_names":[]}"#, "missing field `name`"),
            (r#"{"name":"l1"}"#, "missing field `port_names`"),
            (
                r#"{"name":"l1","name":"l1","port_names":[]}"#,
                "duplicate field `name`",
            ),
            (
                r#"{"name":"l1","port_names":[],"port_names":[]}"#,
                "duplicate field `port_names`",
            ),
            (
                r#"{"name":"l1","port_names":[],"mtu":null,"mtu":1500}"#,
                "duplicate field `mtu`",
            ),
            (r#"{"name":null,"port_names":[]}"#, "invalid type"),
            (r#"{"name":"l1","port_names":null}"#, "invalid type"),
            (r#"{"name":"l1","port_names":[1]}"#, "invalid type"),
            (
                r#"{"name":"l1","port_names":[],"mtu":"9000"}"#,
                "invalid type",
            ),
            (r#"{"name":"l1","port_names":[],"mtu":-1}"#, "invalid value"),
            (r#"null"#, "expected a layer1 object"),
            (r#"[]"#, "expected a layer1 object"),
            (r#"["l1",[]]"#, "expected a layer1 object"),
        ] {
            let err = read_layer1(text).expect_err(text).to_string();
            assert!(err.contains(expected), "{text}: {err}");
        }
    }

    #[test]
    fn a_layer1_setting_of_more_than_16_kib_is_refused() {
        let speed = "a".repeat(16 * 1024);
        let text = json!({"name": "l1", "port_names": [], "speed": speed}).to_string();
        let err = read_layer1(&text).unwrap_err().to_string();
        assert!(err.contains("limit of 16384"), "{err}");
    }

    #[test]
    fn a_kept_value_that_is_refused_is_named_with_one_position() {
        fn refusal<T: for<'de> Deserialize<'de>>(text: &str) -> String {
            serde_json::from_str::<T>(text)
                .err()
                .expect("accepted")
                .to_string()
        }
        // Too long while it is read, and only once it is written out.
        let long = format!("\"{}\"", "a".repeat(16 * 1024));
        let grown = format!("[{}1]", "1e15,".repeat(1000));
        for value in [long, grown] {
            for (field, msg) in [
                (
                    r#""metric_tags""#,
                    refusal::<PatternU8>(&format!(r#"{{"metric_tags":[{value}]}}"#)),
                ),
                (
                    r#""device""#,
                    refusal::<TxRx>(&format!(r#"{{"device":{value}}}"#)),
                ),
                (
                    r#""filters""#,
                    refusal::<Capture>(&format!(
                        r#"{{"name":"c1","port_names":[],"filters":[{value}]}}"#
                    )),
                ),
                // The key is the client's, so it is escaped.
                (
                    r#""a\nb""#,
                    refusal::<Layer1>(&format!(
                        r#"{{"name":"l1","port_names":[],"a\nb":{value}}}"#
                    )),
                ),
            ] {
                let start = format!(
                    "{field}: a JSON value is longer than the limit of 16384 bytes at line 1 column "
                );
                let column = msg.strip_prefix(&start);
                assert!(
                    column.is_some_and(|column| column.parse::<usize>().is_ok()),
                    "{msg}"
                );
            }
        }
    }
}
