//! Turns a parsed OTG [`model::Flow`] into a [`TxPattern`]: a
//! precomputed cycle of on-wire frames plus a duration and rate. The
//! actual frame bytes are built by [`StreamSpec::build_frame`], which
//! is otherwise untouched (and still used, unmodified, by one-shot
//! mode) -- daemon mode just calls it once per position of the
//! combined pattern cycle instead of once per stream.

use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};

use crate::{
    backend::{max_frame_len, tx_frame::TxFrame},
    daemon::otg::{
        model::{self, DurationSpec, MAX_HEADERS, RateSpec, ResolvedHeader},
        pattern::{self, MAX_PATTERN_PERIOD, Pattern, PatternStep, Resolved},
        size::{FrameSize, drawn_table_len},
    },
    proto::{
        arp::{ArpHdr, ArpOp},
        ether::{EtherHdr, FCS_LEN, MacAddr},
        ipv4::Ipv4Hdr,
        ipv6::Ipv6Hdr,
        signature::Signature,
        stream::{L3Spec, Rate, StreamSpec},
        vlan::{VlanId, VlanTag},
    },
    worker::{
        stats::PortCounters,
        tx::{TxCount, TxPattern},
    },
};

/// A validated OTG `Flow`, resolved enough to know which port it
/// transmits from but not yet expanded into frames. [`FlowConfig::expand`]
/// does that when the flow is started, and an update of a transmitting flow
/// makes new frames or a new rate with [`FlowConfig::frames`] and
/// [`FlowConfig::rate`].
pub struct FlowConfig {
    pub name: String,
    pub tx_name: String,
    pub rx_names: Vec<String>,
    headers: Vec<ResolvedHeader>,
    /// On-wire frame lengths, FCS included.
    size: FrameSize,
    rate: Option<RateSpec>,
    duration: DurationSpec,
}

impl TryFrom<model::Flow> for FlowConfig {
    type Error = anyhow::Error;

    fn try_from(f: model::Flow) -> Result<Self> {
        ensure!(
            f.tx_rx.choice == "port",
            "flow {:?}: tx_rx choice {:?} is not supported (only \"port\"; \
             pktflow does not emulate devices)",
            f.name,
            f.tx_rx.choice
        );
        let port = f.tx_rx.port.with_context(|| {
            format!(
                "flow {:?}: tx_rx choice \"port\" requires a \"port\" field",
                f.name
            )
        })?;
        ensure!(
            !f.packet.is_empty(),
            "flow {:?}: \"packet\" must not be empty",
            f.name
        );
        // Before any header is converted. Reading a longer list keeps only one
        // header more than this.
        ensure!(
            f.packet.len() <= MAX_HEADERS,
            "flow {:?}: \"packet\" has more than {MAX_HEADERS} headers, the most a flow can have",
            f.name
        );
        let headers = f
            .packet
            .into_iter()
            .map(ResolvedHeader::try_from)
            .collect::<Result<Vec<_>>>()
            .with_context(|| format!("flow {:?}", f.name))?;
        let rate = f.rate.map(RateSpec::try_from).transpose()?;
        let duration = f
            .duration
            .map(|duration| DurationSpec::try_from(*duration))
            .transpose()?
            .unwrap_or(DurationSpec {
                count: TxCount::Continuous,
                burst: None,
            });
        let size = FrameSize::try_from(*f.size.unwrap_or_default())?;
        Ok(Self {
            name: f.name,
            tx_name: port.tx_name,
            rx_names: port.rx_names,
            headers,
            size,
            rate,
            duration,
        })
    }
}

/// What a flow's frame table looks like, known without building it.
struct Shape<'a> {
    dst: &'a Pattern<MacAddr>,
    src: &'a Pattern<MacAddr>,
    vlan_id: Option<&'a Pattern<VlanId>>,
    /// The ipv4, ipv6 or arp header.
    l3: &'a ResolvedHeader,
    /// Number of frames: the combined cycle of every field and the sizes.
    period: u64,
    lengths: Lengths,
}

/// What the lengths of a flow's frames, FCS excluded, depend on.
#[derive(Clone, Copy)]
enum Lengths {
    /// Every frame has this length: ARP ignores `Flow.size`, matching the
    /// one-shot `[[tx.streams]]` behavior, where payload_len is likewise
    /// ignored. A signature is part of it.
    Arp(usize),
    /// `Flow.size` sets the length, of which this much is taken by the headers
    /// up to the IP one.
    Ip { headers: usize },
}

/// Memory counted for a frame of the table beyond its bytes. A `TxFrame` takes
/// 32 bytes and the allocator's chunk header and rounding less than 24, which
/// can exceed this by a few bytes for a frame in which nothing is left out.
const FRAME_OVERHEAD: u64 = 48;

/// A table of `len` frames made by `frame`, with room for those and no more.
/// Collecting them would double the room as it fills up.
fn table_of(len: usize, frame: impl FnMut(usize) -> Result<TxFrame>) -> Result<Vec<TxFrame>> {
    let mut table = Vec::with_capacity(len);
    for made in (0..len).map(frame) {
        table.push(made?);
    }
    Ok(table)
}

fn combine_period(period: u64, field_period: u64, name: &str) -> Result<u64> {
    let combined = pattern::lcm(period, field_period)
        .with_context(|| format!("flow {name:?}: combined pattern period overflowed"))?;
    ensure!(
        combined <= MAX_PATTERN_PERIOD,
        "flow {name:?}: combined pattern period {combined} exceeds the limit of {MAX_PATTERN_PERIOD}"
    );
    Ok(combined)
}

impl FlowConfig {
    /// Whether the frames carry a signature, by which those received on the
    /// `rx_names` are counted.
    pub fn is_signed(&self) -> bool {
        model::is_signed(&self.rx_names)
    }

    /// Whether [`Self::expand`] needs the link speed of the Tx port.
    pub fn needs_link_speed(&self) -> bool {
        self.rate_needs_link_speed()
            || self
                .duration
                .burst
                .is_some_and(|burst| burst.gap.needs_link_speed())
    }

    /// Whether [`Self::rate`] needs the link speed of the Tx port.
    pub fn rate_needs_link_speed(&self) -> bool {
        self.rate.is_some_and(|rate| rate.needs_link_speed())
    }

    /// Rejects a flow with frames longer than its Tx port, of the given
    /// MTU, sends.
    pub fn check_frame_size(&self, mtu: u16) -> Result<()> {
        let largest = self.size.max();
        let limit = max_frame_len(mtu) + FCS_LEN;
        ensure!(
            largest as usize <= limit,
            "flow {:?}: size {largest} exceeds the limit of {limit} of port {:?}; \
             \"layer1\" \"mtu\" raises it",
            self.name,
            self.tx_name
        );
        Ok(())
    }

    /// Resolves one field, naming the flow if that fails.
    fn resolve<T: PatternStep>(&self, pattern: &Pattern<T>) -> Result<Resolved<T>> {
        pattern
            .resolve()
            .with_context(|| format!("flow {:?}", self.name))
    }

    /// What the frame table [`Self::expand`] builds counts toward the memory
    /// limit: the full length of each frame and [`FRAME_OVERHEAD`]. That is
    /// more than what is kept of a frame whose zeros a `TxFrame` leaves out.
    pub fn table_bytes(&self) -> Result<u64> {
        let Shape {
            period, lengths, ..
        } = self.shape()?;
        // Cannot overflow: both the cycle and the frame length are limited.
        Ok(match lengths {
            Lengths::Arp(len) => period * (len as u64 + FRAME_OVERHEAD),
            Lengths::Ip { .. } => {
                self.size.total(period as usize) - period * FCS_LEN as u64 + period * FRAME_OVERHEAD
            }
        })
    }

    /// Checks the combination of headers and sizes, and computes the cycle
    /// and frame lengths.
    fn shape(&self) -> Result<Shape<'_>> {
        let mut ethernet = None;
        let mut vlan_id = None;
        let mut l3 = None;
        for h in &self.headers {
            match h {
                ResolvedHeader::Ethernet { dst, src } => {
                    ensure!(
                        ethernet.is_none(),
                        "flow {:?}: more than one ethernet header",
                        self.name
                    );
                    ethernet = Some((dst, src));
                }
                ResolvedHeader::Vlan { id } => {
                    ensure!(
                        vlan_id.is_none(),
                        "flow {:?}: more than one vlan header",
                        self.name
                    );
                    vlan_id = Some(id);
                }
                ResolvedHeader::Ipv4 { .. }
                | ResolvedHeader::Ipv6 { .. }
                | ResolvedHeader::Arp { .. } => {
                    ensure!(
                        l3.is_none(),
                        "flow {:?}: more than one ipv4/ipv6/arp header",
                        self.name
                    );
                    l3 = Some(h);
                }
            }
        }
        let Some((dst, src)) = ethernet else {
            bail!(
                "flow {:?}: \"packet\" must include an ethernet header",
                self.name
            );
        };
        let l3 = l3.with_context(|| {
            format!(
                "flow {:?}: \"packet\" must include one of ipv4, ipv6, arp",
                self.name
            )
        })?;

        let l3_periods = match l3 {
            ResolvedHeader::Ipv4 {
                src,
                dst,
                ttl,
                protocol,
            } => vec![src.period(), dst.period(), ttl.period(), protocol.period()],
            ResolvedHeader::Ipv6 {
                src,
                dst,
                hop_limit,
                next_header,
            } => vec![
                src.period(),
                dst.period(),
                hop_limit.period(),
                next_header.period(),
            ],
            ResolvedHeader::Arp {
                operation,
                sender_protocol_addr,
                target_protocol_addr,
            } => vec![
                operation.period(),
                sender_protocol_addr.period(),
                target_protocol_addr.period(),
            ],
            ResolvedHeader::Ethernet { .. } | ResolvedHeader::Vlan { .. } => unreachable!(
                "ethernet/vlan headers are consumed above, never seen as the l3 header"
            ),
        };
        let period = [dst.period(), src.period()]
            .into_iter()
            .chain(vlan_id.map(Pattern::period))
            .chain(l3_periods)
            .try_fold(1, |period, p| combine_period(period, p, &self.name))?;

        let l2_len = EtherHdr::LEN + vlan_id.map_or(0, |_| VlanTag::LEN);
        let lengths = match l3 {
            ResolvedHeader::Arp { .. } => {
                let signature_len = if self.is_signed() { Signature::LEN } else { 0 };
                Lengths::Arp(l2_len + ArpHdr::LEN + signature_len)
            }
            _ => {
                let hdr_len = match l3 {
                    ResolvedHeader::Ipv4 { .. } => Ipv4Hdr::LEN,
                    _ => Ipv6Hdr::LEN,
                };
                let headers = l2_len + hdr_len;
                ensure!(
                    self.size.min() as usize >= FCS_LEN + headers,
                    "flow {:?}: size ({}) is too small for its headers",
                    self.name,
                    self.size.min()
                );
                let signed = FCS_LEN + headers + Signature::LEN;
                ensure!(
                    !self.is_signed() || self.size.min() as usize >= signed,
                    "flow {:?}: size {} leaves no room for the signature that counts \
                     received frames; use at least {signed}, or leave out \"rx_names\"",
                    self.name,
                    self.size.min()
                );
                Lengths::Ip { headers }
            }
        };
        let period = match lengths {
            Lengths::Arp(_) => period,
            Lengths::Ip { .. } => match self.size.period() {
                Some(sizes) => combine_period(period, sizes, &self.name)?,
                None => drawn_table_len(period),
            },
        };

        Ok(Shape {
            dst,
            src,
            vlan_id,
            l3,
            period,
            lengths,
        })
    }

    /// The rate of the frames, on a Tx port of the given link speed.
    pub fn rate(&self, link_speed: Option<u32>) -> Result<Option<Rate>> {
        self.rate
            .map(|rate| rate.resolve(link_speed))
            .transpose()
            .with_context(|| format!("flow {:?} on port {:?}", self.name, self.tx_name))
    }

    /// The precomputed cycle of frames, which carry `signature`. One has to be
    /// given if, and only if, the flow [is signed](Self::is_signed).
    pub fn frames(&self, signature: Option<Signature>) -> Result<Vec<TxFrame>> {
        let Shape {
            dst,
            src,
            vlan_id,
            l3,
            period,
            lengths,
        } = self.shape()?;
        ensure!(
            signature.is_some() == self.is_signed(),
            "flow {:?}: a signature is {} for a flow {} rx_names",
            self.name,
            if signature.is_some() {
                "given"
            } else {
                "missing"
            },
            if self.is_signed() { "with" } else { "without" }
        );
        let dst_r = self.resolve(dst)?;
        let src_r = self.resolve(src)?;
        let vlan_id_r = vlan_id.map(|id| self.resolve(id)).transpose()?;

        let build = |src_mac: MacAddr,
                     dst_mac: MacAddr,
                     vlan_vid: Option<VlanId>,
                     l3: L3Spec,
                     payload_len: usize| {
            StreamSpec {
                src_mac,
                dst_mac,
                vlan: vlan_vid,
                l3,
                payload_len,
                count: 1,
                rate: None,
            }
            .build_frame()
        };

        let sizes = match lengths {
            Lengths::Arp(_) => Vec::new(),
            Lengths::Ip { .. } => self.size.sizes(period as usize, &mut rand::rng()),
        };
        // Dummy payload after the IP header of frame `i` (0 for ARP).
        let payload_len = |i: usize| match lengths {
            Lengths::Arp(_) => 0,
            Lengths::Ip { headers } => sizes[i] as usize - FCS_LEN - headers,
        };

        // Each frame is converted as soon as it is whole, so that the complete
        // bytes of all of them are never in memory together.
        let finish = |mut frame: Vec<u8>| -> Result<TxFrame> {
            if let Some(signature) = signature {
                signature
                    .write_to(&mut frame)
                    .with_context(|| format!("flow {:?}", self.name))?;
            }
            Ok(frame.into())
        };

        let frames = match l3 {
            ResolvedHeader::Ipv4 {
                src,
                dst,
                ttl,
                protocol,
            } => {
                let ip_src_r = self.resolve(src)?;
                let ip_dst_r = self.resolve(dst)?;
                let ttl_r = self.resolve(ttl)?;
                let proto_r = self.resolve(protocol)?;
                table_of(period as usize, |i| {
                    finish(build(
                        src_r.at(i),
                        dst_r.at(i),
                        vlan_id_r.as_ref().map(|v| v.at(i)),
                        L3Spec::Ipv4 {
                            src: ip_src_r.at(i),
                            dst: ip_dst_r.at(i),
                            ttl: ttl_r.at(i),
                            protocol: proto_r.at(i),
                        },
                        payload_len(i),
                    ))
                })?
            }
            ResolvedHeader::Ipv6 {
                src,
                dst,
                hop_limit,
                next_header,
            } => {
                let ip_src_r = self.resolve(src)?;
                let ip_dst_r = self.resolve(dst)?;
                let hop_r = self.resolve(hop_limit)?;
                let next_r = self.resolve(next_header)?;
                table_of(period as usize, |i| {
                    finish(build(
                        src_r.at(i),
                        dst_r.at(i),
                        vlan_id_r.as_ref().map(|v| v.at(i)),
                        L3Spec::Ipv6 {
                            src: ip_src_r.at(i),
                            dst: ip_dst_r.at(i),
                            hop_limit: hop_r.at(i),
                            next_header: next_r.at(i),
                        },
                        payload_len(i),
                    ))
                })?
            }
            ResolvedHeader::Arp {
                operation,
                sender_protocol_addr,
                target_protocol_addr,
            } => {
                let op_r = self.resolve(operation)?;
                let sender_r = self.resolve(sender_protocol_addr)?;
                let target_r = self.resolve(target_protocol_addr)?;
                table_of(period as usize, |i| {
                    let op = match op_r.at(i) {
                        1 => ArpOp::REQUEST,
                        2 => ArpOp::REPLY,
                        other => bail!(
                            "flow {:?}: unsupported arp operation {other} (expected 1=request or 2=reply)",
                            self.name
                        ),
                    };
                    finish(build(
                        src_r.at(i),
                        dst_r.at(i),
                        vlan_id_r.as_ref().map(|v| v.at(i)),
                        L3Spec::Arp {
                            op,
                            sender_ip: sender_r.at(i),
                            target_ip: target_r.at(i),
                        },
                        payload_len(i),
                    ))
                })?
            }
            ResolvedHeader::Ethernet { .. } | ResolvedHeader::Vlan { .. } => unreachable!(
                "ethernet/vlan headers are consumed above, never seen as the l3 header"
            ),
        };

        Ok(frames)
    }

    /// Builds the precomputed frame cycle and wraps it, together with
    /// this flow's rate/duration, into a [`TxPattern`] ready to hand to
    /// a `TxWorker`.
    pub fn expand(
        &self,
        flow_counters: Arc<PortCounters>,
        signature: Option<Signature>,
        link_speed: Option<u32>,
    ) -> Result<TxPattern> {
        let rate = self.rate(link_speed)?;
        let burst = self
            .duration
            .burst
            .map(|burst| Ok::<_, anyhow::Error>((burst.packets, burst.gap.resolve(link_speed)?)))
            .transpose()
            .with_context(|| format!("flow {:?} on port {:?}", self.name, self.tx_name))?;
        let frames = self.frames(signature)?;

        let pattern = TxPattern::cycle(frames, self.duration.count, rate, flow_counters);
        Ok(match burst {
            Some((packets, gap)) => pattern.with_burst(packets, gap),
            None => pattern,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use serde_json::json;

    use super::*;

    const SIGNATURE: Option<Signature> = Some(Signature::new([0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6]));

    fn ethernet(src: [u8; 6], dst: [u8; 6]) -> ResolvedHeader {
        ResolvedHeader::Ethernet {
            dst: Pattern::Value(MacAddr::new(dst)),
            src: Pattern::Value(MacAddr::new(src)),
        }
    }

    fn base_flow(headers: Vec<ResolvedHeader>) -> FlowConfig {
        FlowConfig {
            name: "f1".into(),
            tx_name: "p1".into(),
            rx_names: vec![],
            headers,
            size: FrameSize::Fixed(64),
            rate: None,
            duration: DurationSpec {
                count: TxCount::Fixed(1),
                burst: None,
            },
        }
    }

    #[test]
    fn expands_a_fixed_ipv4_flow_to_a_single_frame_matching_stream_spec() {
        let flow = base_flow(vec![
            ethernet(
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
            ),
            ResolvedHeader::Ipv4 {
                src: Pattern::Value(Ipv4Addr::new(10, 0, 0, 1)),
                dst: Pattern::Value(Ipv4Addr::new(10, 0, 0, 2)),
                ttl: Pattern::Value(64),
                protocol: Pattern::Value(17),
            },
        ]);
        let pattern = flow
            .expand(Arc::new(PortCounters::new()), None, None)
            .unwrap();
        let expected = StreamSpec {
            src_mac: MacAddr::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            dst_mac: MacAddr::new([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]),
            vlan: None,
            l3: L3Spec::Ipv4 {
                src: Ipv4Addr::new(10, 0, 0, 1),
                dst: Ipv4Addr::new(10, 0, 0, 2),
                ttl: 64,
                protocol: 17,
            },
            payload_len: 64 - 4 - EtherHdr::LEN - Ipv4Hdr::LEN,
            count: 1,
            rate: None,
        }
        .build_frame();
        assert_eq!(pattern.frame_count(), 1);
        assert_eq!(pattern.frame_at(0), expected.as_slice());
    }

    #[test]
    fn frames_and_rate_alone_are_those_of_the_expanded_pattern() {
        let flow = FlowConfig::try_from(otg_flow(json!({
            "packet": [
                {"choice": "ethernet"},
                {"choice": "ipv4", "ipv4": {"src": {"choice": "increment",
                    "increment": {"start": "10.0.0.1", "step": "0.0.0.1", "count": 3}}}},
            ],
            "size": {"choice": "increment", "increment": {"start": 64, "end": 66}},
            "rate": {"choice": "percentage", "percentage": 50},
        })))
        .unwrap();
        let pattern = flow
            .expand(Arc::new(PortCounters::new()), None, Some(1000))
            .unwrap();

        let frames = flow.frames(None).unwrap();

        assert_eq!(frames.len(), 3);
        for (i, frame) in frames.iter().enumerate() {
            assert_eq!(frame.to_bytes(), pattern.frame_at(i), "frame {i}");
        }
        assert_eq!(
            flow.rate(Some(1000)).unwrap(),
            Some(Rate::LineBps(500_000_000))
        );
        assert_eq!(flow.rate(Some(1000)).unwrap(), pattern.rate());
        let err = format!("{:#}", flow.rate(None).unwrap_err());
        assert!(err.contains("flow \"f1\" on port \"p1\""), "{err}");
    }

    #[test]
    fn combines_periods_of_independent_incrementing_fields() {
        let flow = base_flow(vec![
            ethernet([0; 6], [0xFF; 6]),
            ResolvedHeader::Ipv4 {
                src: Pattern::Increment {
                    start: Ipv4Addr::new(10, 0, 0, 1),
                    step: Ipv4Addr::new(0, 0, 0, 1),
                    count: 4.try_into().unwrap(),
                },
                dst: Pattern::Value(Ipv4Addr::new(10, 0, 0, 2)),
                ttl: Pattern::Value(64),
                protocol: Pattern::Value(17),
            },
        ]);
        let pattern = flow
            .expand(Arc::new(PortCounters::new()), None, None)
            .unwrap();
        // src cycles over 4 values, everything else is fixed: period 4.
        assert_eq!(pattern.frame_count(), 4);
    }

    #[test]
    fn rejects_a_flow_without_an_l3_header() {
        let flow = base_flow(vec![ethernet([0; 6], [0xFF; 6])]);
        let err = flow
            .expand(Arc::new(PortCounters::new()), None, None)
            .unwrap_err();
        assert!(err.to_string().contains("ipv4, ipv6, arp"));
    }

    #[test]
    fn rejects_a_frame_size_too_small_for_its_headers() {
        let mut flow = base_flow(vec![
            ethernet([0; 6], [0xFF; 6]),
            ResolvedHeader::Ipv4 {
                src: Pattern::Value(Ipv4Addr::new(10, 0, 0, 1)),
                dst: Pattern::Value(Ipv4Addr::new(10, 0, 0, 2)),
                ttl: Pattern::Value(64),
                protocol: Pattern::Value(17),
            },
        ]);
        flow.size = FrameSize::Fixed(1);
        let err = flow
            .expand(Arc::new(PortCounters::new()), None, None)
            .unwrap_err();
        assert!(err.to_string().contains("too small"));
    }

    /// An OTG flow as a client sends it, with `extra` members overriding
    /// the defaults.
    fn otg_flow(extra: serde_json::Value) -> model::Flow {
        let mut flow = json!({
            "name": "f1",
            "tx_rx": {"choice": "port", "port": {"tx_name": "p1"}},
            "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {}}],
        });
        flow.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(flow).unwrap()
    }

    fn parse_error(extra: serde_json::Value) -> String {
        match FlowConfig::try_from(otg_flow(extra.clone())) {
            Ok(_) => panic!("accepted: {extra}"),
            Err(e) => format!("{e:#}"),
        }
    }

    #[test]
    fn every_combination_of_headers_is_accepted() {
        for l3 in ["ipv4", "ipv6", "arp"] {
            for vlan in [false, true] {
                let mut packet = vec![json!({"choice": "ethernet"})];
                if vlan {
                    packet.push(json!({"choice": "vlan", "vlan": {}}));
                }
                packet.push(json!({"choice": l3, l3: {}}));
                let case = format!("{packet:?}");
                let flow = FlowConfig::try_from(otg_flow(json!({"packet": packet}))).unwrap();

                let pattern = flow
                    .expand(Arc::new(PortCounters::new()), None, None)
                    .expect(&case);

                assert_eq!(pattern.frame_count(), 1, "{case}");
            }
        }
    }

    #[test]
    fn a_flow_with_more_than_3_headers_is_rejected() {
        // Not all of a long list is kept when read, so the message does not
        // state its length. No header of it is converted.
        for count in [4, 1000] {
            let packet = vec![json!({"choice": "no such header"}); count];
            assert_eq!(
                parse_error(json!({"packet": packet})),
                "flow \"f1\": \"packet\" has more than 3 headers, the most a flow can have"
            );
        }
    }

    /// Parses the flow and checks it against a Tx port with this MTU.
    fn check_size(extra: serde_json::Value, mtu: u16) -> Result<(), String> {
        FlowConfig::try_from(otg_flow(extra))
            .and_then(|c| c.check_frame_size(mtu))
            .map_err(|e| format!("{e:#}"))
    }

    fn arp_of_size(size: u32) -> serde_json::Value {
        json!({
            "packet": [{"choice": "ethernet"}, {"choice": "arp", "arp": {}}],
            "size": {"fixed": size},
        })
    }

    #[test]
    fn parsing_limits_size_fixed_to_what_a_port_sends() {
        check_size(json!({"size": {"fixed": 1522}}), 1500).unwrap();
        let msg = check_size(json!({"size": {"fixed": 1523}}), 1500).unwrap_err();
        assert!(msg.contains("1523"), "{msg}");
        assert!(msg.contains("1522"), "{msg}");
        // No port sends these.
        for size in [65540, 70000] {
            let msg = parse_error(json!({"size": {"fixed": size}}));
            assert!(msg.contains(&size.to_string()), "{msg}");
            assert!(msg.contains("limit of 14022"), "{msg}");
        }
        // ARP ignores the size, but the limit still applies.
        let msg = check_size(arp_of_size(1523), 1500).unwrap_err();
        assert!(msg.contains("1522"), "{msg}");
    }

    #[test]
    fn every_size_choice_is_limited_by_the_mtu_of_the_tx_port() {
        for (mtu, limit) in [(1500, 1522), (9000, 9022)] {
            let cases = |size: u32| {
                [
                    json!({"size": {"fixed": size}}),
                    json!({"size": {"choice": "increment", "increment": {"end": size}}}),
                    json!({"size": {"choice": "random", "random": {"max": size}}}),
                    json!({"size": {"choice": "weight_pairs", "weight_pairs": {
                        "choice": "custom", "custom": [{"size": 64}, {"size": size}],
                    }}}),
                    arp_of_size(size),
                ]
            };
            for case in cases(limit) {
                check_size(case.clone(), mtu).unwrap_or_else(|e| panic!("{case}: {e}"));
            }
            for case in cases(limit + 1) {
                let msg = check_size(case.clone(), mtu).expect_err(&case.to_string());
                for part in [
                    "flow \"f1\"".to_string(),
                    format!("size {} ", limit + 1),
                    format!("limit of {limit}"),
                    "port \"p1\"".to_string(),
                    "\"layer1\" \"mtu\"".to_string(),
                ] {
                    assert!(msg.contains(&part), "{case}: {msg}");
                }
            }
        }
    }

    #[test]
    fn a_size_the_increment_steps_over_is_not_limited() {
        let size = json!({"size": {"choice": "increment",
                                   "increment": {"start": 1000, "end": 1600, "step": 500}}});
        check_size(size, 1500).unwrap();
    }

    #[test]
    fn parsing_rejects_an_unsupported_size_choice() {
        let msg = parse_error(json!({"size": {"choice": "auto"}}));
        assert!(msg.contains("\"auto\" is not supported"), "{msg}");
    }

    #[test]
    fn the_largest_size_expands_to_the_longest_frame_a_port_sends() {
        for l3 in ["ipv4", "ipv6"] {
            for vlan in [false, true] {
                let mut packet = vec![json!({"choice": "ethernet"})];
                if vlan {
                    packet.push(json!({"choice": "vlan", "vlan": {}}));
                }
                packet.push(json!({"choice": l3, l3: {}}));
                let flow = otg_flow(json!({"packet": packet, "size": {"fixed": 1522}}));
                let pattern = FlowConfig::try_from(flow)
                    .and_then(|c| {
                        c.check_frame_size(1500)?;
                        c.expand(Arc::new(PortCounters::new()), None, None)
                    })
                    .unwrap();
                assert_eq!(pattern.frame_at(0).len(), 1518, "{l3}, vlan: {vlan}");
            }
        }
    }

    #[test]
    fn rejects_an_ethernet_address_cycle_above_the_limit() {
        let mac = |count: u32| {
            json!({"choice": "increment", "increment": {
                "start": "00:00:00:00:00:00", "step": "00:00:00:00:00:01", "count": count,
            }})
        };
        // Coprime counts: the combined cycle is their product, 65792.
        for l3 in ["ipv4", "ipv6", "arp"] {
            let flow = otg_flow(json!({"packet": [
                {"choice": "ethernet", "ethernet": {"src": mac(256), "dst": mac(257)}},
                {"choice": l3, l3: {}},
            ]}));
            let Err(err) = FlowConfig::try_from(flow)
                .and_then(|c| c.expand(Arc::new(PortCounters::new()), None, None))
            else {
                panic!("{l3}: expected an error");
            };
            let msg = err.to_string();
            assert!(msg.contains("65792 exceeds the limit of 65536"), "{msg}");
        }
    }

    #[test]
    fn expands_a_combined_cycle_of_exactly_the_limit() {
        let flow = otg_flow(json!({"packet": [
            {"choice": "ethernet", "ethernet": {"src": {"choice": "increment", "increment": {
                "start": "00:00:00:00:00:00", "step": "00:00:00:00:00:01", "count": 65536,
            }}}},
            {"choice": "ipv4", "ipv4": {}},
        ]}));
        let pattern = FlowConfig::try_from(flow)
            .and_then(|c| c.expand(Arc::new(PortCounters::new()), None, None))
            .unwrap();
        assert_eq!(pattern.frame_count(), 65536);
    }

    fn vlan_flow(id: serde_json::Value) -> serde_json::Value {
        json!({"packet": [
            {"choice": "ethernet"},
            {"choice": "vlan", "vlan": {"id": id}},
            {"choice": "ipv4", "ipv4": {}},
        ]})
    }

    #[test]
    fn parsing_rejects_a_vlan_id_of_4096_or_more() {
        let counter = |choice: &str, start: u16, step: u16| json!({"choice": choice, choice: {"start": start, "step": step}});
        let random =
            |min: u16, max: u16| json!({"choice": "random", "random": {"min": min, "max": max}});
        let patterns = |v: u16| {
            [
                json!({"choice": "value", "value": v}),
                json!({"choice": "values", "values": [1, v]}),
                counter("increment", v, 1),
                counter("increment", 1, v),
                counter("decrement", v, 1),
                counter("decrement", 1, v),
                random(v, 4095),
                random(0, v),
            ]
        };
        for id in patterns(4095) {
            FlowConfig::try_from(otg_flow(vlan_flow(id))).unwrap();
        }
        for id in patterns(4096) {
            let msg = parse_error(vlan_flow(id));
            assert!(msg.contains("VLAN id 4096"), "{msg}");
        }
    }

    #[test]
    fn vlan_id_counters_wrap_at_12_bits() {
        for (choice, start, expected) in [
            ("increment", 4095, [4095, 0, 1]),
            ("decrement", 0, [0, 4095, 4094]),
        ] {
            let id = json!({"choice": choice, choice: {"start": start, "step": 1, "count": 3}});
            let pattern = FlowConfig::try_from(otg_flow(vlan_flow(id)))
                .and_then(|c| c.expand(Arc::new(PortCounters::new()), None, None))
                .unwrap();
            let vids = [0, 1, 2].map(|i| {
                let tag = VlanTag::parse(&pattern.frame_at(i)[EtherHdr::LEN..]).unwrap();
                tag.vid.value()
            });
            assert_eq!(vids, expected, "{choice}");
        }
    }

    #[test]
    fn table_size_agrees_with_the_expanded_frames() {
        let counter = |start: serde_json::Value, step: serde_json::Value, count: u32| {
            json!({"choice": "increment",
                   "increment": {"start": start, "step": step, "count": count}})
        };
        let number = |count| counter(json!(1), json!(0), count);
        let ip = |count| counter(json!("10.0.0.1"), json!("0.0.0.1"), count);
        let ip6 = |count| counter(json!("2001:db8::1"), json!("::1"), count);
        let mac = |count| {
            counter(
                json!("00:00:00:00:00:00"),
                json!("00:00:00:00:00:01"),
                count,
            )
        };

        // (L3 header, its fields, untagged frame length). ARP has a length of
        // its own, whatever size.fixed says.
        type Field<'a> = (&'a str, &'a dyn Fn(u32) -> serde_json::Value);
        let cases: [(&str, &[Field], usize); 3] = [
            (
                "ipv4",
                &[
                    ("src", &ip),
                    ("dst", &ip),
                    ("time_to_live", &number),
                    ("protocol", &number),
                ],
                96,
            ),
            (
                "ipv6",
                &[
                    ("src", &ip6),
                    ("dst", &ip6),
                    ("hop_limit", &number),
                    ("next_header", &number),
                ],
                96,
            ),
            (
                "arp",
                &[
                    ("operation", &number),
                    ("sender_protocol_addr", &ip),
                    ("target_protocol_addr", &ip),
                ],
                14 + 28,
            ),
        ];

        for (l3, fields, untagged_len) in cases {
            for vlan in [false, true] {
                // Only the fixed-length ARP frame grows with a tag.
                let frame_len = untagged_len + if vlan && l3 == "arp" { 4 } else { 0 };
                let check = |ethernet: serde_json::Value,
                             vlan_id: serde_json::Value,
                             l3_fields: serde_json::Value,
                             period: u64| {
                    let mut packet = vec![json!({"choice": "ethernet", "ethernet": ethernet})];
                    if vlan {
                        packet.push(json!({"choice": "vlan", "vlan": {"id": vlan_id}}));
                    }
                    packet.push(json!({"choice": l3, l3: l3_fields}));
                    let case = format!("{packet:?}");
                    let flow = otg_flow(json!({"packet": packet, "size": {"fixed": 100}}));
                    let flow = FlowConfig::try_from(flow).unwrap();

                    let bytes = flow.table_bytes().unwrap();
                    let pattern = flow
                        .expand(Arc::new(PortCounters::new()), None, None)
                        .unwrap();

                    assert_eq!(pattern.frame_count() as u64, period, "{case}");
                    assert_eq!(pattern.frame_at(0).len(), frame_len, "{case}");
                    assert_eq!(
                        bytes,
                        period * (frame_len as u64 + FRAME_OVERHEAD),
                        "{case}"
                    );
                };

                // One varying field at a time, so none can be left out.
                check(json!({"src": mac(5)}), number(1), json!({}), 5);
                check(json!({"dst": mac(5)}), number(1), json!({}), 5);
                if vlan {
                    check(json!({}), number(5), json!({}), 5);
                }
                for (name, pattern) in fields {
                    check(json!({}), number(1), json!({*name: pattern(5)}), 5);
                }
                // The cycle is the least common multiple, not the product.
                check(
                    json!({"src": mac(4), "dst": mac(6)}),
                    number(1),
                    json!({}),
                    12,
                );
            }
        }
    }

    #[test]
    fn table_size_counts_the_overhead_of_every_frame() {
        let flow = otg_flow(json!({
            "packet": [
                {"choice": "ethernet", "ethernet": {"src": {"choice": "increment", "increment": {
                    "start": "00:00:00:00:00:00", "step": "00:00:00:00:00:01", "count": 5,
                }}}},
                {"choice": "ipv4", "ipv4": {}},
            ],
            "size": {"fixed": 100},
        }));
        // 5 frames of 96 bytes, each with 48 bytes of overhead.
        assert_eq!(
            FlowConfig::try_from(flow).unwrap().table_bytes().unwrap(),
            720
        );
    }

    fn increment_size(start: u32, end: u32, step: u32) -> serde_json::Value {
        json!({"choice": "increment",
               "increment": {"start": start, "end": end, "step": step}})
    }

    fn mac_counter(count: u32) -> serde_json::Value {
        json!({"choice": "increment", "increment": {
            "start": "00:00:00:00:00:00", "step": "00:00:00:00:00:01", "count": count,
        }})
    }

    fn expand(extra: serde_json::Value) -> Result<TxPattern> {
        FlowConfig::try_from(otg_flow(extra))
            .and_then(|c| c.expand(Arc::new(PortCounters::new()), None, None))
    }

    fn built(flow: &FlowConfig, signature: Option<Signature>) -> Vec<Vec<u8>> {
        let frames = flow.frames(signature).unwrap();
        frames.iter().map(TxFrame::to_bytes).collect()
    }

    fn frames(pattern: &TxPattern) -> Vec<Vec<u8>> {
        (0..pattern.frame_count())
            .map(|i| pattern.frame_at(i))
            .collect()
    }

    #[test]
    fn increment_sizes_are_combined_with_the_header_cycle() {
        let pattern = expand(json!({
            "packet": [
                {"choice": "ethernet", "ethernet": {"src": mac_counter(4)}},
                {"choice": "ipv4", "ipv4": {}},
            ],
            "size": increment_size(64, 70, 3),
        }))
        .unwrap();

        let frames = frames(&pattern);
        let lengths: Vec<usize> = frames.iter().map(Vec::len).collect();
        assert_eq!(lengths, [60, 63, 66].repeat(4));
        // The last octet of the source MAC keeps its own cycle.
        let macs: Vec<u8> = frames.iter().map(|f| f[11]).collect();
        assert_eq!(macs, [0, 1, 2, 3].repeat(3));
    }

    #[test]
    fn a_cycle_of_sizes_and_headers_above_the_limit_is_an_error() {
        let msg = expand(json!({
            "packet": [
                {"choice": "ethernet", "ethernet": {"src": mac_counter(65536)}},
                {"choice": "ipv4", "ipv4": {}},
            ],
            "size": increment_size(64, 66, 1),
        }))
        .unwrap_err()
        .to_string();
        assert!(msg.contains("196608 exceeds the limit of 65536"), "{msg}");

        let mut flow = base_flow(vec![
            ethernet([0; 6], [0xFF; 6]),
            ResolvedHeader::Ipv4 {
                src: Pattern::Value(Ipv4Addr::UNSPECIFIED),
                dst: Pattern::Value(Ipv4Addr::UNSPECIFIED),
                ttl: Pattern::Value(64),
                protocol: Pattern::Value(17),
            },
        ]);
        flow.size = FrameSize::Increment {
            start: 64,
            end: u32::MAX,
            step: 1,
        };
        let msg = flow.table_bytes().unwrap_err().to_string();
        assert!(msg.contains("exceeds the limit of 65536"), "{msg}");
    }

    #[test]
    fn random_sizes_fill_a_long_table_that_keeps_the_header_cycle() {
        let extra = json!({
            "packet": [
                {"choice": "ethernet", "ethernet": {"src": mac_counter(5)}},
                {"choice": "ipv4", "ipv4": {}},
            ],
            "size": {"choice": "random", "random": {"min": 64, "max": 1000}},
        });
        let first = frames(&expand(extra.clone()).unwrap());

        assert_eq!(first.len(), 4100);
        assert!(first.iter().all(|f| (60..=996).contains(&f.len())));
        let macs: Vec<u8> = first.iter().map(|f| f[11]).collect();
        assert_eq!(macs, [0, 1, 2, 3, 4].repeat(820));
        // Each expansion draws anew.
        let lengths = |frames: &[Vec<u8>]| frames.iter().map(Vec::len).collect::<Vec<_>>();
        let second = frames(&expand(extra).unwrap());
        assert_ne!(lengths(&first), lengths(&second));
    }

    #[test]
    fn weighted_sizes_are_in_the_table_in_their_shares() {
        let pattern = expand(json!({"size": {"choice": "weight_pairs"}})).unwrap();
        let frames = frames(&pattern);
        assert_eq!(frames.len(), 4096);
        for (len, share) in [(60, 2389), (566, 1365), (1514, 341)] {
            let count = frames.iter().filter(|f| f.len() == len).count();
            assert!((share..=share + 1).contains(&count), "{len}: {count}");
        }
    }

    /// One's complement sum of the 16-bit words, 0xffff for a header with a
    /// right checksum.
    fn ones_complement_sum(bytes: &[u8]) -> u16 {
        let sum = bytes.chunks(2).fold(0u32, |sum, w| {
            sum + u32::from(u16::from_be_bytes([w[0], w[1]]))
        });
        let folded = (sum & 0xffff) + (sum >> 16);
        ((folded & 0xffff) + (folded >> 16)) as u16
    }

    #[test]
    fn the_ip_header_of_every_frame_matches_its_size() {
        for l3 in ["ipv4", "ipv6"] {
            for vlan in [false, true] {
                let mut packet = vec![json!({"choice": "ethernet"})];
                if vlan {
                    packet.push(json!({"choice": "vlan", "vlan": {}}));
                }
                packet.push(json!({"choice": l3, l3: {}}));
                let pattern = expand(json!({
                    "packet": packet,
                    "size": increment_size(100, 1500, 700),
                }))
                .unwrap();

                let l2_len = 14 + if vlan { 4 } else { 0 };
                let frames = frames(&pattern);
                let lengths: Vec<usize> = frames.iter().map(Vec::len).collect();
                assert_eq!(lengths, [96, 796, 1496], "{l3}, vlan: {vlan}");
                for frame in frames {
                    let ip = &frame[l2_len..];
                    if l3 == "ipv4" {
                        let total = u16::from_be_bytes([ip[2], ip[3]]);
                        assert_eq!(usize::from(total), ip.len(), "vlan: {vlan}");
                        assert_eq!(ones_complement_sum(&ip[..20]), 0xffff, "vlan: {vlan}");
                    } else {
                        let payload = u16::from_be_bytes([ip[4], ip[5]]);
                        assert_eq!(usize::from(payload), ip.len() - 40, "vlan: {vlan}");
                    }
                }
            }
        }
    }

    #[test]
    fn arp_ignores_every_kind_of_size() {
        for size in [
            increment_size(64, 1518, 1),
            json!({"choice": "random"}),
            json!({"choice": "weight_pairs"}),
            // Too small for anything with headers.
            json!({"fixed": 1}),
        ] {
            let pattern = expand(json!({
                "packet": [{"choice": "ethernet"}, {"choice": "arp", "arp": {}}],
                "size": size.clone(),
            }))
            .unwrap();
            let lengths: Vec<usize> = frames(&pattern).iter().map(Vec::len).collect();
            assert_eq!(lengths, [42], "{size}");
        }
    }

    #[test]
    fn the_smallest_size_that_can_occur_must_hold_the_headers() {
        // 14 of Ethernet, 20 of IPv4 and 4 of FCS.
        let sizes = |smallest: u32| {
            [
                increment_size(smallest, 100, 1),
                json!({"choice": "random", "random": {"min": smallest, "max": 100}}),
                json!({"choice": "weight_pairs", "weight_pairs": {
                    "choice": "custom", "custom": [{"size": 100}, {"size": smallest}],
                }}),
            ]
        };
        for size in sizes(38) {
            expand(json!({"size": size.clone()})).unwrap_or_else(|e| panic!("{size}: {e}"));
        }
        for size in sizes(37) {
            let msg = expand(json!({"size": size.clone()}))
                .expect_err(&size.to_string())
                .to_string();
            assert!(msg.contains("size (37) is too small"), "{size}: {msg}");
        }
        // A pair of weight 0 never occurs.
        expand(json!({"size": {"choice": "weight_pairs", "weight_pairs": {
            "choice": "custom", "custom": [{"size": 100}, {"size": 1, "weight": 0}],
        }}}))
        .unwrap();
    }

    #[test]
    fn table_size_of_varying_sizes_is_that_of_the_frames() {
        let table = |size: &serde_json::Value| {
            let flow = otg_flow(json!({
                "packet": [
                    {"choice": "ethernet", "ethernet": {"src": mac_counter(5)}},
                    {"choice": "ipv4", "ipv4": {}},
                ],
                "size": size,
            }));
            let flow = FlowConfig::try_from(flow).unwrap();
            let pattern = flow
                .expand(Arc::new(PortCounters::new()), None, None)
                .unwrap();
            let bytes: u64 = frames(&pattern)
                .iter()
                .map(|f| f.len() as u64 + FRAME_OVERHEAD)
                .sum();
            (flow.table_bytes().unwrap(), bytes)
        };
        for size in [
            json!({"fixed": 100}),
            // 4 sizes, so 20 frames, and a step over the end.
            increment_size(64, 100, 11),
            json!({"choice": "weight_pairs"}),
            json!({"choice": "weight_pairs", "weight_pairs": {"predefined": "tcp_imix"}}),
        ] {
            let (computed, built) = table(&size);
            assert_eq!(computed, built, "{size}");
        }
        let (computed, built) = table(&json!({"choice": "random"}));
        // The largest size for each of the 4100 frames.
        assert_eq!(computed, 4100 * (1514 + FRAME_OVERHEAD));
        assert!(built <= computed);
    }

    #[test]
    fn a_percentage_rate_is_resolved_with_the_link_speed() {
        let flow = otg_flow(json!({"rate": {"choice": "percentage", "percentage": 25}}));
        let flow = FlowConfig::try_from(flow).unwrap();
        assert!(flow.needs_link_speed());
        let pattern = flow
            .expand(Arc::new(PortCounters::new()), None, Some(10_000))
            .unwrap();
        assert_eq!(pattern.rate(), Some(Rate::LineBps(2_500_000_000)));

        let msg = flow
            .expand(Arc::new(PortCounters::new()), None, None)
            .unwrap_err();
        let msg = format!("{msg:#}");
        for part in ["flow \"f1\"", "port \"p1\"", "link speed", "link is down"] {
            assert!(msg.contains(part), "{msg}");
        }
    }

    #[test]
    fn a_flow_with_an_absolute_rate_needs_no_link_speed() {
        for extra in [json!({}), json!({"rate": {"choice": "mbps"}})] {
            let flow = FlowConfig::try_from(otg_flow(extra)).unwrap();
            assert!(!flow.needs_link_speed());
        }
    }

    fn burst_flow(burst: serde_json::Value) -> FlowConfig {
        let flow = otg_flow(json!({"duration": {"choice": "burst", "burst": burst}}));
        FlowConfig::try_from(flow).unwrap()
    }

    #[test]
    fn bursts_are_set_on_the_pattern_with_their_total_count() {
        let flow = burst_flow(json!({"bursts": 3, "packets": 7,
            "inter_burst_gap": {"choice": "nanoseconds", "nanoseconds": 500}}));
        assert!(!flow.needs_link_speed());
        let pattern = flow
            .expand(Arc::new(PortCounters::new()), None, None)
            .unwrap();
        assert_eq!(pattern.count(), TxCount::Fixed(21));
        assert_eq!(
            pattern.burst(),
            Some((7, std::time::Duration::from_nanos(500)))
        );

        let endless = burst_flow(json!({"packets": 7}));
        let pattern = endless
            .expand(Arc::new(PortCounters::new()), None, None)
            .unwrap();
        assert_eq!(pattern.count(), TxCount::Continuous);
    }

    #[test]
    fn a_gap_in_bytes_is_resolved_with_the_link_speed() {
        let flow = burst_flow(json!({"inter_burst_gap": {"bytes": 1250}}));
        assert!(flow.needs_link_speed());
        let pattern = flow
            .expand(Arc::new(PortCounters::new()), None, Some(100))
            .unwrap();
        assert_eq!(
            pattern.burst(),
            Some((1, std::time::Duration::from_micros(100)))
        );
        let err = flow
            .expand(Arc::new(PortCounters::new()), None, None)
            .unwrap_err();
        let msg = format!("{err:#}");
        for part in ["flow \"f1\"", "port \"p1\"", "link speed"] {
            assert!(msg.contains(part), "{msg}");
        }
    }

    #[test]
    fn a_flow_without_a_size_expands_to_64_byte_frames_with_fcs() {
        let pattern = FlowConfig::try_from(otg_flow(json!({})))
            .and_then(|c| c.expand(Arc::new(PortCounters::new()), None, None))
            .unwrap();
        assert_eq!(pattern.frame_at(0).len(), 60);
    }

    fn received_by(rx_names: &[&str], extra: serde_json::Value) -> FlowConfig {
        let mut flow = otg_flow(extra);
        flow.tx_rx.port.as_mut().unwrap().rx_names =
            rx_names.iter().map(|n| n.to_string()).collect();
        FlowConfig::try_from(flow).unwrap()
    }

    fn packet(vlan: bool, l3: &str, l3_fields: serde_json::Value) -> serde_json::Value {
        let mut packet = vec![json!({"choice": "ethernet"})];
        if vlan {
            packet.push(json!({"choice": "vlan", "vlan": {}}));
        }
        packet.push(json!({"choice": l3, l3: l3_fields}));
        json!(packet)
    }

    #[test]
    fn every_frame_of_a_flow_with_rx_names_is_signed() {
        for l3 in ["ipv4", "ipv6", "arp"] {
            for vlan in [false, true] {
                let extra = json!({
                    "packet": packet(vlan, l3, json!({})),
                    "size": increment_size(100, 300, 100),
                });
                let flow = received_by(&["p2"], extra);

                let frames = built(&flow, SIGNATURE);
                let pattern = flow
                    .expand(Arc::new(PortCounters::new()), SIGNATURE, None)
                    .unwrap();

                let l2 = 14 + if vlan { 4 } else { 0 };
                let lengths: Vec<usize> = frames.iter().map(Vec::len).collect();
                if l3 == "arp" {
                    assert_eq!(lengths, [l2 + 28 + 6], "vlan: {vlan}");
                } else {
                    assert_eq!(lengths, [96, 196, 296], "{l3}, vlan: {vlan}");
                }
                for (i, frame) in frames.iter().enumerate() {
                    assert_eq!(
                        frame[frame.len() - 6..],
                        [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6],
                        "{l3}, vlan: {vlan}, frame {i}"
                    );
                    assert_eq!(pattern.frame_at(i).len(), frame.len());
                    assert_eq!(
                        pattern.frame_at(i)[frame.len() - 6..],
                        frame[frame.len() - 6..]
                    );
                }
            }
        }
    }

    #[test]
    fn without_a_signature_the_payload_of_the_frames_is_left_as_it_is() {
        let flow = received_by(&[], json!({}));

        let expected = StreamSpec {
            src_mac: MacAddr::new([0; 6]),
            dst_mac: MacAddr::new([0; 6]),
            vlan: None,
            l3: L3Spec::Ipv4 {
                src: Ipv4Addr::UNSPECIFIED,
                dst: Ipv4Addr::UNSPECIFIED,
                ttl: 64,
                protocol: 61,
            },
            payload_len: 26,
            count: 1,
            rate: None,
        };
        let frames = built(&flow, None);

        assert_eq!(frames.len(), 1);
        let built = &frames[0];
        // Whatever the defaults of the header fields are, the payload is
        // zeros and nothing follows it.
        assert_eq!(built.len(), expected.frame_len());
        assert_eq!(built[34..], [0; 26]);

        let arp = received_by(&[], json!({"packet": packet(false, "arp", json!({}))}));
        assert_eq!(arp.frames(None).unwrap()[0].len(), 42);
    }

    #[test]
    fn a_flow_with_rx_names_needs_room_for_the_signature() {
        // FCS, headers and signature.
        for (vlan, l3, smallest) in [
            (false, "ipv4", 44),
            (true, "ipv4", 48),
            (false, "ipv6", 64),
            (true, "ipv6", 68),
        ] {
            let flow = |size: serde_json::Value, rx_names: &[&str]| {
                let extra = json!({"packet": packet(vlan, l3, json!({})), "size": size});
                received_by(rx_names, extra)
            };
            let outcome = |flow: FlowConfig| {
                let table = flow.table_bytes().map(drop);
                let signature = SIGNATURE.filter(|_| !flow.rx_names.is_empty());
                let frames = flow.frames(signature).map(drop);
                assert_eq!(table.is_ok(), frames.is_ok(), "{l3}, vlan: {vlan}");
                frames.map_err(|e| e.to_string())
            };

            for size in [json!({"fixed": smallest}), increment_size(smallest, 100, 1)] {
                assert_eq!(outcome(flow(size, &["p2"])), Ok(()), "{l3}, vlan: {vlan}");
            }
            let small = smallest - 1;
            for size in [json!({"fixed": small}), increment_size(small, 100, 1)] {
                assert_eq!(
                    outcome(flow(size.clone(), &["p2"])),
                    Err(format!(
                        "flow \"f1\": size {small} leaves no room for the signature that \
                         counts received frames; use at least {smallest}, or leave out \
                         \"rx_names\""
                    )),
                    "{l3}, vlan: {vlan}, {size}"
                );
                assert_eq!(outcome(flow(size, &[])), Ok(()), "{l3}, vlan: {vlan}");
            }
            // Too small for the headers is reported as before.
            let msg = outcome(flow(json!({"fixed": 20}), &["p2"])).unwrap_err();
            assert!(msg.contains("too small for its headers"), "{msg}");
        }
    }

    #[test]
    fn the_table_of_a_signed_arp_flow_counts_the_signature() {
        for (vlan, rx_names, len) in [
            (false, &["p2"][..], 48),
            (true, &["p2"][..], 52),
            (false, &[][..], 42),
        ] {
            let flow = received_by(rx_names, json!({"packet": packet(vlan, "arp", json!({}))}));

            assert_eq!(
                flow.table_bytes().unwrap(),
                len + FRAME_OVERHEAD,
                "vlan: {vlan}, {rx_names:?}"
            );
            let signature = SIGNATURE.filter(|_| !rx_names.is_empty());
            assert_eq!(flow.frames(signature).unwrap()[0].len() as u64, len);
        }
    }

    #[test]
    fn the_frames_of_a_table_keep_their_headers_and_signature_but_no_payload() {
        let extra = json!({
            "packet": packet(true, "ipv4", json!({})),
            "size": {"choice": "fixed", "fixed": 1522},
        });
        let frames = received_by(&["p2"], extra).frames(SIGNATURE).unwrap();

        assert_eq!(frames[0].len(), 1518);
        // 14 of Ethernet, 4 of the VLAN tag, 20 of IPv4 and 6 of signature.
        assert!(frames[0].stored_len() <= 44, "{}", frames[0].stored_len());
    }

    #[test]
    fn a_table_has_room_for_its_frames_and_no_more() {
        for l3 in ["ipv4", "ipv6", "arp"] {
            let flow = otg_flow(json!({"packet": [
                {"choice": "ethernet", "ethernet": {"src": mac_counter(5)}},
                {"choice": l3, l3: {}},
            ]}));
            let flow = FlowConfig::try_from(flow).unwrap();

            let frames = flow.frames(None).unwrap();
            let pattern = flow
                .expand(Arc::new(PortCounters::new()), None, None)
                .unwrap();

            assert_eq!((frames.len(), frames.capacity()), (5, 5), "{l3}");
            assert_eq!(pattern.table_capacity(), 5, "{l3}");
        }
    }

    #[test]
    fn a_signature_is_refused_where_it_does_not_fit_the_flow() {
        for (rx_names, signature) in [(&["p2"][..], None), (&[][..], SIGNATURE)] {
            let flow = received_by(rx_names, json!({}));

            let frames = flow.frames(signature).unwrap_err();
            let pattern = flow
                .expand(Arc::new(PortCounters::new()), signature, None)
                .unwrap_err();

            for error in [frames, pattern] {
                let msg = error.to_string();
                assert!(msg.contains("flow \"f1\""), "{msg}");
                assert!(msg.contains("signature"), "{msg}");
            }
        }
    }
}
