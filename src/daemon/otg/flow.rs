//! Turns a parsed OTG [`model::Flow`] into a [`TxPattern`]: a
//! precomputed cycle of on-wire frames plus a duration and rate. The
//! actual frame bytes are built by [`StreamSpec::build_frame`], which
//! is otherwise untouched (and still used, unmodified, by one-shot
//! mode) -- daemon mode just calls it once per position of the
//! combined pattern cycle instead of once per stream.

use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};

use crate::{
    daemon::otg::{
        model::{self, ResolvedHeader},
        pattern::{self, MAX_PATTERN_PERIOD, Pattern, PatternStep, Resolved},
    },
    proto::{
        arp::{ArpHdr, ArpOp},
        ether::{EtherHdr, FCS_LEN, MacAddr},
        ipv4::Ipv4Hdr,
        ipv6::Ipv6Hdr,
        stream::{L3Spec, Rate, StreamSpec},
        vlan::{VlanId, VlanTag},
    },
    worker::{
        stats::PortCounters,
        tx::{TxCount, TxPattern},
    },
};

/// A validated OTG `Flow`, resolved enough to know which port it
/// transmits from but not yet expanded into frames (that happens in
/// [`FlowConfig::expand`], once per `traffic.flow_transmit` start).
pub struct FlowConfig {
    pub name: String,
    pub tx_name: String,
    pub rx_names: Vec<String>,
    headers: Vec<ResolvedHeader>,
    /// On-wire frame length, FCS included.
    size_with_fcs: u32,
    rate: Option<Rate>,
    count: TxCount,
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
        let headers = f
            .packet
            .into_iter()
            .map(ResolvedHeader::try_from)
            .collect::<Result<Vec<_>>>()
            .with_context(|| format!("flow {:?}", f.name))?;
        let rate = f.rate.map(Rate::try_from).transpose()?;
        let count = f
            .duration
            .map(TxCount::try_from)
            .transpose()?
            .unwrap_or(TxCount::Continuous);
        let size_with_fcs = f
            .size
            .unwrap_or(model::Size {
                choice: "fixed".into(),
                fixed: None,
            })
            .fixed_len()?;
        Ok(Self {
            name: f.name,
            tx_name: port.tx_name,
            rx_names: port.rx_names,
            headers,
            size_with_fcs,
            rate,
            count,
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
    /// Number of frames: the combined cycle of every field.
    period: u64,
    /// Length of each frame, FCS excluded.
    frame_len: usize,
    /// Dummy payload after the IP header (0 for ARP).
    payload_len: usize,
}

/// Memory a frame of the table takes beyond its bytes: the `Vec` header
/// (24), plus the allocator's chunk header and rounding (under 24).
const FRAME_OVERHEAD: u64 = 48;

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
    /// Resolves one field, naming the flow if that fails.
    fn resolve<T: PatternStep>(&self, pattern: &Pattern<T>) -> Result<Resolved<T>> {
        pattern
            .resolve()
            .with_context(|| format!("flow {:?}", self.name))
    }

    /// Estimated memory of the frame table [`Self::expand`] builds.
    pub fn table_bytes(&self) -> Result<u64> {
        let shape = self.shape()?;
        // Cannot overflow: both the cycle and the frame length are limited.
        Ok(shape.period * (shape.frame_len as u64 + FRAME_OVERHEAD))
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
        // Flow.size does not apply to ARP, whose length is fixed (matching
        // the one-shot [[tx.streams]] behavior, where payload_len is likewise
        // ignored).
        let (l3_len, payload_len) = match l3 {
            ResolvedHeader::Arp { .. } => (ArpHdr::LEN, 0),
            _ => {
                let hdr_len = match l3 {
                    ResolvedHeader::Ipv4 { .. } => Ipv4Hdr::LEN,
                    _ => Ipv6Hdr::LEN,
                };
                let payload_len = (self.size_with_fcs as usize)
                    .checked_sub(FCS_LEN + l2_len + hdr_len)
                    .with_context(|| {
                        format!(
                            "flow {:?}: size.fixed ({}) is too small for its headers",
                            self.name, self.size_with_fcs
                        )
                    })?;
                (hdr_len + payload_len, payload_len)
            }
        };

        Ok(Shape {
            dst,
            src,
            vlan_id,
            l3,
            period,
            frame_len: l2_len + l3_len,
            payload_len,
        })
    }

    /// Builds the precomputed frame cycle and wraps it, together with
    /// this flow's rate/duration, into a [`TxPattern`] ready to hand to
    /// a `TxWorker`.
    pub fn expand(&self, flow_counters: Arc<PortCounters>) -> Result<TxPattern> {
        let Shape {
            dst,
            src,
            vlan_id,
            l3,
            period,
            payload_len,
            ..
        } = self.shape()?;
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

        let frames: Vec<Vec<u8>> = match l3 {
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
                (0..period)
                    .map(|i| {
                        let i = i as usize;
                        build(
                            src_r.at(i),
                            dst_r.at(i),
                            vlan_id_r.as_ref().map(|v| v.at(i)),
                            L3Spec::Ipv4 {
                                src: ip_src_r.at(i),
                                dst: ip_dst_r.at(i),
                                ttl: ttl_r.at(i),
                                protocol: proto_r.at(i),
                            },
                            payload_len,
                        )
                    })
                    .collect()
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
                (0..period)
                    .map(|i| {
                        let i = i as usize;
                        build(
                            src_r.at(i),
                            dst_r.at(i),
                            vlan_id_r.as_ref().map(|v| v.at(i)),
                            L3Spec::Ipv6 {
                                src: ip_src_r.at(i),
                                dst: ip_dst_r.at(i),
                                hop_limit: hop_r.at(i),
                                next_header: next_r.at(i),
                            },
                            payload_len,
                        )
                    })
                    .collect()
            }
            ResolvedHeader::Arp {
                operation,
                sender_protocol_addr,
                target_protocol_addr,
            } => {
                let op_r = self.resolve(operation)?;
                let sender_r = self.resolve(sender_protocol_addr)?;
                let target_r = self.resolve(target_protocol_addr)?;
                (0..period)
                    .map(|i| -> Result<Vec<u8>> {
                        let i = i as usize;
                        let op = match op_r.at(i) {
                            1 => ArpOp::REQUEST,
                            2 => ArpOp::REPLY,
                            other => bail!(
                                "flow {:?}: unsupported arp operation {other} (expected 1=request or 2=reply)",
                                self.name
                            ),
                        };
                        Ok(build(
                            src_r.at(i),
                            dst_r.at(i),
                            vlan_id_r.as_ref().map(|v| v.at(i)),
                            L3Spec::Arp {
                                op,
                                sender_ip: sender_r.at(i),
                                target_ip: target_r.at(i),
                            },
                            payload_len,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?
            }
            ResolvedHeader::Ethernet { .. } | ResolvedHeader::Vlan { .. } => unreachable!(
                "ethernet/vlan headers are consumed above, never seen as the l3 header"
            ),
        };

        Ok(TxPattern::cycle(
            frames,
            self.count,
            self.rate,
            flow_counters,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use serde_json::json;

    use super::*;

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
            size_with_fcs: 64,
            rate: None,
            count: TxCount::Fixed(1),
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
        let pattern = flow.expand(Arc::new(PortCounters::new())).unwrap();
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
        let pattern = flow.expand(Arc::new(PortCounters::new())).unwrap();
        // src cycles over 4 values, everything else is fixed: period 4.
        assert_eq!(pattern.frame_count(), 4);
    }

    #[test]
    fn rejects_a_flow_without_an_l3_header() {
        let flow = base_flow(vec![ethernet([0; 6], [0xFF; 6])]);
        let err = flow.expand(Arc::new(PortCounters::new())).unwrap_err();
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
        flow.size_with_fcs = 1;
        let err = flow.expand(Arc::new(PortCounters::new())).unwrap_err();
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
    fn parsing_limits_size_fixed_to_what_a_port_sends() {
        FlowConfig::try_from(otg_flow(json!({"size": {"fixed": 1522}}))).unwrap();
        for size in [1523, 65540, 70000] {
            let msg = parse_error(json!({"size": {"fixed": size}}));
            assert!(msg.contains(&size.to_string()), "{msg}");
            assert!(msg.contains("1522"), "{msg}");
        }
        // ARP ignores the size, but the limit still applies.
        let msg = parse_error(json!({
            "packet": [{"choice": "ethernet"}, {"choice": "arp", "arp": {}}],
            "size": {"fixed": 1523},
        }));
        assert!(msg.contains("1522"), "{msg}");
    }

    #[test]
    fn parsing_rejects_an_unsupported_size_choice() {
        let msg = parse_error(json!({"size": {"choice": "increment"}}));
        assert!(msg.contains("\"increment\" is not supported"), "{msg}");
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
                    .and_then(|c| c.expand(Arc::new(PortCounters::new())))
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
            let Err(err) =
                FlowConfig::try_from(flow).and_then(|c| c.expand(Arc::new(PortCounters::new())))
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
            .and_then(|c| c.expand(Arc::new(PortCounters::new())))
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
                .and_then(|c| c.expand(Arc::new(PortCounters::new())))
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
                    let pattern = flow.expand(Arc::new(PortCounters::new())).unwrap();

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

    #[test]
    fn a_flow_without_a_size_expands_to_64_byte_frames_with_fcs() {
        let pattern = FlowConfig::try_from(otg_flow(json!({})))
            .and_then(|c| c.expand(Arc::new(PortCounters::new())))
            .unwrap();
        assert_eq!(pattern.frame_at(0).len(), 60);
    }
}
