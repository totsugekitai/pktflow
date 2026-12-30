//! Decisions about flows that depend on what is currently transmitting, and
//! the resolution of requested names (used for ports too). Nothing here
//! touches DPDK or changes the daemon's state.

use std::{
    collections::{BTreeMap, HashMap, HashSet, btree_map::Entry},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};

use crate::{
    daemon::otg::{flow::FlowConfig, model},
    worker::{stats::PortCounters, tx::TxPattern},
};

/// Every existing port, with the flows in its running Tx worker (empty if
/// none is running).
pub type RunningFlows<'a> = BTreeMap<&'a str, &'a [String]>;

/// Resolves the names of a request against the `existing` ones: an empty
/// request means all of them, otherwise each requested name once, in first
/// occurrence order. `kind` names the things in the error message.
pub fn resolve_names<V>(
    kind: &str,
    requested: &[String],
    existing: &HashMap<String, V>,
) -> Result<Vec<String>> {
    if requested.is_empty() {
        return Ok(existing.keys().cloned().collect());
    }
    let mut seen = HashSet::new();
    requested
        .iter()
        .filter(|name| seen.insert(name.as_str()))
        .map(|name| {
            ensure!(existing.contains_key(name), "no such {kind} {name:?}");
            Ok(name.clone())
        })
        .collect()
}

/// Rejects a new flow configuration that would pull a running flow out
/// from under its Tx worker.
pub fn check_running_flows(
    running: &RunningFlows,
    current: &HashMap<String, model::Flow>,
    new: &HashMap<String, model::Flow>,
) -> Result<()> {
    for (port, names) in running {
        for name in *names {
            ensure!(
                new.get(name)
                    .is_some_and(|flow| current.get(name) == Some(flow)),
                "flow {name:?} is transmitting on port {port:?}; \
                 stop the flows of that port before changing or removing it"
            );
        }
    }
    Ok(())
}

/// The Tx worker to (re)start on one port.
pub struct PortStart {
    pub port: String,
    /// The flows of the combined stream, in the order of `patterns`.
    pub flow_names: Vec<String>,
    pub patterns: Vec<TxPattern>,
    /// Flows that start counting from zero, with the counters their
    /// patterns update.
    pub new_counters: Vec<(String, Arc<PortCounters>)>,
}

/// Plans the Tx workers, in port name order, that transmit the `target`
/// flows in addition to the ones already running on the same ports. Fails,
/// before expanding any flow, if the frame tables of all flows then running
/// on any port would take more than `limit` bytes.
pub fn plan_start(
    target: &[String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, Arc<PortCounters>>,
    limit: u64,
) -> Result<Vec<PortStart>> {
    // The Tx worker sends its flows one after another, so keep the order of
    // the request (first occurrence of each name).
    let mut started: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    // Every flow that will be running after the start, each once.
    let mut parsed: BTreeMap<&str, FlowConfig> = BTreeMap::new();
    for name in target.iter().chain(running.values().copied().flatten()) {
        if let Entry::Vacant(entry) = parsed.entry(name) {
            entry.insert(parse_flow(flows, name)?);
        }
    }
    check_table_size(&parsed, limit)?;
    for name in target {
        let tx_name = parsed[name.as_str()].tx_name.as_str();
        let port_flows = started.entry(tx_name).or_default();
        if !port_flows.contains(&name) {
            port_flows.push(name);
        }
    }
    started
        .into_iter()
        .map(|(port, started)| plan_port(port, &started, running, &parsed, counters))
        .collect()
}

fn parse_flow(flows: &HashMap<String, model::Flow>, name: &str) -> Result<FlowConfig> {
    let flow = flows
        .get(name)
        .with_context(|| format!("no such flow {name:?}"))?;
    FlowConfig::try_from(flow.clone())
}

/// Rejects flows whose frame tables together exceed `limit` bytes.
fn check_table_size(flows: &BTreeMap<&str, FlowConfig>, limit: u64) -> Result<()> {
    let needed = flows.values().try_fold(0u64, |sum, flow| {
        sum.checked_add(flow.table_bytes()?)
            .context("the size of the frame tables does not fit in u64")
    })?;
    ensure!(
        needed <= limit,
        "the frame tables of the running flows would need {needed} bytes, more than the \
         limit of {limit} bytes; stop flows or reduce their pattern counts or sizes"
    );
    Ok(())
}

fn plan_port(
    port: &str,
    started: &[&String],
    running: &RunningFlows,
    parsed: &BTreeMap<&str, FlowConfig>,
    counters: &HashMap<String, Arc<PortCounters>>,
) -> Result<PortStart> {
    let flow_names: Vec<String> = running
        .get(port)
        .with_context(|| format!("no port {port:?}"))?
        .iter()
        .filter(|n| !started.contains(n))
        .chain(started.iter().copied())
        .cloned()
        .collect();
    let mut patterns = Vec::with_capacity(flow_names.len());
    let mut new_counters = Vec::new();
    for name in &flow_names {
        let kept = counters.get(name).filter(|_| !started.contains(&name));
        let flow_counters = match kept {
            Some(c) => c.clone(),
            None => {
                let fresh = Arc::new(PortCounters::new());
                new_counters.push((name.clone(), fresh.clone()));
                fresh
            }
        };
        patterns.push(parsed[name.as_str()].expand(flow_counters)?);
    }
    Ok(PortStart {
        port: port.to_string(),
        flow_names,
        patterns,
        new_counters,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn flow(name: &str, tx: &str, pps: u64) -> model::Flow {
        serde_json::from_value(json!({
            "name": name,
            "tx_rx": {"choice": "port", "port": {"tx_name": tx}},
            "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {}}],
            "rate": {"choice": "pps", "pps": pps},
        }))
        .unwrap()
    }

    fn flows(list: &[model::Flow]) -> HashMap<String, model::Flow> {
        list.iter().map(|f| (f.name.clone(), f.clone())).collect()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn repeated_names_resolve_once_in_first_occurrence_order() {
        let existing = HashMap::from([("a".to_string(), ()), ("b".to_string(), ())]);
        for (requested, expected) in [
            (&["a", "b", "a"][..], ["a", "b"]),
            (&["b", "a", "b", "b"][..], ["b", "a"]),
        ] {
            let resolved = resolve_names("flow", &names(requested), &existing).unwrap();
            assert_eq!(resolved, names(&expected));
        }
    }

    #[test]
    fn an_empty_request_resolves_to_every_name() {
        let existing = HashMap::from([("a".to_string(), ()), ("b".to_string(), ())]);
        let mut resolved = resolve_names("flow", &[], &existing).unwrap();
        resolved.sort();
        assert_eq!(resolved, names(&["a", "b"]));
    }

    #[test]
    fn an_unknown_name_is_an_error() {
        let existing = HashMap::from([("a".to_string(), ())]);
        for kind in ["flow", "port"] {
            let err = resolve_names(kind, &names(&["a", "x"]), &existing).unwrap_err();
            assert_eq!(err.to_string(), format!("no such {kind} \"x\""));
        }
    }

    fn table_bytes(flow: &model::Flow) -> u64 {
        FlowConfig::try_from(flow.clone())
            .unwrap()
            .table_bytes()
            .unwrap()
    }

    fn sized(name: &str, tx: &str, size: u32) -> model::Flow {
        model::Flow {
            size: Some(model::Size {
                choice: "fixed".into(),
                fixed: Some(size),
            }),
            ..flow(name, tx, 10)
        }
    }

    #[test]
    fn started_flows_are_limited_to_a_total_table_size_across_ports() {
        let on_p2 = names(&["f1"]);
        let idle = names(&[]);
        // f1 runs on p2, which this start does not touch.
        let running = RunningFlows::from([("p1", idle.as_slice()), ("p2", on_p2.as_slice())]);
        let (f1, f2) = (sized("f1", "p2", 1000), sized("f2", "p1", 100));
        let needed = table_bytes(&f1) + table_bytes(&f2);
        let current = flows(&[f1, f2]);
        let start = |limit| plan_start(&names(&["f2"]), &running, &current, &HashMap::new(), limit);

        assert_eq!(start(needed).unwrap().len(), 1);
        let Err(err) = start(needed - 1) else {
            panic!("expected an error");
        };
        let msg = err.to_string();
        assert!(msg.contains(&format!("{needed} bytes")), "{msg}");
        assert!(
            msg.contains(&format!("limit of {} bytes", needed - 1)),
            "{msg}"
        );
    }

    #[test]
    fn the_limit_counts_a_restarted_flow_once() {
        let f1 = names(&["f1"]);
        let running = RunningFlows::from([("p1", f1.as_slice())]);
        let flow = sized("f1", "p1", 100);
        let needed = table_bytes(&flow);
        let current = flows(&[flow]);

        plan_start(&f1, &running, &current, &HashMap::new(), needed).unwrap();
    }

    #[test]
    fn the_limit_is_checked_before_any_flow_is_expanded() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        // Expanding this flow fails on its arp operation.
        let mut bad = flow("f1", "p1", 10);
        bad.packet[1] =
            serde_json::from_value(json!({"choice": "arp", "arp": {"operation": {"value": 3}}}))
                .unwrap();
        let current = flows(&[bad]);
        let start = |limit| {
            let f1 = names(&["f1"]);
            match plan_start(&f1, &running, &current, &HashMap::new(), limit) {
                Ok(_) => panic!("expected an error"),
                Err(e) => format!("{e:#}"),
            }
        };

        assert!(start(u64::MAX).contains("unsupported arp operation"));
        let msg = start(0);
        assert!(msg.contains("limit of 0 bytes"), "{msg}");
    }

    #[test]
    fn a_start_error_names_the_flow_exactly_once() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        let too_small = sized("f1", "p1", 1);
        let with_header = |header: serde_json::Value| {
            let mut flow = flow("f1", "p1", 10);
            flow.packet[1] = serde_json::from_value(header).unwrap();
            flow
        };
        let bad_operation =
            with_header(json!({"choice": "arp", "arp": {"operation": {"value": 3}}}));
        // The cause of this one says nothing about the flow.
        let bad_range = with_header(json!({"choice": "ipv4", "ipv4": {
            "time_to_live": {"choice": "random", "random": {"min": 2, "max": 1}},
        }}));

        for (bad, cause) in [
            (too_small, "too small"),
            (bad_operation, "unsupported arp operation"),
            (bad_range, "must not exceed"),
        ] {
            let current = flows(&[bad]);
            let f1 = names(&["f1"]);
            let Err(err) = plan_start(&f1, &running, &current, &HashMap::new(), u64::MAX) else {
                panic!("{cause}: expected an error");
            };
            let msg = format!("{err:#}");
            assert!(msg.contains(cause), "{msg}");
            assert_eq!(msg.matches("flow \"f1\"").count(), 1, "{msg}");
        }
    }

    #[test]
    fn removing_a_running_flow_is_rejected() {
        let f1 = names(&["f1"]);
        let running = RunningFlows::from([("p1", f1.as_slice())]);
        let err = check_running_flows(&running, &flows(&[flow("f1", "p1", 10)]), &flows(&[]))
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("flow \"f1\""), "{msg}");
        assert!(msg.contains("port \"p1\""), "{msg}");
    }

    #[test]
    fn changing_a_running_flow_is_rejected() {
        let f1 = names(&["f1"]);
        let running = RunningFlows::from([("p1", f1.as_slice())]);
        let current = flows(&[flow("f1", "p1", 10)]);
        // A different rate, and a move to another port.
        for changed in [flow("f1", "p1", 20), flow("f1", "p2", 10)] {
            let err = check_running_flows(&running, &current, &flows(&[changed])).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("flow \"f1\""), "{msg}");
            assert!(msg.contains("port \"p1\""), "{msg}");
        }
    }

    #[test]
    fn unchanged_running_flows_and_changed_stopped_flows_are_accepted() {
        let f1 = names(&["f1"]);
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", f1.as_slice()), ("p2", idle.as_slice())]);
        let current = flows(&[
            flow("f1", "p1", 10),
            flow("f2", "p1", 10),
            flow("f3", "p2", 10),
        ]);
        let new = flows(&[
            flow("f1", "p1", 10),
            flow("f2", "p2", 20),
            flow("f4", "p1", 10),
        ]);
        check_running_flows(&running, &current, &new).unwrap();
    }

    fn counters(list: &[&str]) -> HashMap<String, Arc<PortCounters>> {
        list.iter()
            .map(|s| (s.to_string(), Arc::new(PortCounters::new())))
            .collect()
    }

    /// Port, flow names, and the names getting new counters.
    fn summary(plan: &[PortStart]) -> Vec<(&str, Vec<String>, Vec<String>)> {
        plan.iter()
            .map(|p| {
                let fresh = p.new_counters.iter().map(|(n, _)| n.clone()).collect();
                (p.port.as_str(), p.flow_names.clone(), fresh)
            })
            .collect()
    }

    #[test]
    fn starting_a_flow_joins_the_running_ones_of_its_port() {
        let f1 = names(&["f1"]);
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", f1.as_slice()), ("p2", idle.as_slice())]);
        let current = flows(&[
            flow("f1", "p1", 10),
            flow("f2", "p1", 10),
            flow("f3", "p2", 10),
        ]);
        let old = counters(&["f1", "f2"]);

        let plan = plan_start(&names(&["f3", "f2"]), &running, &current, &old, u64::MAX).unwrap();

        assert_eq!(
            summary(&plan),
            [
                ("p1", names(&["f1", "f2"]), names(&["f2"])),
                ("p2", names(&["f3"]), names(&["f3"])),
            ]
        );
        assert_eq!(plan[0].patterns.len(), 2);
        assert_eq!(plan[1].patterns.len(), 1);
        // f1 keeps counting where it was; f2 starts over.
        assert_eq!(Arc::strong_count(&old["f1"]), 2);
        assert_eq!(Arc::strong_count(&old["f2"]), 1);
        assert_eq!(Arc::strong_count(&plan[0].new_counters[0].1), 2);
    }

    #[test]
    fn restarting_a_running_flow_does_not_duplicate_it() {
        let f1 = names(&["f1"]);
        let running = RunningFlows::from([("p1", f1.as_slice())]);
        let current = flows(&[flow("f1", "p1", 10)]);

        let plan = plan_start(
            &names(&["f1", "f1"]),
            &running,
            &current,
            &counters(&["f1"]),
            u64::MAX,
        )
        .unwrap();

        assert_eq!(summary(&plan), [("p1", names(&["f1"]), names(&["f1"]))]);
        assert_eq!(plan[0].patterns.len(), 1);
    }

    #[test]
    fn starting_a_flow_of_a_missing_port_is_rejected() {
        let current = flows(&[flow("f1", "p1", 10)]);
        let Err(err) = plan_start(
            &names(&["f1"]),
            &RunningFlows::new(),
            &current,
            &HashMap::new(),
            u64::MAX,
        ) else {
            panic!("expected an error");
        };
        assert!(err.to_string().contains("no port \"p1\""), "{err}");
    }

    #[test]
    fn a_flow_that_fails_to_expand_leaves_no_plan() {
        let f1 = names(&["f1"]);
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", f1.as_slice()), ("p2", idle.as_slice())]);
        let mut too_small = flow("f3", "p2", 10);
        too_small.size = Some(model::Size {
            choice: "fixed".into(),
            fixed: Some(1),
        });
        let current = flows(&[flow("f1", "p1", 10), flow("f2", "p1", 10), too_small]);
        let old = counters(&["f1", "f2", "f3"]);

        // p1 expands before p2 fails; nothing of it may survive.
        let Err(err) = plan_start(&names(&["f2", "f3"]), &running, &current, &old, u64::MAX) else {
            panic!("expected an error");
        };

        assert!(format!("{err:#}").contains("flow \"f3\""), "{err:#}");
    }

    #[test]
    fn an_expansion_error_names_the_flow_even_if_its_cause_does_not() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        let mut ranged = flow("f1", "p1", 10);
        ranged.packet[1] = serde_json::from_value(json!({"choice": "ipv4", "ipv4": {
            "time_to_live": {"choice": "random", "random": {"min": 2, "max": 1}},
        }}))
        .unwrap();

        let Err(err) = plan_start(
            &names(&["f1"]),
            &running,
            &flows(&[ranged]),
            &HashMap::new(),
            u64::MAX,
        ) else {
            panic!("expected an error");
        };

        assert!(format!("{err:#}").contains("flow \"f1\""), "{err:#}");
    }

    #[test]
    fn started_flows_keep_the_request_order() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        let current = flows(&[flow("a", "p1", 10), flow("z", "p1", 10)]);

        // The second "z" is dropped: the first occurrence decides its place.
        let plan = plan_start(
            &names(&["z", "a", "z"]),
            &running,
            &current,
            &HashMap::new(),
            u64::MAX,
        )
        .unwrap();

        assert_eq!(plan[0].flow_names, names(&["z", "a"]));
        assert_eq!(plan[0].patterns.len(), 2);
    }

    #[test]
    fn flows_started_together_on_one_port_share_its_worker() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        let current = flows(&[flow("a", "p1", 10), flow("z", "p1", 10)]);

        let plan = plan_start(
            &names(&["z", "a"]),
            &running,
            &current,
            &HashMap::new(),
            u64::MAX,
        )
        .unwrap();

        assert_eq!(
            summary(&plan),
            [("p1", names(&["z", "a"]), names(&["z", "a"]))]
        );
        assert_eq!(plan[0].patterns.len(), 2);
    }

    #[test]
    fn a_new_flow_is_appended_to_the_running_ones_in_their_order() {
        let on_p1 = names(&["z", "m"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("m", "p1", 10),
            flow("z", "p1", 10),
        ]);

        let plan = plan_start(
            &names(&["a"]),
            &running,
            &current,
            &counters(&["z", "m"]),
            u64::MAX,
        )
        .unwrap();

        assert_eq!(
            summary(&plan),
            [("p1", names(&["z", "m", "a"]), names(&["a"]))]
        );
        assert_eq!(plan[0].patterns.len(), 3);
    }

    #[test]
    fn restarting_one_of_several_flows_moves_it_last_and_resets_only_it() {
        let on_p1 = names(&["z", "m"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[flow("m", "p1", 10), flow("z", "p1", 10)]);
        let old = counters(&["z", "m"]);

        let plan = plan_start(&names(&["z"]), &running, &current, &old, u64::MAX).unwrap();

        assert_eq!(summary(&plan), [("p1", names(&["m", "z"]), names(&["z"]))]);
        assert_eq!(plan[0].patterns.len(), 2);
        // m's pattern counts into the existing counters, z's into new ones.
        assert_eq!(Arc::strong_count(&old["m"]), 2);
        assert_eq!(Arc::strong_count(&old["z"]), 1);
        assert_eq!(Arc::strong_count(&plan[0].new_counters[0].1), 2);
    }

    #[test]
    fn a_change_to_a_later_flow_of_a_later_port_is_rejected() {
        let on_p1 = names(&["f1"]);
        let on_p2 = names(&["f2", "f3"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", on_p2.as_slice())]);
        let current = flows(&[
            flow("f1", "p1", 10),
            flow("f2", "p2", 10),
            flow("f3", "p2", 10),
        ]);
        let new = flows(&[
            flow("f1", "p1", 10),
            flow("f2", "p2", 10),
            flow("f3", "p2", 20),
        ]);

        let err = check_running_flows(&running, &current, &new).unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("flow \"f3\""), "{msg}");
        assert!(msg.contains("port \"p2\""), "{msg}");
        // One flow of a port cannot be stopped on its own.
        assert!(msg.contains("stop the flows of that port"), "{msg}");
    }

    #[test]
    fn only_defaults_left_optional_by_parsing_count_as_a_change() {
        let parse = |v: serde_json::Value| -> model::Flow { serde_json::from_value(v).unwrap() };
        let f1 = names(&["f1"]);
        let running = RunningFlows::from([("p1", f1.as_slice())]);
        let check = |current: &model::Flow, new: &model::Flow| {
            check_running_flows(
                &running,
                &flows(std::slice::from_ref(current)),
                &flows(std::slice::from_ref(new)),
            )
        };

        let terse = parse(json!({
            "name": "f1",
            "tx_rx": {"port": {"tx_name": "p1"}},
            "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {
                "src": {"value": "10.0.0.1"},
                "dst": {"choice": "increment",
                        "increment": {"start": "10.0.1.1", "step": "0.0.0.1"}},
            }}],
            "size": {"fixed": 128},
        }));
        // Parsing fills these in, so writing them out changes nothing.
        let spelled_out = parse(json!({
            "name": "f1",
            "tx_rx": {"choice": "port", "port": {"tx_name": "p1", "rx_names": []}},
            "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {
                "src": {"choice": "value", "value": "10.0.0.1"},
                "dst": {"choice": "increment",
                        "increment": {"start": "10.0.1.1", "step": "0.0.0.1", "count": 1}},
            }}],
            "size": {"choice": "fixed", "fixed": 128},
        }));
        // Both are flows that can be started, not merely parsable ones.
        for f in [&terse, &spelled_out] {
            FlowConfig::try_from(f.clone())
                .and_then(|c| c.expand(Arc::new(PortCounters::new())))
                .unwrap();
        }
        check(&terse, &spelled_out).unwrap();

        // An omitted size stays absent, so writing out its default does not
        // compare equal.
        let without_size = model::Flow {
            size: None,
            ..terse.clone()
        };
        let with_default_size = model::Flow {
            size: Some(model::Size {
                choice: "fixed".into(),
                fixed: Some(64),
            }),
            ..terse.clone()
        };
        check(&without_size, &with_default_size).unwrap_err();
    }
}
