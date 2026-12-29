//! Decisions about flows that depend on what is currently transmitting.
//! Nothing here touches DPDK or changes the daemon's state.

use std::{
    collections::{BTreeMap, HashMap},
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
/// flows in addition to the ones already running on the same ports.
pub fn plan_start(
    target: &[String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, Arc<PortCounters>>,
) -> Result<Vec<PortStart>> {
    // The Tx worker sends its flows one after another, so keep the order of
    // the request (first occurrence of each name).
    let mut started: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for name in target {
        let tx_name = parse_flow(flows, name)?.tx_name;
        let port_flows = started.entry(tx_name).or_default();
        if !port_flows.contains(&name) {
            port_flows.push(name);
        }
    }
    started
        .into_iter()
        .map(|(port, started)| plan_port(port, &started, running, flows, counters))
        .collect()
}

fn parse_flow(flows: &HashMap<String, model::Flow>, name: &str) -> Result<FlowConfig> {
    let flow = flows
        .get(name)
        .with_context(|| format!("no such flow {name:?}"))?;
    FlowConfig::try_from(flow.clone())
}

fn plan_port(
    port: String,
    started: &[&String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, Arc<PortCounters>>,
) -> Result<PortStart> {
    let flow_names: Vec<String> = running
        .get(port.as_str())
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
        let pattern = parse_flow(flows, name)?
            .expand(flow_counters)
            .with_context(|| format!("flow {name:?}"))?;
        patterns.push(pattern);
    }
    Ok(PortStart {
        port,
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

        let plan = plan_start(&names(&["f3", "f2"]), &running, &current, &old).unwrap();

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
        let Err(err) = plan_start(&names(&["f2", "f3"]), &running, &current, &old) else {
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

        let plan = plan_start(&names(&["z", "a"]), &running, &current, &HashMap::new()).unwrap();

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

        let plan = plan_start(&names(&["a"]), &running, &current, &counters(&["z", "m"])).unwrap();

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

        let plan = plan_start(&names(&["z"]), &running, &current, &old).unwrap();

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
