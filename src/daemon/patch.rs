//! What the `PATCH` requests make of the stored flows. Each function returns
//! the flows as they are to be, or fails, so that a request that cannot be
//! carried out whole changes nothing.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    config::PortConfig,
    daemon::{
        flows::{
            FlowCounters, PortUpdate, Resources, RunningFlows, check_running_flows, plan_update,
        },
        otg::{model, patch::FlowsUpdate},
        validate_flows,
    },
};

/// The stored flows, by name.
type Flows = HashMap<String, model::Flow>;

/// The flows after `update`, with the listed properties of the given flows
/// replaced by theirs.
pub fn update_flows(
    current: &Flows,
    update: &FlowsUpdate,
    ports: &HashMap<String, PortConfig>,
) -> Result<Flows> {
    // Not left to `validate_flows`: it sees the flows only once each entry has
    // its copy of the stored flow, which can be large and be named very often.
    let mut names = HashSet::new();
    if let Some(flow) = update.flows.iter().find(|f| !names.insert(&f.name)) {
        bail!("duplicate flow name {:?}", flow.name);
    }
    let changed = update
        .flows
        .iter()
        .map(|given| {
            let name = &given.name;
            let mut flow = current
                .get(name)
                .with_context(|| format!("no such flow {name:?}"))?
                .clone();
            if update.properties.rate {
                flow.rate = given.rate.clone();
            }
            if update.properties.size {
                flow.size = given.size.clone();
            }
            Ok(flow)
        })
        .collect::<Result<Vec<_>>>()?;
    add_flows(current, &changed, ports)
}

/// What an update of the configuration makes: the flows to store, and what to
/// change in the Tx workers.
#[derive(Debug)]
pub struct PlannedUpdate {
    pub flows: Flows,
    pub workers: Vec<PortUpdate>,
}

/// Plans `update` as a whole. Everything of it that can fail does so here,
/// before anything is changed.
pub fn plan_config_update(
    current: &Flows,
    update: &FlowsUpdate,
    ports: &HashMap<String, PortConfig>,
    running: &RunningFlows,
    counters: &HashMap<String, FlowCounters>,
    resources: &Resources,
) -> Result<PlannedUpdate> {
    let flows = update_flows(current, update, ports)?;
    let target: Vec<String> = update.flows.iter().map(|f| f.name.clone()).collect();
    let workers = plan_update(
        &target,
        update.properties,
        running,
        &flows,
        counters,
        resources,
    )?;
    Ok(PlannedUpdate { flows, workers })
}

/// The flows after appending `added`.
pub fn append_flows(
    current: &Flows,
    added: &[model::Flow],
    ports: &HashMap<String, PortConfig>,
) -> Result<Flows> {
    for flow in added {
        ensure!(
            !current.contains_key(&flow.name),
            "flow {:?} already exists",
            flow.name
        );
    }
    add_flows(current, added, ports)
}

/// The flows with the new or changed `flows` put in, which are validated. The
/// size of the result is limited only if there are any, as a request without
/// them changes nothing.
fn add_flows(
    current: &Flows,
    flows: &[model::Flow],
    ports: &HashMap<String, PortConfig>,
) -> Result<Flows> {
    let mut all = current.clone();
    all.extend(validate_flows(flows, ports)?);
    if !flows.is_empty() {
        check_total_size(&all, MAX_FLOWS_JSON_BYTES)?;
    }
    Ok(all)
}

/// The flows after deleting those of `names`, none of which may be in a Tx
/// worker.
pub fn delete_flows(current: &Flows, names: &[String], running: &RunningFlows) -> Result<Flows> {
    if let Some(name) = names.iter().find(|&name| !current.contains_key(name)) {
        bail!("no such flow {name:?}");
    }
    let names: HashSet<&String> = names.iter().collect();
    let flows = current
        .iter()
        .filter(|(name, _)| !names.contains(name))
        .map(|(name, flow)| (name.clone(), flow.clone()))
        .collect();
    check_running_flows(running, current, &flows)?;
    Ok(flows)
}

/// The most bytes the flows may take as JSON after an append or an update.
/// Appends accumulate, so no limit on a single request bounds what they store.
pub const MAX_FLOWS_JSON_BYTES: usize = 16 * 1024 * 1024;

/// Refuses flows that take more than `limit` bytes as JSON in total.
fn check_total_size(flows: &Flows, limit: usize) -> Result<()> {
    let size = flows.values().try_fold(0, |sum, flow| {
        let json = serde_json::to_vec(flow)
            .with_context(|| format!("failed to serialize flow {:?}", flow.name))?;
        anyhow::Ok(sum + json.len())
    })?;
    ensure!(
        size <= limit,
        "the flows would take {size} bytes as JSON, more than the limit of {limit} bytes; \
         delete flows"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        daemon::otg::patch::Properties,
        proto::{signature::SignatureSource, stream::Rate},
    };

    const BOTH: Properties = Properties {
        rate: true,
        size: true,
    };

    /// A flow from "p1" with `extra` members.
    fn flow_with(name: &str, extra: Value) -> model::Flow {
        let mut flow = json!({
            "name": name,
            "tx_rx": {"choice": "port", "port": {"tx_name": "p1"}},
            "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {}}],
        });
        flow.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(flow).unwrap()
    }

    /// A flow of `pps` frames of `size` bytes.
    fn flow(name: &str, pps: u64, size: u32) -> model::Flow {
        flow_with(
            name,
            json!({"rate": {"choice": "pps", "pps": pps}, "size": {"fixed": size}}),
        )
    }

    fn stored(flows: &[model::Flow]) -> Flows {
        flows.iter().map(|f| (f.name.clone(), f.clone())).collect()
    }

    fn ports() -> HashMap<String, PortConfig> {
        let port = model::Port {
            name: "p1".into(),
            location: "0000:0a:00.0".into(),
        };
        super::super::validate_ports(&[port], &[]).unwrap()
    }

    fn update(current: &Flows, properties: Properties, flows: Vec<model::Flow>) -> Result<Flows> {
        update_flows(current, &FlowsUpdate { properties, flows }, &ports())
    }

    #[test]
    fn an_update_changes_only_the_listed_properties_of_the_given_flows() {
        let current = stored(&[flow("a", 1, 100), flow("b", 2, 200)]);
        // What is not listed differs in every way, and is not looked at.
        let given = flow_with(
            "a",
            json!({
                "rate": {"choice": "pps", "pps": 9},
                "size": {"fixed": 900},
                "packet": [],
                "tx_rx": {"choice": "device"},
                "duration": {"choice": "fixed_packets"},
            }),
        );
        for (properties, pps, size) in [
            (
                Properties {
                    rate: true,
                    size: false,
                },
                9,
                100,
            ),
            (
                Properties {
                    rate: false,
                    size: true,
                },
                1,
                900,
            ),
            (BOTH, 9, 900),
        ] {
            let updated = update(&current, properties, vec![given.clone()]).unwrap();

            let expected = stored(&[flow("a", pps, size), flow("b", 2, 200)]);
            assert_eq!(updated, expected, "{properties:?}");
        }
    }

    #[test]
    fn an_update_ignores_the_packet_of_a_given_flow_even_with_more_than_3_headers() {
        let current = stored(&[flow("a", 1, 100)]);
        let headers = vec![json!({"choice": "ethernet"}); 4];
        let given = flow_with(
            "a",
            json!({"rate": {"choice": "pps", "pps": 9}, "packet": headers}),
        );
        let rate = Properties {
            rate: true,
            size: false,
        };

        let updated = update(&current, rate, vec![given]).unwrap();

        assert_eq!(updated, stored(&[flow("a", 9, 100)]));
    }

    #[test]
    fn an_update_takes_a_property_that_is_omitted_as_the_default() {
        let current = stored(&[flow("a", 1, 100)]);

        let updated = update(&current, BOTH, vec![flow_with("a", json!({}))]).unwrap();

        assert_eq!(updated, stored(&[flow_with("a", json!({}))]));
    }

    #[test]
    fn an_update_refuses_a_flow_given_twice_before_looking_at_the_stored_ones() {
        let current = stored(&[flow("a", 1, 100)]);
        let given = vec![flow("a", 1, 100), flow("a", 2, 100), flow("x", 1, 100)];

        let err = update(&current, BOTH, given).unwrap_err();

        assert_eq!(format!("{err:#}"), "duplicate flow name \"a\"");
    }

    #[test]
    fn an_update_that_cannot_be_made_is_refused() {
        let current = stored(&[flow("a", 1, 100)]);
        let bad_size = json!({"size": {"choice": "auto"}});
        for (given, expected) in [
            (vec![flow("x", 1, 100)], "no such flow \"x\""),
            (
                vec![flow("a", 1, 100), flow("a", 2, 100)],
                "duplicate flow name \"a\"",
            ),
            (vec![flow("a", 0, 100)], "at least 1"),
            (vec![flow_with("a", bad_size)], "\"auto\" is not supported"),
            (vec![flow("a", 1, 1523)], "exceeds the limit of 1522"),
        ] {
            let err = update(&current, BOTH, given).unwrap_err();

            let msg = format!("{err:#}");
            assert!(msg.contains(expected), "{msg}");
        }
    }

    #[test]
    fn appended_flows_are_added_to_the_existing_ones() {
        let current = stored(&[flow("a", 1, 100)]);
        let added = [flow("b", 2, 200), flow("c", 3, 300)];

        let appended = append_flows(&current, &added, &ports()).unwrap();

        let expected = stored(&[flow("a", 1, 100), flow("b", 2, 200), flow("c", 3, 300)]);
        assert_eq!(appended, expected);
        assert_eq!(append_flows(&current, &[], &ports()).unwrap(), current);
    }

    #[test]
    fn an_append_that_cannot_be_made_is_refused() {
        let current = stored(&[flow("a", 1, 100)]);
        let unknown_port = json!({"tx_rx": {"choice": "port", "port": {"tx_name": "p9"}}});
        for (added, expected) in [
            (vec![flow("a", 1, 100)], "flow \"a\" already exists"),
            (
                vec![flow("b", 1, 100), flow("b", 2, 100)],
                "duplicate flow name \"b\"",
            ),
            (vec![flow_with("b", unknown_port)], "\"p9\""),
            // One bad flow refuses all.
            (vec![flow("b", 1, 100), flow("c", 0, 100)], "at least 1"),
            (vec![flow("b", 1, 1523)], "exceeds the limit of 1522"),
        ] {
            let err = append_flows(&current, &added, &ports()).unwrap_err();

            let msg = format!("{err:#}");
            assert!(msg.contains(expected), "{msg}");
        }
    }

    #[test]
    fn an_append_of_a_flow_of_more_than_3_headers_is_refused() {
        let current = stored(&[flow("a", 1, 100)]);
        let headers = vec![json!({"choice": "ethernet"}); 4];
        let added = [
            flow("b", 1, 100),
            flow_with("c", json!({"packet": headers})),
        ];

        let err = append_flows(&current, &added, &ports()).unwrap_err();

        let msg = format!("{err:#}");
        assert!(
            msg.ends_with(
                "flow \"c\": \"packet\" has more than 3 headers, the most a flow can have"
            ),
            "{msg}"
        );
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn exactly_the_named_flows_are_deleted() {
        let (a, b, c) = (flow("a", 1, 100), flow("b", 2, 100), flow("c", 3, 100));
        let current = stored(&[a.clone(), b.clone(), c.clone()]);
        for (deleted, left) in [
            (&["b"][..], stored(&[a.clone(), c.clone()])),
            (&["c", "a", "c"][..], stored(std::slice::from_ref(&b))),
            (&["a", "b", "c"][..], stored(&[])),
            // Not "all", as an empty list is elsewhere in the API.
            (&[][..], current.clone()),
        ] {
            let flows = delete_flows(&current, &names(deleted), &RunningFlows::new()).unwrap();

            assert_eq!(flows, left, "{deleted:?}");
        }
    }

    #[test]
    fn deleting_an_unknown_flow_is_refused() {
        let current = stored(&[flow("a", 1, 100)]);

        let err = delete_flows(&current, &names(&["a", "x"]), &RunningFlows::new()).unwrap_err();

        assert_eq!(format!("{err:#}"), "no such flow \"x\"");
    }

    #[test]
    fn flows_of_exactly_the_json_size_limit_are_accepted_and_no_more() {
        let flows = stored(&[flow("a", 1, 100), flow("b", 2, 100)]);
        let size: usize = flows
            .values()
            .map(|f| serde_json::to_string(f).unwrap().len())
            .sum();

        check_total_size(&flows, size).unwrap();
        let err = check_total_size(&flows, size - 1).unwrap_err();

        let msg = format!("{err:#}");
        assert!(msg.contains(&format!("{size} bytes")), "{msg}");
        assert!(
            msg.contains(&format!("limit of {} bytes", size - 1)),
            "{msg}"
        );
    }

    #[test]
    fn appends_and_updates_are_limited_to_16_mib_of_flows() {
        // The name alone is at the limit.
        let big = flow(&"x".repeat(16 * 1024 * 1024), 1, 100);
        let small = flow("a", 1, 100);
        let limit = "limit of 16777216 bytes";

        let err = append_flows(
            &stored(std::slice::from_ref(&small)),
            std::slice::from_ref(&big),
            &ports(),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains(limit));

        // As a POST /config can have left it.
        let current = stored(&[big, small.clone()]);
        let err = update(&current, BOTH, vec![small]).unwrap_err();
        assert!(format!("{err:#}").contains(limit));

        // A request that changes nothing succeeds, and a delete is not checked.
        assert_eq!(update(&current, BOTH, Vec::new()).unwrap(), current);
        assert_eq!(append_flows(&current, &[], &ports()).unwrap(), current);
        delete_flows(&current, &names(&["a"]), &RunningFlows::new()).unwrap();
    }

    #[test]
    fn a_flow_in_a_worker_cannot_be_deleted() {
        let current = stored(&[flow("a", 1, 100), flow("b", 2, 100), flow("c", 3, 100)]);
        // Transmitting or paused: both are in the worker.
        let in_worker = names(&["b"]);
        let running = RunningFlows::from([("p1", &in_worker[..])]);
        // Alone, and among flows that could be deleted.
        for deleted in [&["b"][..], &["a", "b", "c"][..]] {
            let err = delete_flows(&current, &names(deleted), &running).unwrap_err();

            let msg = format!("{err:#}");
            assert!(
                msg.contains("flow \"b\" is transmitting or paused"),
                "{msg}"
            );
        }
        let left = delete_flows(&current, &names(&["a", "c"]), &running).unwrap();
        assert_eq!(left, stored(&[flow("b", 2, 100)]));
    }

    /// Plans an update of the rate and size of the given flows, with "a" in the
    /// worker of "p1" and frame tables of at most `table_bytes`.
    fn plan(current: &Flows, flows: Vec<model::Flow>, table_bytes: u64) -> Result<PlannedUpdate> {
        let in_worker = names(&["a"]);
        let signatures = SignatureSource::new();
        // Its flows have no rx_names.
        let counters = FlowCounters {
            signature: None,
            counters: Default::default(),
        };
        plan_config_update(
            current,
            &FlowsUpdate {
                properties: BOTH,
                flows,
            },
            &ports(),
            &RunningFlows::from([("p1", &in_worker[..])]),
            &HashMap::from([("a".to_string(), counters)]),
            &Resources {
                table_bytes,
                link_speed: &|port| panic!("the link speed of port {port:?} was read"),
                signatures: &signatures,
            },
        )
    }

    #[test]
    fn a_planned_update_gives_the_workers_and_the_stored_flows_the_new_settings() {
        let current = stored(&[flow("a", 1, 100), flow("b", 2, 100)]);

        let planned = plan(&current, vec![flow("a", 9, 200)], u64::MAX).unwrap();

        assert_eq!(
            planned.flows,
            stored(&[flow("a", 9, 200), flow("b", 2, 100)])
        );
        let [port] = &planned.workers[..] else {
            panic!("{:?}", planned.workers);
        };
        let [(name, update)] = &port.flows[..] else {
            panic!("{:?}", port.flows);
        };
        assert_eq!((port.port.as_str(), name.as_str()), ("p1", "a"));
        assert_eq!(update.rate, Some(Some(Rate::Pps(9))));
        // Without the 4 bytes of the FCS.
        assert_eq!(update.frames.as_ref().unwrap()[0].len(), 196);
    }

    #[test]
    fn an_update_that_the_workers_cannot_take_is_refused_as_a_whole() {
        let current = stored(&[flow("a", 1, 100), flow("b", 2, 100)]);
        // A frame of 200 bytes takes 244 of the table.
        for (size, table_bytes, expected) in [(20, u64::MAX, "too small"), (200, 243, "244 bytes")]
        {
            let err = plan(&current, vec![flow("a", 1, size)], table_bytes).unwrap_err();

            let msg = format!("{err:#}");
            assert!(msg.contains(expected), "{msg}");
        }
        plan(&current, vec![flow("a", 1, 200)], 244).unwrap();
        // As POST /config does, which checks this when the flow is started.
        let planned = plan(&current, vec![flow("b", 2, 20)], u64::MAX).unwrap();
        assert!(planned.workers.is_empty());
    }
}
