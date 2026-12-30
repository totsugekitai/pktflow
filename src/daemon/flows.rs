//! Decisions about flows that depend on what is currently transmitting, and
//! the resolution of requested names (used for ports too). Nothing here
//! touches DPDK. The functions only decide, while [`WorkerFlows`] is the part
//! of a Tx task that stops single flows and may block until the worker leaves
//! them.

use std::{
    collections::{BTreeMap, HashMap, HashSet, btree_map::Entry},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    daemon::otg::{flow::FlowConfig, model},
    worker::{
        stats::PortCounters,
        tx::{PatternStop, SignaledStop, TxPattern},
    },
};

/// Every existing port, with the flows in its running Tx worker (empty if
/// none is running). A paused worker counts as running, so its flows are
/// included; flows stopped on their own are not.
pub type RunningFlows<'a> = BTreeMap<&'a str, &'a [String]>;

/// The flows in a Tx worker, in sending order, each with the handle that stops
/// its pattern.
pub struct WorkerFlows {
    names: Vec<String>,
    stops: Vec<PatternStop>,
}

impl WorkerFlows {
    /// `patterns` are those of the flows `names`, in the same order.
    pub fn new(names: Vec<String>, patterns: &[TxPattern]) -> Self {
        Self {
            names,
            stops: patterns.iter().map(TxPattern::stop_handle).collect(),
        }
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Stops the flows `names` and removes them. Other names are ignored.
    pub fn stop(&mut self, names: &[String]) {
        let (stopped, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.names)
            .into_iter()
            .zip(std::mem::take(&mut self.stops))
            .partition(|(name, _)| names.contains(name));
        (self.names, self.stops) = kept.into_iter().unzip();
        // All are signaled before any is waited for, or the worker could leave
        // one and send some of the next, which is being stopped too. Last
        // first, so that whichever it sees signaled, the later ones are too.
        let signaled: Vec<SignaledStop> = stopped
            .iter()
            .rev()
            .map(|(_, stop)| stop.signal())
            .collect();
        // In sending order, the one the worker is on comes first.
        signaled
            .into_iter()
            .rev()
            .for_each(SignaledStop::wait_and_free);
    }
}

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
                "flow {name:?} is transmitting or paused on port {port:?}; \
                 stop it before changing or removing it"
            );
        }
    }
    Ok(())
}

/// An operation that applies to the whole Tx worker of a port.
#[derive(Debug, Clone, Copy)]
pub enum PortOperation {
    Pause,
    Resume,
}

impl PortOperation {
    /// The imperative and the "-ing" form, for messages.
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::Pause => ("pause", "pausing"),
            Self::Resume => ("resume", "resuming"),
        }
    }
}

/// The ports, in name order, whose running flows are all in `target`. A port
/// with none of them targeted is left out; one with only some is an error,
/// since its Tx worker cannot act on a part of its flows.
pub fn whole_ports<'a>(
    target: &[String],
    running: &RunningFlows<'a>,
    operation: PortOperation,
) -> Result<Vec<&'a str>> {
    let mut ports = Vec::new();
    for (&port, &flows) in running {
        let targeted: Vec<&String> = target.iter().filter(|n| flows.contains(n)).collect();
        if targeted.is_empty() {
            continue;
        }
        let (verb, doing) = operation.words();
        ensure!(
            flows.iter().all(|n| target.contains(n)),
            "port {port:?}: {doing} only some of its running flows ({targeted:?} of {flows:?}) \
             is not supported; {verb} them all together"
        );
        ports.push(port);
    }
    Ok(ports)
}

/// What a stop does to the Tx worker of one port.
#[derive(Debug, PartialEq, Eq)]
pub struct PortStop {
    pub port: String,
    /// The running flows to stop, in sending order.
    pub flows: Vec<String>,
    /// Whether these are all running flows of the port.
    pub whole_worker: bool,
}

/// Plans a stop of the `target` flows, in port name order. Ports without a
/// running targeted flow are left out.
pub fn plan_stop(target: &[String], running: &RunningFlows) -> Vec<PortStop> {
    running
        .iter()
        .filter_map(|(&port, &running_flows)| {
            let flows: Vec<String> = running_flows
                .iter()
                .filter(|n| target.contains(n))
                .cloned()
                .collect();
            (!flows.is_empty()).then(|| PortStop {
                port: port.to_string(),
                whole_worker: flows.len() == running_flows.len(),
                flows,
            })
        })
        .collect()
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
/// on any port would take more than `limit` bytes, or if a port in `paused`
/// (those whose Tx worker is paused) would be restarted without all of its
/// flows.
pub fn plan_start(
    target: &[String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, Arc<PortCounters>>,
    limit: u64,
    paused: &HashSet<&str>,
) -> Result<Vec<PortStart>> {
    plan_workers(
        target,
        running,
        flows,
        counters,
        limit,
        paused,
        StartedCounters::Reset,
    )
}

/// What the counters of a flow being started do.
#[derive(Clone, Copy)]
enum StartedCounters {
    Reset,
    Keep,
}

/// [`plan_start`], with a choice of what happens to the counters.
fn plan_workers(
    target: &[String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, Arc<PortCounters>>,
    limit: u64,
    paused: &HashSet<&str>,
    started_counters: StartedCounters,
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
    check_paused_flows(started.keys().copied(), target, running, paused)?;
    started
        .into_iter()
        .map(|(port, started)| {
            plan_port(port, &started, running, &parsed, counters, started_counters)
        })
        .collect()
}

/// How to carry out a resume.
pub struct ResumePlan {
    /// Ports whose Tx worker is to be unpaused.
    pub unpause: Vec<String>,
    /// Tx workers to start on ports that have none.
    pub starts: Vec<PortStart>,
}

/// Plans a resume of the `target` flows: paused workers go on where they are,
/// and the targeted flows of ports without a worker start from their
/// beginning, counting on in their counters.
pub fn plan_resume(
    target: &[String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, Arc<PortCounters>>,
    limit: u64,
) -> Result<ResumePlan> {
    let unpause = whole_ports(target, running, PortOperation::Resume)?
        .into_iter()
        .map(str::to_string)
        .collect();
    let stopped: Vec<String> = target
        .iter()
        .filter(|&n| !running.values().any(|flows| flows.contains(n)))
        .cloned()
        .collect();
    for name in &stopped {
        let port = parse_flow(flows, name)?.tx_name;
        ensure!(
            running.get(port.as_str()).is_none_or(|f| f.is_empty()),
            "port {port:?}: flow {name:?} is not among its running flows and cannot be started \
             without restarting them; leave it out of the request, or stop the flows of the \
             port first"
        );
    }
    let starts = plan_workers(
        &stopped,
        running,
        flows,
        counters,
        limit,
        // These start on ports without a worker, which none is paused on.
        &HashSet::new(),
        StartedCounters::Keep,
    )?;
    Ok(ResumePlan { unpause, starts })
}

/// Rejects a start on `ports` that would restart a paused Tx worker without
/// all of its flows.
fn check_paused_flows<'a>(
    ports: impl Iterator<Item = &'a str>,
    target: &[String],
    running: &RunningFlows,
    paused: &HashSet<&str>,
) -> Result<()> {
    for port in ports.filter(|port| paused.contains(port)) {
        let flows = running.get(port).copied().unwrap_or_default();
        if let Some(name) = flows.iter().find(|n| !target.contains(n)) {
            bail!(
                "port {port:?}: flow {name:?} is paused and not in the request; resume or \
                 stop the paused flows first, or start them all together"
            );
        }
    }
    Ok(())
}

/// The `transmit` value of the metric of flow `name`, given the flows of its
/// port's Tx worker and whether that worker is paused.
pub fn flow_transmit(name: &str, port_flows: &[String], paused: bool) -> &'static str {
    if !port_flows.iter().any(|f| f == name) {
        "stopped"
    } else if paused {
        "paused"
    } else {
        "started"
    }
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
    started_counters: StartedCounters,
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
        let reset = matches!(started_counters, StartedCounters::Reset) && started.contains(&name);
        let kept = counters.get(name).filter(|_| !reset);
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
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::*;
    use crate::worker::tx::TxCount;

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

    /// The worker flows "a", "b" and "c", with their patterns.
    fn abc() -> (WorkerFlows, Vec<TxPattern>) {
        let patterns: Vec<TxPattern> = (0..3)
            .map(|i| TxPattern::single(vec![i; 60], TxCount::Continuous, None))
            .collect();
        (
            WorkerFlows::new(names(&["a", "b", "c"]), &patterns),
            patterns,
        )
    }

    #[test]
    fn stopping_some_flows_of_a_worker_stops_and_removes_exactly_those() {
        for (target, left, stopped) in [
            (&["b"][..], &["a", "c"][..], [false, true, false]),
            // Not in sending order.
            (&["c", "a"][..], &["b"][..], [true, false, true]),
            (&["x", "c"][..], &["a", "b"][..], [false, false, true]),
            (&["x"][..], &["a", "b", "c"][..], [false, false, false]),
            (&[][..], &["a", "b", "c"][..], [false, false, false]),
        ] {
            let (mut worker_flows, patterns) = abc();

            worker_flows.stop(&names(target));

            assert_eq!(worker_flows.names(), names(left), "{target:?}");
            for (pattern, stopped) in patterns.iter().zip(stopped) {
                assert_eq!(pattern.stop_handle().is_signaled(), stopped, "{target:?}");
                assert_eq!(pattern.frame_count() == 0, stopped, "{target:?}");
            }
        }
    }

    #[test]
    fn flows_left_after_a_stop_can_be_stopped_later() {
        let (mut worker_flows, patterns) = abc();

        worker_flows.stop(&names(&["a"]));
        worker_flows.stop(&names(&["c"]));

        assert_eq!(worker_flows.names(), names(&["b"]));
        assert_eq!(patterns[1].frame_count(), 1);
        assert_eq!(patterns[2].frame_count(), 0);
    }

    #[test]
    fn every_stopped_flow_is_signaled_before_any_is_waited_for() {
        let (mut worker_flows, patterns) = abc();
        let handles: Vec<PatternStop> = patterns.iter().map(TxPattern::stop_handle).collect();
        // As a worker on the first pattern does, so that waiting for it blocks.
        let on_a = handles[0].hold();

        let stopping = std::thread::spawn(move || worker_flows.stop(&names(&["a", "b", "c"])));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !handles.iter().all(PatternStop::is_signaled) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let signaled: Vec<bool> = handles.iter().map(PatternStop::is_signaled).collect();
        drop(on_a);
        stopping.join().unwrap();

        assert_eq!(signaled, [true, true, true]);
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
        let start = |limit| {
            plan_start(
                &names(&["f2"]),
                &running,
                &current,
                &HashMap::new(),
                limit,
                &HashSet::new(),
            )
        };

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

        plan_start(
            &f1,
            &running,
            &current,
            &HashMap::new(),
            needed,
            &HashSet::new(),
        )
        .unwrap();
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
            match plan_start(
                &f1,
                &running,
                &current,
                &HashMap::new(),
                limit,
                &HashSet::new(),
            ) {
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
            let Err(err) = plan_start(
                &f1,
                &running,
                &current,
                &HashMap::new(),
                u64::MAX,
                &HashSet::new(),
            ) else {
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
        assert!(
            msg.contains(
                "is transmitting or paused on port \"p1\"; stop it before changing or removing it"
            ),
            "{msg}"
        );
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

    #[test]
    fn a_flow_stopped_on_its_own_can_be_changed_while_the_others_run() {
        let (mut worker_flows, _patterns) = abc();
        worker_flows.stop(&names(&["b"]));
        let running = RunningFlows::from([("p1", worker_flows.names())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("b", "p1", 10),
            flow("c", "p1", 10),
        ]);
        let with_changed = |changed| {
            let mut new = current.clone();
            new.extend(flows(&[flow(changed, "p1", 20)]));
            check_running_flows(&running, &current, &new)
        };

        with_changed("b").unwrap();
        for still_running in ["a", "c"] {
            with_changed(still_running).unwrap_err();
        }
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

        let plan = plan_start(
            &names(&["f3", "f2"]),
            &running,
            &current,
            &old,
            u64::MAX,
            &HashSet::new(),
        )
        .unwrap();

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
            &HashSet::new(),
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
            &HashSet::new(),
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
        let Err(err) = plan_start(
            &names(&["f2", "f3"]),
            &running,
            &current,
            &old,
            u64::MAX,
            &HashSet::new(),
        ) else {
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
            &HashSet::new(),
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
            &HashSet::new(),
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
            &HashSet::new(),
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
            &HashSet::new(),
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

        let plan = plan_start(
            &names(&["z"]),
            &running,
            &current,
            &old,
            u64::MAX,
            &HashSet::new(),
        )
        .unwrap();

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
        // The flow can be stopped on its own, the others may go on.
        assert!(msg.contains("stop it before"), "{msg}");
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

    #[test]
    fn a_port_is_selected_when_all_its_running_flows_are_targeted() {
        let (on_p1, on_p2, idle) = (names(&["a", "b"]), names(&["c"]), names(&[]));
        let running = RunningFlows::from([
            ("p1", on_p1.as_slice()),
            ("p2", on_p2.as_slice()),
            ("p3", idle.as_slice()),
        ]);
        for (target, expected) in [
            (&["b", "a"][..], &["p1"][..]),
            // p2 has none of its flows targeted; "x" is not running.
            (&["x", "a", "b"][..], &["p1"][..]),
            (&["c", "b", "a"][..], &["p1", "p2"][..]),
            (&["x"][..], &[][..]),
            // Only a later port.
            (&["c"][..], &["p2"][..]),
        ] {
            let ports = whole_ports(&names(target), &running, PortOperation::Pause).unwrap();
            assert_eq!(ports, expected, "{target:?}");
        }
    }

    #[test]
    fn targeting_only_some_running_flows_of_a_port_is_an_error() {
        let (on_p1, on_p2) = (names(&["a"]), names(&["b", "c"]));
        // p1 is fine, so the error comes from a later port.
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", on_p2.as_slice())]);
        for (operation, doing, verb) in [
            (PortOperation::Pause, "pausing", "pause"),
            (PortOperation::Resume, "resuming", "resume"),
        ] {
            let err = whole_ports(&names(&["a", "c"]), &running, operation).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "port \"p2\": {doing} only some of its running flows ([\"c\"] of \
                     [\"b\", \"c\"]) is not supported; {verb} them all together"
                )
            );
        }
    }

    fn port_stop(port: &str, list: &[&str], whole_worker: bool) -> PortStop {
        PortStop {
            port: port.to_string(),
            flows: names(list),
            whole_worker,
        }
    }

    #[test]
    fn a_stop_tells_which_flows_of_which_ports_to_stop_and_whether_that_is_all() {
        let (on_p1, on_p2, on_p3) = (names(&["a", "b"]), names(&["c", "d", "e"]), names(&[]));
        let running = RunningFlows::from([
            ("p3", on_p3.as_slice()),
            ("p2", on_p2.as_slice()),
            ("p1", on_p1.as_slice()),
        ]);
        for (target, expected) in [
            // All flows of a port, in another order than they are sent.
            (&["b", "a"][..], vec![port_stop("p1", &["a", "b"], true)]),
            // A part of them.
            (&["e", "c"][..], vec![port_stop("p2", &["c", "e"], false)]),
            // Several ports at once, one whole and one part.
            (
                &["d", "a", "b"][..],
                vec![
                    port_stop("p1", &["a", "b"], true),
                    port_stop("p2", &["d"], false),
                ],
            ),
            // Targets that are not running.
            (&["x", "b"][..], vec![port_stop("p1", &["b"], false)]),
            // No target running.
            (&["x"][..], vec![]),
            (&[][..], vec![]),
        ] {
            assert_eq!(plan_stop(&names(target), &running), expected, "{target:?}");
        }
    }

    #[test]
    fn resuming_all_flows_of_a_worker_unpauses_it_without_starting_anything() {
        let (on_p1, on_p2) = (names(&["a", "b"]), names(&["c"]));
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", on_p2.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("b", "p1", 10),
            flow("c", "p2", 10),
        ]);
        let resume = |target| {
            plan_resume(
                &names(target),
                &running,
                &current,
                &counters(&["a", "b", "c"]),
                u64::MAX,
            )
        };

        let plan = resume(&["b", "a"]).unwrap();

        assert_eq!(plan.unpause, names(&["p1"]));
        assert!(plan.starts.is_empty());
        let Err(err) = resume(&["a", "c"]) else {
            panic!("expected an error");
        };
        assert!(err.to_string().contains("resuming only some"), "{err}");
    }

    #[test]
    fn resuming_stopped_flows_starts_them_in_request_order_keeping_their_counters() {
        let (on_p1, idle) = (names(&["c"]), names(&[]));
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", idle.as_slice())]);
        let current = flows(&[
            flow("c", "p1", 10),
            flow("a", "p2", 10),
            flow("z", "p2", 10),
        ]);
        let old = counters(&["c", "z"]);

        let plan = plan_resume(
            &names(&["z", "c", "a", "z"]),
            &running,
            &current,
            &old,
            u64::MAX,
        )
        .unwrap();

        assert_eq!(plan.unpause, names(&["p1"]));
        assert_eq!(
            summary(&plan.starts),
            [("p2", names(&["z", "a"]), names(&["a"]))]
        );
        assert_eq!(plan.starts[0].patterns.len(), 2);
        // z's pattern counts into the existing counters.
        assert_eq!(Arc::strong_count(&old["z"]), 2);
        assert_eq!(Arc::strong_count(&plan.starts[0].new_counters[0].1), 2);
    }

    #[test]
    fn resumed_flows_are_limited_to_a_total_table_size_across_ports() {
        let (on_p2, idle) = (names(&["f1"]), names(&[]));
        // f1 runs on p2, which this resume does not touch.
        let running = RunningFlows::from([("p1", idle.as_slice()), ("p2", on_p2.as_slice())]);
        let (f1, f2) = (sized("f1", "p2", 1000), sized("f2", "p1", 100));
        let needed = table_bytes(&f1) + table_bytes(&f2);
        let current = flows(&[f1, f2]);
        let resume =
            |limit| plan_resume(&names(&["f2"]), &running, &current, &HashMap::new(), limit);

        assert_eq!(resume(needed).unwrap().starts.len(), 1);
        let Err(err) = resume(needed - 1) else {
            panic!("expected an error");
        };
        assert!(
            err.to_string()
                .contains(&format!("limit of {} bytes", needed - 1)),
            "{err}"
        );
    }

    #[test]
    fn resuming_a_stopped_flow_of_a_port_with_a_worker_is_an_error() {
        let on_p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[flow("a", "p1", 10), flow("b", "p1", 10)]);
        // With and without the paused flow of the port.
        for target in [&["a", "b"][..], &["b"][..]] {
            let Err(err) = plan_resume(
                &names(target),
                &running,
                &current,
                &HashMap::new(),
                u64::MAX,
            ) else {
                panic!("{target:?}: expected an error");
            };
            let msg = err.to_string();
            assert!(msg.contains("flow \"b\""), "{msg}");
            assert!(msg.contains("port \"p1\""), "{msg}");
            assert!(msg.contains("leave it out of the request"), "{msg}");
            assert!(msg.contains("stop the flows of the port first"), "{msg}");
        }
    }

    #[test]
    fn starting_on_a_paused_port_requires_all_of_its_flows() {
        let (on_p1, on_p2) = (names(&["a", "b"]), names(&["c"]));
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", on_p2.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("b", "p1", 10),
            flow("c", "p2", 10),
            flow("d", "p1", 10),
        ]);
        let check = |target: &[&str], paused: &[&str]| {
            plan_start(
                &names(target),
                &running,
                &current,
                &HashMap::new(),
                u64::MAX,
                &paused.iter().copied().collect(),
            )
            .map(|_| ())
        };

        // A restart of one flow of the port, and a new flow joining it.
        for target in [&["a"][..], &["d"][..]] {
            let msg = check(target, &["p1"]).unwrap_err().to_string();
            assert!(msg.contains("port \"p1\""), "{msg}");
            assert!(msg.contains("resume or stop"), "{msg}");
            assert!(msg.contains("start them all together"), "{msg}");
        }
        let msg = check(&["a"], &["p1"]).unwrap_err().to_string();
        assert!(msg.contains("flow \"b\""), "{msg}");

        check(&["a", "b"], &["p1"]).unwrap();
        check(&["d", "b", "a"], &["p1"]).unwrap();
        // The start does not touch p2.
        check(&["a", "b"], &["p1", "p2"]).unwrap();
        // Nothing paused on the port being started.
        check(&["a"], &["p2"]).unwrap();
    }

    #[test]
    fn a_flow_of_a_tx_worker_is_started_or_paused_and_any_other_stopped() {
        let in_worker = names(&["a"]);
        for (name, paused, expected) in [
            ("a", false, "started"),
            ("a", true, "paused"),
            ("b", false, "stopped"),
            ("b", true, "stopped"),
        ] {
            assert_eq!(
                flow_transmit(name, &in_worker, paused),
                expected,
                "{name} {paused}"
            );
        }
    }

    #[test]
    fn a_paused_later_port_is_checked_after_an_unpaused_one() {
        let (on_p1, on_p2) = (names(&["a"]), names(&["b", "c"]));
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", on_p2.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("b", "p2", 10),
            flow("c", "p2", 10),
        ]);
        let Err(err) = plan_start(
            &names(&["a", "b"]),
            &running,
            &current,
            &HashMap::new(),
            u64::MAX,
            &HashSet::from(["p2"]),
        ) else {
            panic!("expected an error");
        };

        let msg = err.to_string();
        assert!(msg.contains("port \"p2\""), "{msg}");
        assert!(msg.contains("flow \"c\""), "{msg}");
    }

    #[test]
    fn a_paused_port_rejects_a_start_before_any_flow_is_expanded() {
        let on_p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        // Expanding this flow fails on its arp operation.
        let mut bad = flow("b", "p1", 10);
        bad.packet[1] =
            serde_json::from_value(json!({"choice": "arp", "arp": {"operation": {"value": 3}}}))
                .unwrap();
        let current = flows(&[flow("a", "p1", 10), bad]);

        let Err(err) = plan_start(
            &names(&["b"]),
            &running,
            &current,
            &HashMap::new(),
            u64::MAX,
            &HashSet::from(["p1"]),
        ) else {
            panic!("expected an error");
        };

        let msg = format!("{err:#}");
        assert!(msg.contains("flow \"a\" is paused"), "{msg}");
    }
}
