//! Decisions about flows that depend on what is currently transmitting, and
//! the resolution of requested names (used for ports too). Nothing here
//! touches DPDK. The planning functions only decide, while [`WorkerFlows`] is
//! the part of a Tx task that starts, pauses, resumes, updates and stops single
//! flows, and may block until the worker leaves the stopped, replaced or
//! updated ones. [`apply_to_workers`] applies a start or a resume to several of
//! them.
//!
//! For the Rx side, [`rx_tables`] says what each port has to count,
//! [`stale_counters`] which counters no longer fit their flow, and [`loss`] what
//! the counts make. [`publish`], unlike the planning functions, writes state
//! that is shared with the Rx workers.

use std::{
    collections::{BTreeMap, HashMap, HashSet, btree_map::Entry},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    daemon::otg::{flow::FlowConfig, model, patch::Properties},
    proto::signature::{Signature, SignatureSource},
    worker::{
        rx_flows::{FlowTable, RxFlows},
        stats::PortCounters,
        tx::{PatternHandle, PatternQueue, PatternUpdate, QueueChange, SignaledStop, TxPattern},
    },
};

/// What counts the frames of one flow.
#[derive(Clone)]
pub struct FlowCounters {
    /// Carried by the frames that are counted here; `None` if the flow had no
    /// `rx_names` when it got its counters, so that they are not signed.
    pub signature: Option<Signature>,
    pub counters: Arc<PortCounters>,
}

#[cfg(test)]
impl FlowCounters {
    /// Whether `rx_flows` counts a frame with this signature in these counters.
    pub fn is_counted_on(&self, rx_flows: &RxFlows) -> bool {
        let signature = self.signature.expect("counters of signed frames");
        crate::worker::rx_flows::test_support::counts(rx_flows, signature, &self.counters)
    }
}

/// Every existing port, with the flows in its running Tx worker (empty if
/// none is running). Paused and completed flows of a worker count as running,
/// so they are included; flows stopped on their own are not.
pub type RunningFlows<'a> = BTreeMap<&'a str, &'a [String]>;

/// The flows in a Tx worker, in sending order, each with the handle that
/// controls its pattern, and the queue through which the worker learns of
/// changes.
pub struct WorkerFlows {
    names: Vec<String>,
    handles: Vec<PatternHandle>,
    queue: PatternQueue,
}

impl WorkerFlows {
    /// `patterns` are those of the flows `names`, in the same order.
    pub fn new(names: Vec<String>, patterns: Vec<TxPattern>) -> Self {
        Self {
            names,
            handles: patterns.iter().map(TxPattern::handle).collect(),
            queue: PatternQueue::new(patterns),
        }
    }

    /// The queue for the worker that sends the flows.
    pub fn queue(&self) -> PatternQueue {
        self.queue.clone()
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Pauses the flows `names` at once, and returns those this changed, in
    /// sending order. Other names are ignored.
    pub fn pause(&mut self, names: &[String]) -> Vec<String> {
        let mut change = self.queue.change();
        self.flows()
            .filter(|(name, _)| names.contains(name))
            .filter(|(_, handle)| change.pause(handle))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Resumes the flows `names` and gives the worker the flows `added`, last,
    /// all at once. Returns the flows this changed. Other names are ignored.
    ///
    /// If the worker has ended, nothing changes, and `added` is handed back.
    pub fn resume(
        &mut self,
        names: &[String],
        added: Option<PortStart>,
    ) -> Result<Vec<String>, PortStart> {
        let mut change = self.queue.change();
        let mut changed: Vec<String> = self
            .flows()
            .filter(|(name, _)| names.contains(name))
            .filter(|(_, handle)| change.resume(handle))
            .map(|(name, _)| name.clone())
            .collect();
        if let Some(added) = added {
            let (mut names, handles) = add_to(&mut change, added)?;
            changed.extend_from_slice(&names);
            self.names.append(&mut names);
            self.handles.extend(handles);
        }
        Ok(changed)
    }

    /// Gives the worker the flows `started`, last, and stops its patterns of
    /// those it already has, all at once; then waits until it has left these
    /// and frees them. Returns the names of the started flows.
    ///
    /// If the worker has ended, nothing changes, and `started` is handed back.
    pub fn start(&mut self, started: PortStart) -> Result<Vec<String>, PortStart> {
        // Cloned, as the change has to live while `remove` borrows all of `self`.
        let queue = self.queue();
        let mut change = queue.change();
        // Added first: on an ended worker, nothing may be stopped.
        let (names, handles) = add_to(&mut change, started)?;
        // One change: a worker without other flows would end in between two.
        let replaced = self.remove(&names);
        self.names.extend_from_slice(&names);
        self.handles.extend(handles);
        stop_and_free(change, &replaced);
        Ok(names)
    }

    /// Changes what the flows named in `updates` send, all at once, without
    /// changing whether they transmit. Other names are ignored.
    pub fn update(&mut self, updates: Vec<(String, PatternUpdate)>) {
        // Before the lock, during which the worker cannot send.
        let mut updates: HashMap<String, PatternUpdate> = updates.into_iter().collect();
        let mut change = self.queue.change();
        for (name, handle) in self.flows() {
            if let Some(update) = updates.remove(name) {
                change.update(handle, update);
            }
        }
    }

    pub fn paused_names(&self) -> impl Iterator<Item = &str> {
        self.flows()
            .filter(|(_, handle)| handle.is_paused())
            .map(|(name, _)| name.as_str())
    }

    /// Each flow with the handle of its pattern, in sending order.
    fn flows(&self) -> impl Iterator<Item = (&String, &PatternHandle)> {
        self.names.iter().zip(&self.handles)
    }

    /// Stops the flows `names` and removes them. Other names are ignored.
    pub fn stop(&mut self, names: &[String]) {
        let stopped = self.remove(names);
        stop_and_free(self.queue.change(), &stopped);
    }

    /// Removes the flows `names`, and returns the handles of their patterns,
    /// which go on being sent until they are stopped.
    fn remove(&mut self, names: &[String]) -> Vec<PatternHandle> {
        let (removed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.names)
            .into_iter()
            .zip(std::mem::take(&mut self.handles))
            .partition(|(name, _)| names.contains(name));
        (self.names, self.handles) = kept.into_iter().unzip();
        removed.into_iter().map(|(_, handle)| handle).collect()
    }
}

/// Stops the patterns of `handles` as the last step of `change`, then waits
/// until the worker has left them and frees them.
fn stop_and_free(mut change: QueueChange, handles: &[PatternHandle]) {
    // All are signaled before any is waited for, or the worker could leave one
    // and send some of the next, which is being stopped too.
    let signaled: Vec<SignaledStop> = handles.iter().map(|handle| change.stop(handle)).collect();
    // The worker waits for the lock once it has left a stopped pattern.
    drop(change);
    signaled.into_iter().for_each(SignaledStop::wait_and_free);
}

/// Gives the worker of `change` the patterns of `added`, and returns the names
/// of their flows with the handles of the patterns. Hands `added` back whole if
/// the worker has ended.
fn add_to(
    change: &mut QueueChange,
    mut added: PortStart,
) -> Result<(Vec<String>, Vec<PatternHandle>), PortStart> {
    let handles = added.patterns.iter().map(TxPattern::handle).collect();
    match change.add(std::mem::take(&mut added.patterns)) {
        Ok(()) => Ok((added.flow_names, handles)),
        Err(patterns) => {
            added.patterns = patterns;
            Err(added)
        }
    }
}

/// How [`apply_to_workers`] gives workers the flows of a plan, which the plan
/// says itself.
#[derive(Debug)]
pub enum Operation {
    /// See [`WorkerFlows::start`].
    Start,
    /// Also unpauses these flows. See [`WorkerFlows::resume`].
    Resume(Vec<String>),
}

/// What [`apply_to_workers`] did.
pub struct Applied {
    /// The ports with the flows that were changed; ports without any are left
    /// out.
    pub changed: Vec<(String, Vec<String>)>,
    /// Additions no worker took, each to be given to a new one.
    pub restarts: Vec<PortStart>,
}

/// Applies a start or a resume to `workers` (by port name), gives each the
/// addition of its port from `adds` and registers the new counters of the
/// additions taken in `flow_counters`. Those of the returned ones are left to
/// whoever starts their workers, which can fail.
pub fn apply_to_workers<'a>(
    workers: impl IntoIterator<Item = (&'a str, &'a mut WorkerFlows)>,
    adds: Vec<PortStart>,
    operation: &Operation,
    flow_counters: &mut HashMap<String, FlowCounters>,
) -> Applied {
    let mut adds: BTreeMap<String, PortStart> = adds
        .into_iter()
        .map(|add| (add.port.clone(), add))
        .collect();
    let mut changed = Vec::new();
    let mut restarts = Vec::new();
    for (port, worker) in workers {
        let add = adds.remove(port);
        let new_counters = add.as_ref().map(|a| a.new_counters.clone());
        let taken = match operation {
            Operation::Start => add.map_or_else(|| Ok(Vec::new()), |add| worker.start(add)),
            Operation::Resume(target) => worker.resume(target, add),
        };
        match taken {
            Ok(flows) => {
                flow_counters.extend(new_counters.into_iter().flatten());
                if !flows.is_empty() {
                    changed.push((port.to_string(), flows));
                }
            }
            Err(add) => restarts.push(add),
        }
    }
    restarts.extend(adds.into_values());
    Applied { changed, restarts }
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

/// What an update changes in the Tx worker of one port.
#[derive(Debug)]
pub struct PortUpdate {
    pub port: String,
    /// The flows to change, in sending order.
    pub flows: Vec<(String, PatternUpdate)>,
}

/// Applies the `plan` of an update to `workers` (by port name), to each in
/// one change, and returns the flows changed. Fails if the plan names a port
/// without a worker.
pub fn update_workers<'a>(
    workers: impl IntoIterator<Item = (&'a str, &'a mut WorkerFlows)>,
    plan: Vec<PortUpdate>,
) -> Result<Vec<(String, Vec<String>)>> {
    let mut plan: BTreeMap<String, Vec<(String, PatternUpdate)>> = plan
        .into_iter()
        .map(|update| (update.port, update.flows))
        .collect();
    let mut changed = Vec::new();
    for (port, worker) in workers {
        if let Some(flows) = plan.remove(port) {
            let names = flows.iter().map(|(name, _)| name.clone()).collect();
            worker.update(flows);
            changed.push((port.to_string(), names));
        }
    }
    if let Some(port) = plan.keys().next() {
        bail!("no Tx worker on port {port:?}");
    }
    Ok(changed)
}

/// Plans what an update of the `properties` of the `target` flows changes in
/// the running Tx workers, in port name order. `flows` are those after the
/// update.
pub fn plan_update(
    target: &[String],
    properties: Properties,
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, FlowCounters>,
    resources: &Resources,
) -> Result<Vec<PortUpdate>> {
    let parsed = running
        .values()
        .copied()
        .flatten()
        .map(|name| Ok((name.as_str(), parse_flow(flows, name)?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    check_table_size(&parsed, resources.table_bytes)?;
    let target: HashSet<&str> = target.iter().map(String::as_str).collect();
    running
        .iter()
        .filter_map(|(&port, &running_flows)| {
            let updated: Vec<&String> = running_flows
                .iter()
                .filter(|n| target.contains(n.as_str()))
                .collect();
            (!updated.is_empty()).then_some((port, updated))
        })
        .map(|(port, updated)| {
            let flows = updated
                .into_iter()
                .map(|name| {
                    let flow = &parsed[name.as_str()];
                    let update = plan_pattern_update(port, flow, properties, counters, resources)?;
                    Ok((name.clone(), update))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(PortUpdate {
                port: port.to_string(),
                flows,
            })
        })
        .collect()
}

/// What the `properties` of `flow`, sent on `port`, make of its pattern.
fn plan_pattern_update(
    port: &str,
    flow: &FlowConfig,
    properties: Properties,
    counters: &HashMap<String, FlowCounters>,
    resources: &Resources,
) -> Result<PatternUpdate> {
    let rate = properties
        .rate
        .then(|| {
            let link_speed = read_link_speed(port, flow, flow.rate_needs_link_speed(), resources)?;
            flow.rate(link_speed)
        })
        .transpose()?;
    // New frames carry the signature of the old ones, so that they go on
    // being counted.
    let frames = properties
        .size
        .then(|| {
            let kept = counters
                .get(&flow.name)
                .with_context(|| format!("flow {:?} is running without counters", flow.name))?;
            flow.frames(kept.signature)
        })
        .transpose()?;
    Ok(PatternUpdate { frames, rate })
}

/// The link speed of `port`, read only if `flow` is `needed` to know it.
fn read_link_speed(
    port: &str,
    flow: &FlowConfig,
    needed: bool,
    resources: &Resources,
) -> Result<Option<u32>> {
    if !needed {
        return Ok(None);
    }
    (resources.link_speed)(port).with_context(|| {
        format!(
            "flow {:?}: failed to read the link speed of port {port:?}",
            flow.name
        )
    })
}

/// The flows to give to the Tx worker of one port, be it a new one or the
/// running one.
pub struct PortStart {
    pub port: String,
    /// The names of the flows, in the order of `patterns`.
    pub flow_names: Vec<String>,
    pub patterns: Vec<TxPattern>,
    /// Flows that start counting from zero, with the counters their
    /// patterns update.
    pub new_counters: Vec<(String, FlowCounters)>,
}

/// What planning flows needs to know beyond them.
pub struct Resources<'a> {
    /// Most bytes the frame tables of all running flows may count for (see
    /// [`FlowConfig::table_bytes`]).
    pub table_bytes: u64,
    /// The link speed in Mbit/s of the port of a name, `None` if not known.
    pub link_speed: &'a dyn Fn(&str) -> Result<Option<u32>>,
    /// Gives the flows that get new counters their signatures.
    pub signatures: &'a SignatureSource,
}

/// The patterns that a start or a resume has to give to Tx workers, and how,
/// which says what it changes of the flows already in them.
pub struct TxPlan {
    /// Tx workers to start on ports that have none.
    pub starts: Vec<PortStart>,
    /// Flows to add to the Tx workers of ports that have one.
    pub adds: Vec<PortStart>,
    /// How [`apply_to_workers`] has to give `adds` to the workers.
    pub operation: Operation,
}

impl TxPlan {
    /// The counters that are new with the plan, by flow name.
    pub fn new_counters(&self) -> Vec<(String, FlowCounters)> {
        self.starts
            .iter()
            .chain(&self.adds)
            .flat_map(|start| start.new_counters.iter().cloned())
            .collect()
    }
}

/// Plans a start of the `target` flows, each from its beginning with new
/// counters and a new signature. The other flows of their ports are not
/// planned, as their workers go on with them. Fails, before expanding any flow,
/// if the frame tables of all flows then running on any port would count for
/// more than `table_bytes`.
pub fn plan_start(
    target: &[String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    resources: &Resources,
) -> Result<TxPlan> {
    plan_workers(
        target,
        running,
        flows,
        &HashMap::new(),
        resources,
        Operation::Start,
    )
}

/// Plans the `target` flows, in port name order, for [`plan_start`] and
/// [`plan_resume`]. A flow with `counters` goes on in them, any other gets new
/// ones.
fn plan_workers(
    target: &[String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, FlowCounters>,
    resources: &Resources,
    operation: Operation,
) -> Result<TxPlan> {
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
    check_table_size(&parsed, resources.table_bytes)?;
    for name in target {
        let tx_name = parsed[name.as_str()].tx_name.as_str();
        let port_flows = started.entry(tx_name).or_default();
        if !port_flows.contains(&name) {
            port_flows.push(name);
        }
    }
    let plans = started
        .into_iter()
        .map(|(port, started)| {
            ensure!(running.contains_key(port), "no port {port:?}");
            plan_port(port, &started, &parsed, counters, resources)
        })
        .collect::<Result<Vec<_>>>()?;
    let (adds, starts) = plans.into_iter().partition(|plan| {
        running
            .get(plan.port.as_str())
            .is_some_and(|flows| !flows.is_empty())
    });
    Ok(TxPlan {
        starts,
        adds,
        operation,
    })
}

/// Plans a resume of the `target` flows. Those not in a Tx worker start from
/// their beginning, counting on in their counters. Fails like [`plan_start`]
/// if the frame tables of the running and the started flows together would be
/// too large.
pub fn plan_resume(
    target: &[String],
    running: &RunningFlows,
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, FlowCounters>,
    resources: &Resources,
) -> Result<TxPlan> {
    let stopped: Vec<String> = target
        .iter()
        .filter(|&n| !running.values().any(|flows| flows.contains(n)))
        .cloned()
        .collect();
    plan_workers(
        &stopped,
        running,
        flows,
        counters,
        resources,
        // All of them: those in a worker are unpaused through this.
        Operation::Resume(target.to_vec()),
    )
}

/// What each port has to count, by port name: the flows of `counters` that
/// are among the configured `flows` and have a signature, on each of their
/// `rx_names`. Ports with nothing to count are left out.
pub fn rx_tables<'a>(
    flows: &HashMap<String, model::Flow>,
    counters: impl IntoIterator<Item = (&'a String, &'a FlowCounters)>,
) -> HashMap<String, FlowTable> {
    let mut tables: HashMap<String, FlowTable> = HashMap::new();
    for (name, flow_counters) in counters {
        let ports = flows
            .get(name)
            .map(model::Flow::rx_names)
            .unwrap_or_default();
        let Some(signature) = flow_counters.signature else {
            continue;
        };
        for port in ports {
            tables
                .entry(port.clone())
                .or_default()
                .insert(signature, flow_counters.counters.clone());
        }
    }
    tables
}

/// Gives each of the `ports`, by name, its table of `tables` to count, an
/// empty one if it has none there.
pub fn publish<'a>(
    ports: impl IntoIterator<Item = (&'a str, &'a RxFlows)>,
    mut tables: HashMap<String, FlowTable>,
) {
    for (port, rx_flows) in ports {
        rx_flows.set(tables.remove(port).unwrap_or_default());
    }
}

/// The names of the configured `flows` whose counters no longer fit them,
/// because `rx_names` have been given to the flow or taken from it since it got
/// them. Those of flows that are not configured are not looked at.
pub fn stale_counters(
    flows: &HashMap<String, model::Flow>,
    counters: &HashMap<String, FlowCounters>,
) -> Vec<String> {
    counters
        .iter()
        .filter(|(name, kept)| {
            flows
                .get(*name)
                .is_some_and(|flow| model::is_signed(flow.rx_names()) != kept.signature.is_some())
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// The percentage of the `tx` sent frames of a flow that are not among the
/// `rx` received ones.
pub fn loss(tx: u64, rx: u64) -> f64 {
    if tx == 0 {
        return 0.0;
    }
    tx.saturating_sub(rx) as f64 / tx as f64 * 100.0
}

/// The `transmit` value of the metric of flow `name`, given its port's Tx
/// worker.
pub fn flow_transmit(name: &str, worker: Option<&WorkerFlows>) -> &'static str {
    match worker.filter(|w| w.names().iter().any(|f| f == name)) {
        None => "stopped",
        Some(w) if w.paused_names().any(|f| f == name) => "paused",
        Some(_) => "started",
    }
}

fn parse_flow(flows: &HashMap<String, model::Flow>, name: &str) -> Result<FlowConfig> {
    let flow = flows
        .get(name)
        .with_context(|| format!("no such flow {name:?}"))?;
    FlowConfig::try_from(flow.clone())
}

/// Rejects flows whose frame tables together count for more than `limit` bytes
/// (see [`FlowConfig::table_bytes`]).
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
    parsed: &BTreeMap<&str, FlowConfig>,
    counters: &HashMap<String, FlowCounters>,
    resources: &Resources,
) -> Result<PortStart> {
    let flow_names: Vec<String> = started.iter().copied().cloned().collect();
    let mut patterns = Vec::with_capacity(flow_names.len());
    let mut new_counters = Vec::new();
    for name in &flow_names {
        let flow = &parsed[name.as_str()];
        let flow_counters = match counters.get(name) {
            Some(c) => c.clone(),
            None => {
                let fresh = FlowCounters {
                    signature: flow.is_signed().then(|| resources.signatures.next()),
                    counters: Arc::new(PortCounters::new()),
                };
                new_counters.push((name.clone(), fresh.clone()));
                fresh
            }
        };
        let link_speed = read_link_speed(port, flow, flow.needs_link_speed(), resources)?;
        let FlowCounters {
            signature,
            counters,
        } = flow_counters;
        patterns.push(flow.expand(counters, signature, link_speed)?);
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
    use std::{
        sync::LazyLock,
        time::{Duration, Instant},
    };

    use serde_json::json;

    use super::*;
    use crate::{proto::stream::Rate, worker::tx::TxCount};

    static SIGNATURES: LazyLock<SignatureSource> = LazyLock::new(SignatureSource::new);

    fn flow(name: &str, tx: &str, pps: u64) -> model::Flow {
        serde_json::from_value(json!({
            "name": name,
            "tx_rx": {"choice": "port", "port": {"tx_name": tx}},
            "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {}}],
            "rate": {"choice": "pps", "pps": pps},
        }))
        .unwrap()
    }

    /// Flows of at most `table_bytes`, none of which may need a link speed.
    fn limited(table_bytes: u64) -> Resources<'static> {
        Resources {
            table_bytes,
            link_speed: &|port| panic!("the link speed of port {port:?} was read"),
            signatures: &SIGNATURES,
        }
    }

    fn flows(list: &[model::Flow]) -> HashMap<String, model::Flow> {
        list.iter().map(|f| (f.name.clone(), f.clone())).collect()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// The worker flows "a", "b" and "c", with the handles of their patterns.
    fn abc() -> (WorkerFlows, Vec<PatternHandle>) {
        let patterns: Vec<TxPattern> = (0..3)
            .map(|i| TxPattern::single(vec![i; 60], TxCount::Continuous, None))
            .collect();
        let handles = patterns.iter().map(TxPattern::handle).collect();
        (WorkerFlows::new(names(&["a", "b", "c"]), patterns), handles)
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
                assert_eq!(pattern.is_signaled(), stopped, "{target:?}");
                assert_eq!(pattern.frame_count() == 0, stopped, "{target:?}");
            }
        }
    }

    #[test]
    fn an_update_changes_exactly_the_named_flows_in_one_change() {
        let (mut worker_flows, patterns) = abc();
        worker_flows.pause(&names(&["b"]));
        let queue = worker_flows.queue();
        let changes = queue.change_count();
        let update = |frames: usize, pps| PatternUpdate {
            frames: Some(vec![vec![0; 60].into(); frames]),
            rate: Some(Some(Rate::Pps(pps))),
        };

        worker_flows.update(vec![
            ("c".to_string(), update(3, 30)),
            ("x".to_string(), update(4, 40)),
            ("b".to_string(), update(2, 20)),
        ]);

        assert_eq!(queue.change_count(), changes + 1);
        let state: Vec<_> = patterns
            .iter()
            .map(|p| (p.frame_count(), p.rate(), p.is_paused(), p.is_signaled()))
            .collect();
        assert_eq!(
            state,
            [
                (1, None, false, false),
                (2, Some(Rate::Pps(20)), true, false),
                (3, Some(Rate::Pps(30)), false, false),
            ]
        );
        assert_eq!(worker_flows.names(), names(&["a", "b", "c"]));
    }

    const RATE: Properties = Properties {
        rate: true,
        size: false,
    };
    const SIZE: Properties = Properties {
        rate: false,
        size: true,
    };

    /// [`flow`] at half the link speed.
    fn half_speed(name: &str, tx: &str) -> model::Flow {
        let mut flow = flow(name, tx, 100);
        flow.rate =
            serde_json::from_value(json!({"choice": "percentage", "percentage": 50})).unwrap();
        flow
    }

    /// [`plan_update`] with counters for every flow that a test here has in a
    /// worker.
    fn update_plan(
        target: &[String],
        properties: Properties,
        running: &RunningFlows,
        flows: &HashMap<String, model::Flow>,
        resources: &Resources,
    ) -> Result<Vec<PortUpdate>> {
        let counters = counters(&["a", "b", "c", "d", "e"]);
        plan_update(target, properties, running, flows, &counters, resources)
    }

    type PlannedFlow<'a> = (&'a str, Option<usize>, Option<Option<Rate>>);

    /// The flows of each port of the plan, each with the length of its new
    /// frames and its new rate.
    fn planned(plan: &[PortUpdate]) -> Vec<(&str, Vec<PlannedFlow<'_>>)> {
        plan.iter()
            .map(|port| {
                let flows = port.flows.iter().map(|(name, update)| {
                    let len = update.frames.as_ref().map(|frames| frames[0].len());
                    (name.as_str(), len, update.rate)
                });
                (port.port.as_str(), flows.collect())
            })
            .collect()
    }

    #[test]
    fn an_update_is_planned_for_the_updated_flows_in_a_worker_in_port_order() {
        let (p1, p2) = (names(&["a", "b"]), names(&["c", "d"]));
        let running = RunningFlows::from([("p2", &p2[..]), ("p1", &p1[..]), ("p3", &[][..])]);
        let mut no_rate = sized("d", "p2", 200);
        no_rate.rate = None;
        let flows = flows(&[
            sized("a", "p1", 100),
            sized("b", "p1", 101),
            sized("c", "p2", 102),
            no_rate,
            sized("e", "p3", 103),
        ]);
        // Not in sending order, and with a flow that is not in a worker.
        let target = names(&["d", "e", "b", "a"]);
        let pps = Some(Some(Rate::Pps(10)));
        // The frames lack the 4 bytes of the FCS.
        for (properties, a, b, d) in [
            (RATE, (None, pps), (None, pps), (None, Some(None))),
            (SIZE, (Some(96), None), (Some(97), None), (Some(196), None)),
            (
                Properties {
                    rate: true,
                    size: true,
                },
                (Some(96), pps),
                (Some(97), pps),
                (Some(196), Some(None)),
            ),
        ] {
            let plan =
                update_plan(&target, properties, &running, &flows, &limited(u64::MAX)).unwrap();

            assert_eq!(
                planned(&plan),
                [
                    ("p1", vec![("a", a.0, a.1), ("b", b.0, b.1)]),
                    ("p2", vec![("d", d.0, d.1)]),
                ],
                "{properties:?}"
            );
        }
    }

    #[test]
    fn an_update_beyond_the_memory_limit_counting_all_running_flows_is_refused() {
        let (p1, p2) = (names(&["a"]), names(&["b"]));
        let running = RunningFlows::from([("p1", &p1[..]), ("p2", &p2[..])]);
        // A frame of 100 bytes takes 144 of the table, one of 64 takes 108.
        let flows = flows(&[sized("a", "p1", 100), sized("b", "p2", 64)]);
        let target = names(&["a"]);

        update_plan(&target, SIZE, &running, &flows, &limited(252)).unwrap();
        let err = update_plan(&target, SIZE, &running, &flows, &limited(251)).unwrap_err();

        let msg = format!("{err:#}");
        assert!(msg.contains("252 bytes"), "{msg}");
    }

    #[test]
    fn an_update_to_a_size_too_small_for_the_headers_is_refused() {
        let p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", &p1[..])]);
        let flows = flows(&[sized("a", "p1", 20)]);

        let err = update_plan(&p1, SIZE, &running, &flows, &limited(u64::MAX)).unwrap_err();

        let msg = format!("{err:#}");
        assert!(msg.contains("flow \"a\""), "{msg}");
        assert!(msg.contains("too small"), "{msg}");
    }

    #[test]
    fn a_rate_update_to_a_percentage_takes_the_link_speed_of_the_port() {
        let p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", &p1[..])]);
        let flows = flows(&[half_speed("a", "p1")]);
        let plan = |speed: Option<u32>| {
            let resources = Resources {
                table_bytes: u64::MAX,
                link_speed: &move |_| Ok(speed),
                signatures: &SIGNATURES,
            };
            update_plan(&p1, RATE, &running, &flows, &resources)
        };

        assert_eq!(
            planned(&plan(Some(1000)).unwrap()),
            [(
                "p1",
                vec![("a", None, Some(Some(Rate::LineBps(500_000_000))))]
            )]
        );
        let msg = format!("{:#}", plan(None).unwrap_err());
        assert!(msg.contains("flow \"a\" on port \"p1\""), "{msg}");

        let unreadable = Resources {
            table_bytes: u64::MAX,
            link_speed: &|_| bail!("the device is gone"),
            signatures: &SIGNATURES,
        };
        let err = update_plan(&p1, RATE, &running, &flows, &unreadable).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("failed to read the link speed"), "{msg}");
        assert!(msg.contains("the device is gone"), "{msg}");
    }

    #[test]
    fn a_size_update_of_a_percentage_flow_does_not_read_the_link_speed() {
        let p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", &p1[..])]);
        let flows = flows(&[half_speed("a", "p1")]);

        let plan = update_plan(&p1, SIZE, &running, &flows, &limited(u64::MAX)).unwrap();

        assert_eq!(planned(&plan), [("p1", vec![("a", Some(60), None)])]);
    }

    /// The update of the flow `name` of `port` to `frames` frames.
    fn port_update(port: &str, name: &str, frames: usize) -> PortUpdate {
        let update = PatternUpdate {
            frames: Some(vec![vec![0; 60].into(); frames]),
            rate: None,
        };
        PortUpdate {
            port: port.to_string(),
            flows: vec![(name.to_string(), update)],
        }
    }

    #[test]
    fn each_worker_gets_the_update_of_its_port_and_no_other() {
        // The same names in each, so that only the port tells them apart.
        let [(mut p1, h1), (mut p2, h2), (mut p3, h3)] = [abc(), abc(), abc()];
        let workers = [("p1", &mut p1), ("p2", &mut p2), ("p3", &mut p3)];
        let plan = vec![port_update("p1", "a", 2), port_update("p3", "b", 3)];

        let changed = update_workers(workers, plan).unwrap();

        assert_eq!(
            changed,
            [
                ("p1".to_string(), names(&["a"])),
                ("p3".to_string(), names(&["b"]))
            ]
        );
        let lens = |handles: &[PatternHandle]| -> Vec<usize> {
            handles.iter().map(PatternHandle::frame_count).collect()
        };
        assert_eq!(lens(&h1), [2, 1, 1]);
        assert_eq!(lens(&h2), [1, 1, 1]);
        assert_eq!(lens(&h3), [1, 3, 1]);
        assert_eq!(p2.queue().change_count(), 0);
    }

    #[test]
    fn an_update_for_a_port_without_a_worker_is_an_error() {
        let (mut p1, _) = abc();
        let plan = vec![port_update("p2", "a", 2)];

        let err = update_workers([("p1", &mut p1)], plan).unwrap_err();

        assert_eq!(format!("{err:#}"), "no Tx worker on port \"p2\"");
    }

    #[test]
    fn a_rate_update_does_not_read_the_link_speed_for_a_gap_it_keeps() {
        let p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", &p1[..])]);
        let mut in_bursts = flow("a", "p1", 10);
        in_bursts.duration = serde_json::from_value(json!({"choice": "burst", "burst": {
            "packets": 10, "inter_burst_gap": {"choice": "bytes", "bytes": 100},
        }}))
        .unwrap();
        let flows = flows(&[in_bursts]);

        let plan = update_plan(&p1, RATE, &running, &flows, &limited(u64::MAX)).unwrap();

        assert_eq!(
            planned(&plan),
            [("p1", vec![("a", None, Some(Some(Rate::Pps(10))))])]
        );
    }

    #[test]
    fn flows_in_no_worker_do_not_count_toward_the_limit_of_an_update() {
        let p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", &p1[..])]);
        // A frame of 100 bytes takes 144 of the table.
        let flows = flows(&[sized("a", "p1", 100), sized("b", "p1", 100)]);

        update_plan(&p1, SIZE, &running, &flows, &limited(144)).unwrap();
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

    fn paused(worker_flows: &WorkerFlows) -> Vec<&str> {
        worker_flows.paused_names().collect()
    }

    fn resume(worker_flows: &mut WorkerFlows, list: &[&str]) -> Vec<String> {
        let Ok(changed) = worker_flows.resume(&names(list), None) else {
            panic!("nothing to hand back");
        };
        changed
    }

    #[test]
    fn pause_and_resume_change_exactly_the_named_flows_and_report_the_changed_ones() {
        let (mut worker_flows, handles) = abc();
        let flags = || -> Vec<bool> { handles.iter().map(PatternHandle::is_paused).collect() };

        // In sending order, whatever the order of the request.
        assert_eq!(
            worker_flows.pause(&names(&["c", "x", "a"])),
            names(&["a", "c"])
        );
        assert_eq!(flags(), [true, false, true]);
        assert_eq!(paused(&worker_flows), ["a", "c"]);

        assert_eq!(worker_flows.pause(&names(&["a", "b"])), names(&["b"]));
        assert_eq!(flags(), [true, true, true]);

        assert_eq!(resume(&mut worker_flows, &["c", "x"]), names(&["c"]));
        assert_eq!(resume(&mut worker_flows, &["c"]), names(&[]));
        assert_eq!(flags(), [true, true, false]);
        assert_eq!(paused(&worker_flows), ["a", "b"]);
        assert_eq!(worker_flows.names(), names(&["a", "b", "c"]));
    }

    #[test]
    fn stopping_a_paused_flow_leaves_the_pause_of_the_others() {
        let (mut worker_flows, handles) = abc();
        worker_flows.pause(&names(&["a", "b"]));

        worker_flows.stop(&names(&["a"]));

        assert_eq!(worker_flows.names(), names(&["b", "c"]));
        assert_eq!(paused(&worker_flows), ["b"]);
        assert!(handles[1].is_paused());
        assert_eq!(handles[0].frame_count(), 0);
    }

    #[test]
    fn the_worker_notices_a_stop_pause_or_resume() {
        type Operation = fn(&mut WorkerFlows);
        let operations: [(&str, Operation); 3] = [
            ("stop", |w| w.stop(&names(&["a"]))),
            ("pause", |w| drop(w.pause(&names(&["a"])))),
            ("resume", |w| drop(w.resume(&names(&["a"]), None))),
        ];
        for (operation, apply) in operations {
            let (mut worker_flows, _) = abc();
            let queue = worker_flows.queue();
            assert!(!queue.has_changed());

            apply(&mut worker_flows);

            assert!(queue.has_changed(), "{operation}");
        }
    }

    /// Whether each pattern has been signaled to stop, and the frames it still
    /// has.
    fn states(handles: &[PatternHandle]) -> Vec<(bool, usize)> {
        handles
            .iter()
            .map(|h| (h.is_signaled(), h.frame_count()))
            .collect()
    }

    /// The addition of the flows `list` to port p1, with the handles of their
    /// patterns.
    fn addition(list: &[&str]) -> (PortStart, Vec<PatternHandle>) {
        let patterns: Vec<TxPattern> = list
            .iter()
            .map(|_| TxPattern::single(vec![9; 60], TxCount::Continuous, None))
            .collect();
        let handles = patterns.iter().map(TxPattern::handle).collect();
        let add = PortStart {
            port: "p1".to_string(),
            flow_names: names(list),
            patterns,
            new_counters: Vec::new(),
        };
        (add, handles)
    }

    /// Like [`addition`], to `port`, with patterns that count into the
    /// counters that are new with them.
    fn counted_addition(port: &str, list: &[&str]) -> PortStart {
        // In the order of `list`, which a map of all would not keep.
        let new_counters: Vec<(String, FlowCounters)> =
            list.iter().flat_map(|name| counters(&[name])).collect();
        let patterns = new_counters
            .iter()
            .map(|(_, c)| {
                let counters = c.counters.clone();
                TxPattern::cycle(vec![vec![9; 60]], TxCount::Continuous, None, counters)
            })
            .collect();
        PortStart {
            port: port.to_string(),
            flow_names: names(list),
            patterns,
            new_counters,
        }
    }

    #[test]
    fn workers_take_their_additions_and_the_new_counters_are_registered() {
        let (mut worker_flows, _) = abc();
        let mut flow_counters = counters(&["a"]);
        let old = flow_counters["a"].counters.clone();
        let add = counted_addition("p1", &["e", "d"]);
        let of_patterns: Vec<Arc<PortCounters>> = add
            .new_counters
            .iter()
            .map(|(_, c)| c.counters.clone())
            .collect();

        let resumed = apply_to_workers(
            [("p1", &mut worker_flows)],
            vec![add],
            &Operation::Resume(names(&["e", "d"])),
            &mut flow_counters,
        );

        assert!(resumed.restarts.is_empty());
        assert_eq!(worker_flows.names(), names(&["a", "b", "c", "e", "d"]));
        assert!(Arc::ptr_eq(&flow_counters["a"].counters, &old));
        for (name, counters) in ["e", "d"].into_iter().zip(&of_patterns) {
            assert!(
                Arc::ptr_eq(&flow_counters[name].counters, counters),
                "{name}"
            );
        }
        assert_eq!(flow_counters.len(), 3);
    }

    #[test]
    fn an_addition_to_an_ended_worker_is_returned_whole_without_registering_counters() {
        let (mut worker_flows, _) = abc();
        worker_flows.queue().close_as_the_worker();
        let mut flow_counters = counters(&["a"]);
        let add = counted_addition("p1", &["e", "d"]);
        let handles: Vec<PatternHandle> = add.patterns.iter().map(TxPattern::handle).collect();

        let resumed = apply_to_workers(
            [("p1", &mut worker_flows)],
            vec![add],
            &Operation::Resume(names(&["e", "d"])),
            &mut flow_counters,
        );

        assert_eq!(
            summary(&resumed.restarts),
            [("p1", names(&["e", "d"]), names(&["e", "d"]))]
        );
        let restart = &resumed.restarts[0];
        assert_eq!(restart.patterns.len(), 2);
        for (pattern, handle) in restart.patterns.iter().zip(&handles) {
            assert_eq!(pattern.handle().frame_count(), 1);
            assert!(!handle.is_signaled());
        }
        assert!(resumed.changed.is_empty());
        assert_eq!(flow_counters.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(worker_flows.names(), names(&["a", "b", "c"]));
    }

    #[test]
    fn each_port_gets_its_own_addition_and_reports_the_flows_it_changed() {
        let (mut p1, _) = abc();
        let (mut p2, _) = abc();
        let (mut p3, p3_handles) = abc();
        let (mut p4, _) = abc();
        p3.pause(&names(&["a", "b"]));
        let mut flow_counters = HashMap::new();

        let resumed = apply_to_workers(
            [
                ("p1", &mut p1),
                ("p2", &mut p2),
                ("p3", &mut p3),
                ("p4", &mut p4),
            ],
            vec![
                counted_addition("p2", &["f"]),
                counted_addition("p1", &["d", "e"]),
            ],
            // p3 has no addition; its "a" is only resumed.
            &Operation::Resume(names(&["d", "e", "f", "a"])),
            &mut flow_counters,
        );

        assert!(resumed.restarts.is_empty());
        assert_eq!(p1.names(), names(&["a", "b", "c", "d", "e"]));
        assert_eq!(p2.names(), names(&["a", "b", "c", "f"]));
        assert_eq!(p3.names(), names(&["a", "b", "c"]));
        assert!(!p3_handles[0].is_paused());
        assert!(p3_handles[1].is_paused());
        assert_eq!(
            resumed.changed,
            [
                ("p1".to_string(), names(&["d", "e"])),
                ("p2".to_string(), names(&["f"])),
                ("p3".to_string(), names(&["a"])),
            ]
        );
        assert_eq!(flow_counters.len(), 3);
    }

    #[test]
    fn an_addition_for_a_port_without_a_given_worker_is_returned_for_a_restart() {
        let (mut p1, _) = abc();
        let mut flow_counters = HashMap::new();

        let resumed = apply_to_workers(
            [("p1", &mut p1)],
            vec![
                counted_addition("p3", &["f"]),
                counted_addition("p1", &["d"]),
                counted_addition("p2", &["e"]),
            ],
            &Operation::Resume(names(&["d", "e", "f"])),
            &mut flow_counters,
        );

        assert_eq!(
            summary(&resumed.restarts),
            [
                ("p2", names(&["e"]), names(&["e"])),
                ("p3", names(&["f"]), names(&["f"])),
            ]
        );
        assert_eq!(resumed.changed, [("p1".to_string(), names(&["d"]))]);
        assert_eq!(flow_counters.keys().collect::<Vec<_>>(), ["d"]);
    }

    #[test]
    fn a_start_gives_each_worker_its_flows_and_registers_the_counters_of_those_taken() {
        let (mut p1, p1_handles) = abc();
        let (mut p2, _) = abc();
        let (mut ended, _) = abc();
        ended.queue().close_as_the_worker();
        let mut flow_counters = counters(&["a", "b", "c", "x"]);
        let old: HashMap<String, Arc<PortCounters>> = flow_counters
            .iter()
            .map(|(name, c)| (name.clone(), c.counters.clone()))
            .collect();
        let adds = vec![
            counted_addition("p3", &["b"]),
            counted_addition("p2", &["c"]),
            counted_addition("p1", &["d", "a"]),
        ];
        let new: HashMap<String, Arc<PortCounters>> = adds
            .iter()
            .flat_map(|add| &add.new_counters)
            .map(|(name, c)| (name.clone(), c.counters.clone()))
            .collect();

        let applied = apply_to_workers(
            [("p1", &mut p1), ("p2", &mut p2), ("p3", &mut ended)],
            adds,
            &Operation::Start,
            &mut flow_counters,
        );

        assert_eq!(p1.names(), names(&["b", "c", "d", "a"]));
        assert_eq!(p2.names(), names(&["a", "b", "c"]));
        assert_eq!(ended.names(), names(&["a", "b", "c"]));
        assert_eq!(states(&p1_handles), [(true, 0), (false, 1), (false, 1)]);
        assert_eq!(
            applied.changed,
            [
                ("p1".to_string(), names(&["d", "a"])),
                ("p2".to_string(), names(&["c"])),
            ]
        );
        assert_eq!(
            summary(&applied.restarts),
            [("p3", names(&["b"]), names(&["b"]))]
        );
        assert_eq!(flow_counters.len(), 5);
        for (name, expected) in [
            ("a", &new["a"]),
            ("b", &old["b"]),
            ("c", &new["c"]),
            ("d", &new["d"]),
            ("x", &old["x"]),
        ] {
            assert!(
                Arc::ptr_eq(&flow_counters[name].counters, expected),
                "{name}"
            );
        }
    }

    #[test]
    fn a_planned_start_of_a_running_flow_replaces_it_in_its_worker() {
        let (mut worker_flows, handles) = abc();
        let on_p1 = worker_flows.names().to_vec();
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("b", "p1", 10),
            flow("c", "p1", 10),
        ]);
        let target = names(&["a"]);
        let plan = plan_start(&target, &running, &current, &limited(u64::MAX)).unwrap();
        let added: Vec<PatternHandle> = plan.adds[0]
            .patterns
            .iter()
            .map(TxPattern::handle)
            .collect();

        apply_to_workers(
            [("p1", &mut worker_flows)],
            plan.adds,
            &plan.operation,
            &mut HashMap::new(),
        );

        assert_eq!(worker_flows.names(), names(&["b", "c", "a"]));
        assert_eq!(states(&handles), [(true, 0), (false, 1), (false, 1)]);
        assert_eq!(states(&added), [(false, 1)]);
    }

    #[test]
    fn a_planned_resume_unpauses_the_flow_in_the_worker_and_adds_the_stopped_one() {
        let (mut worker_flows, handles) = abc();
        worker_flows.pause(&names(&["a"]));
        let on_p1 = worker_flows.names().to_vec();
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("b", "p1", 10),
            flow("c", "p1", 10),
            flow("d", "p1", 10),
        ]);
        let target = names(&["d", "a"]);
        let plan = plan_resume(
            &target,
            &running,
            &current,
            &HashMap::new(),
            &limited(u64::MAX),
        )
        .unwrap();
        let added: Vec<PatternHandle> = plan.adds[0]
            .patterns
            .iter()
            .map(TxPattern::handle)
            .collect();

        apply_to_workers(
            [("p1", &mut worker_flows)],
            plan.adds,
            &plan.operation,
            &mut HashMap::new(),
        );

        assert_eq!(worker_flows.names(), names(&["a", "b", "c", "d"]));
        assert_eq!(paused(&worker_flows), names(&[]));
        assert!(!handles[0].is_paused());
        assert_eq!(states(&handles), [(false, 1), (false, 1), (false, 1)]);
        assert_eq!(states(&added), [(false, 1)]);
    }

    #[test]
    fn added_flows_go_last_unpaused_and_can_be_paused_and_stopped() {
        let (mut worker_flows, _) = abc();
        worker_flows.pause(&names(&["a", "b"]));
        let (add, handles) = addition(&["e", "d"]);

        let Ok(changed) = worker_flows.resume(&names(&["b", "e", "d"]), Some(add)) else {
            panic!("the queue is open");
        };

        assert_eq!(changed, names(&["b", "e", "d"]));
        assert_eq!(worker_flows.names(), names(&["a", "b", "c", "e", "d"]));
        assert_eq!(paused(&worker_flows), ["a"]);
        assert_eq!(worker_flows.pause(&names(&["d"])), names(&["d"]));
        assert_eq!(paused(&worker_flows), ["a", "d"]);
        worker_flows.stop(&names(&["e"]));
        assert_eq!(worker_flows.names(), names(&["a", "b", "c", "d"]));
        assert_eq!(handles[0].frame_count(), 0);
        assert_eq!(handles[1].frame_count(), 1);
        assert_eq!(paused(&worker_flows), ["a", "d"]);
    }

    #[test]
    fn started_flows_go_last_replacing_their_old_patterns_and_leaving_the_others() {
        let (mut worker_flows, handles) = abc();
        worker_flows.pause(&names(&["b"]));
        let queue = worker_flows.queue();
        let changes = queue.change_count();
        let (add, added) = addition(&["d", "a"]);

        let Ok(changed) = worker_flows.start(add) else {
            panic!("the queue is open");
        };

        assert_eq!(queue.change_count(), changes + 1);
        assert_eq!(changed, names(&["d", "a"]));
        assert_eq!(worker_flows.names(), names(&["b", "c", "d", "a"]));
        assert_eq!(paused(&worker_flows), ["b"]);
        assert_eq!(states(&handles), [(true, 0), (false, 1), (false, 1)]);
        assert_eq!(states(&added), [(false, 1), (false, 1)]);
        // Each name still goes with its own pattern.
        worker_flows.pause(&names(&["c", "d"]));
        assert!(handles[2].is_paused() && added[0].is_paused());
        assert!(!added[1].is_paused());
        worker_flows.stop(&names(&["a"]));
        assert_eq!(states(&added), [(false, 1), (true, 0)]);
    }

    #[test]
    fn starting_all_flows_of_a_worker_over_stops_every_old_pattern() {
        let (mut worker_flows, handles) = abc();
        let queue = worker_flows.queue();
        let (add, added) = addition(&["c", "a", "b"]);

        let Ok(changed) = worker_flows.start(add) else {
            panic!("the queue is open");
        };

        assert_eq!(queue.change_count(), 1);
        assert_eq!(changed, names(&["c", "a", "b"]));
        assert_eq!(worker_flows.names(), names(&["c", "a", "b"]));
        assert_eq!(states(&handles), [(true, 0), (true, 0), (true, 0)]);
        assert_eq!(states(&added), [(false, 1), (false, 1), (false, 1)]);
    }

    #[test]
    fn starting_a_paused_flow_replaces_it_by_one_that_is_not_paused() {
        let (mut worker_flows, handles) = abc();
        worker_flows.pause(&names(&["a"]));
        let (add, added) = addition(&["a"]);

        assert!(worker_flows.start(add).is_ok());

        assert_eq!(worker_flows.names(), names(&["b", "c", "a"]));
        assert_eq!(paused(&worker_flows), names(&[]));
        assert!(!added[0].is_paused());
        assert_eq!(states(&handles), [(true, 0), (false, 1), (false, 1)]);
    }

    #[test]
    fn a_start_on_a_closed_queue_hands_the_flows_back_and_changes_nothing() {
        let (mut worker_flows, handles) = abc();
        worker_flows.pause(&names(&["a"]));
        worker_flows.queue().close_as_the_worker();
        // "a" is in the worker, "d" is not.
        let (add, added) = addition(&["d", "a"]);

        let Err(handed_back) = worker_flows.start(add) else {
            panic!("the queue is closed");
        };

        assert_eq!(handed_back.port, "p1");
        assert_eq!(handed_back.flow_names, names(&["d", "a"]));
        assert_eq!(handed_back.patterns.len(), 2);
        assert_eq!(states(&added), [(false, 1), (false, 1)]);
        assert_eq!(worker_flows.names(), names(&["a", "b", "c"]));
        assert_eq!(paused(&worker_flows), ["a"]);
        assert_eq!(states(&handles), [(false, 1), (false, 1), (false, 1)]);
        // Each name still goes with its own pattern.
        worker_flows.stop(&names(&["a"]));
        assert_eq!(states(&handles), [(true, 0), (false, 1), (false, 1)]);
    }

    #[test]
    fn a_closed_queue_hands_the_added_flows_back_and_changes_nothing() {
        let (mut worker_flows, handles) = abc();
        worker_flows.pause(&names(&["a"]));
        worker_flows.queue().close_as_the_worker();
        let (add, _) = addition(&["d"]);

        let Err(handed_back) = worker_flows.resume(&names(&["a", "d"]), Some(add)) else {
            panic!("the queue is closed");
        };

        assert_eq!(handed_back.port, "p1");
        assert_eq!(handed_back.flow_names, names(&["d"]));
        assert_eq!(handed_back.patterns.len(), 1);
        assert_eq!(handed_back.patterns[0].frame_count(), 1);
        assert_eq!(worker_flows.names(), names(&["a", "b", "c"]));
        assert!(handles[0].is_paused());
        // Without an addition there is nothing to hand back.
        assert_eq!(resume(&mut worker_flows, &["a"]), names(&[]));
        assert_eq!(worker_flows.pause(&names(&["b"])), names(&[]));
    }

    #[test]
    fn several_flows_are_changed_in_one_step() {
        let (mut worker_flows, _) = abc();
        let queue = worker_flows.queue();

        worker_flows.pause(&names(&["a", "b", "c"]));
        assert_eq!(queue.change_count(), 1);
        let (add, _) = addition(&["d", "e"]);
        assert!(worker_flows.resume(&names(&["a", "b"]), Some(add)).is_ok());
        assert_eq!(queue.change_count(), 2);
        worker_flows.stop(&names(&["a", "c", "e"]));
        assert_eq!(queue.change_count(), 3);
    }

    #[test]
    fn every_stopped_flow_is_signaled_before_any_is_waited_for() {
        let (mut worker_flows, handles) = abc();
        // As a worker on the first pattern does, so that waiting for it blocks.
        let on_a = handles[0].hold();

        let stopping = std::thread::spawn(move || worker_flows.stop(&names(&["a", "b", "c"])));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !handles.iter().all(PatternHandle::is_signaled) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let signaled: Vec<bool> = handles.iter().map(PatternHandle::is_signaled).collect();
        drop(on_a);
        stopping.join().unwrap();

        assert_eq!(signaled, [true, true, true]);
    }

    #[test]
    fn the_queue_is_free_while_a_stopped_flow_is_waited_for() {
        let (mut worker_flows, handles) = abc();
        let queue = worker_flows.queue();
        // As a worker on the first pattern does, so that waiting for it blocks.
        let on_a = handles[0].hold();

        let stopping = std::thread::spawn(move || worker_flows.stop(&names(&["a"])));
        let deadline = Instant::now() + Duration::from_secs(5);
        // Free before the stop is signaled too, so that is waited for first.
        while !(handles[0].is_signaled() && !queue.is_locked()) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let free = handles[0].is_signaled() && !queue.is_locked();
        drop(on_a);
        stopping.join().unwrap();

        assert!(free, "the queue stays locked while the stop waits");
    }

    #[test]
    fn the_queue_is_free_while_a_start_waits_for_an_old_pattern() {
        let (mut worker_flows, handles) = abc();
        let queue = worker_flows.queue();
        // As a worker on the first pattern does, so that waiting for it blocks.
        let on_a = handles[0].hold();
        let (add, _) = addition(&["a"]);

        let starting = std::thread::spawn(move || worker_flows.start(add).is_ok());
        let deadline = Instant::now() + Duration::from_secs(5);
        // Free before the stop is signaled too, so that is waited for first.
        while !(handles[0].is_signaled() && !queue.is_locked()) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let free = handles[0].is_signaled() && !queue.is_locked();
        drop(on_a);

        assert!(starting.join().unwrap(), "the queue is open");
        assert!(free, "the queue stays locked while the start waits");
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
            size: Some(Box::new(model::Size {
                choice: "fixed".into(),
                fixed: Some(size),
                ..Default::default()
            })),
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
        let start = |limit| plan_start(&names(&["f2"]), &running, &current, &limited(limit));

        assert_eq!(start(needed).unwrap().starts.len(), 1);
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
    fn a_start_is_limited_together_with_the_running_flows_of_its_port() {
        let on_p1 = names(&["f1", "f2"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let (f1, f2) = (sized("f1", "p1", 1000), sized("f2", "p1", 100));
        // f2, which is started over, counts once.
        let needed = table_bytes(&f1) + table_bytes(&f2);
        let current = flows(&[f1, f2]);
        let start = |limit| plan_start(&names(&["f2"]), &running, &current, &limited(limit));

        assert_eq!(start(needed).unwrap().adds.len(), 1);
        let Err(err) = start(needed - 1) else {
            panic!("expected an error");
        };
        assert!(
            err.to_string()
                .contains(&format!("limit of {} bytes", needed - 1)),
            "{err}"
        );
    }

    #[test]
    fn the_limit_counts_a_restarted_flow_once() {
        let f1 = names(&["f1"]);
        let running = RunningFlows::from([("p1", f1.as_slice())]);
        let flow = sized("f1", "p1", 100);
        let needed = table_bytes(&flow);
        let current = flows(&[flow]);

        plan_start(&f1, &running, &current, &limited(needed)).unwrap();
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
            match plan_start(&f1, &running, &current, &limited(limit)) {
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
            let Err(err) = plan_start(&f1, &running, &current, &limited(u64::MAX)) else {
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

    fn counters(list: &[&str]) -> HashMap<String, FlowCounters> {
        list.iter()
            .map(|s| {
                // Unsigned, as those of a flow without rx_names like [`flow`].
                let counters = FlowCounters {
                    signature: None,
                    counters: Arc::default(),
                };
                (s.to_string(), counters)
            })
            .collect()
    }

    /// [`counters`] of flows with rx_names.
    fn signed_counters(list: &[&str]) -> HashMap<String, FlowCounters> {
        let mut signed = counters(list);
        for flow in signed.values_mut() {
            flow.signature = Some(SIGNATURES.next());
        }
        signed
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
    fn a_start_plans_only_the_started_flows_adding_them_to_running_workers() {
        let (on_p1, idle) = (names(&["z", "m"]), names(&[]));
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", idle.as_slice())]);
        let current = flows(&[
            received("a", "p1"),
            received("m", "p1"),
            received("z", "p1"),
            received("c", "p2"),
        ]);

        let plan = plan_start(
            &names(&["a", "z", "c"]),
            &running,
            &current,
            &limited(u64::MAX),
        )
        .unwrap();

        assert_eq!(
            summary(&plan.adds),
            [("p1", names(&["a", "z"]), names(&["a", "z"]))]
        );
        assert_eq!(
            summary(&plan.starts),
            [("p2", names(&["c"]), names(&["c"]))]
        );
        let (add, start) = (&plan.adds[0], &plan.starts[0]);
        assert_eq!((add.patterns.len(), start.patterns.len()), (2, 1));
        let mut signatures = HashSet::new();
        for port in [add, start] {
            for (name, fresh) in &port.new_counters {
                assert_eq!(planned_signature(port, name), fresh.signature, "{name}");
                assert!(signatures.insert(fresh.signature.unwrap()), "{name}");
            }
        }
        assert_eq!(signatures.len(), 3);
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

        let plan = plan_start(
            &names(&["f3", "f2"]),
            &running,
            &current,
            &limited(u64::MAX),
        )
        .unwrap();

        assert_eq!(
            summary(&plan.adds),
            [("p1", names(&["f2"]), names(&["f2"]))]
        );
        assert_eq!(
            summary(&plan.starts),
            [("p2", names(&["f3"]), names(&["f3"]))]
        );
        assert_eq!(plan.adds[0].patterns.len(), 1);
        assert_eq!(plan.starts[0].patterns.len(), 1);
        for port in [&plan.adds[0], &plan.starts[0]] {
            assert_eq!(Arc::strong_count(&port.new_counters[0].1.counters), 2);
        }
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
            &limited(u64::MAX),
        )
        .unwrap();

        assert!(plan.starts.is_empty());

        assert_eq!(
            summary(&plan.adds),
            [("p1", names(&["f1"]), names(&["f1"]))]
        );
        assert_eq!(plan.adds[0].patterns.len(), 1);
    }

    #[test]
    fn starting_a_flow_of_a_missing_port_is_rejected() {
        let current = flows(&[flow("f1", "p1", 10)]);
        let Err(err) = plan_start(
            &names(&["f1"]),
            &RunningFlows::new(),
            &current,
            &limited(u64::MAX),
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
        too_small.size = Some(Box::new(model::Size {
            choice: "fixed".into(),
            fixed: Some(1),
            ..Default::default()
        }));
        let current = flows(&[flow("f1", "p1", 10), flow("f2", "p1", 10), too_small]);

        // p1 expands before p2 fails; nothing of it may survive.
        let Err(err) = plan_start(
            &names(&["f2", "f3"]),
            &running,
            &current,
            &limited(u64::MAX),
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
            &limited(u64::MAX),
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
            &limited(u64::MAX),
        )
        .unwrap();

        assert_eq!(plan.starts[0].flow_names, names(&["z", "a"]));
        assert_eq!(plan.starts[0].patterns.len(), 2);
    }

    #[test]
    fn flows_started_together_on_one_port_share_its_worker() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        let current = flows(&[flow("a", "p1", 10), flow("z", "p1", 10)]);

        let plan = plan_start(&names(&["z", "a"]), &running, &current, &limited(u64::MAX)).unwrap();

        assert_eq!(
            summary(&plan.starts),
            [("p1", names(&["z", "a"]), names(&["z", "a"]))]
        );
        assert_eq!(plan.starts[0].patterns.len(), 2);
    }

    #[test]
    fn only_a_new_flow_is_added_to_the_worker_of_its_port() {
        let on_p1 = names(&["z", "m"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("m", "p1", 10),
            flow("z", "p1", 10),
        ]);

        let plan = plan_start(&names(&["a"]), &running, &current, &limited(u64::MAX)).unwrap();

        assert_eq!(summary(&plan.adds), [("p1", names(&["a"]), names(&["a"]))]);
        assert!(plan.starts.is_empty());
        assert_eq!(plan.adds[0].patterns.len(), 1);
    }

    #[test]
    fn restarting_one_of_several_flows_plans_and_resets_only_it() {
        let on_p1 = names(&["z", "m"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[flow("m", "p1", 10), flow("z", "p1", 10)]);

        let plan = plan_start(&names(&["z"]), &running, &current, &limited(u64::MAX)).unwrap();

        assert_eq!(summary(&plan.adds), [("p1", names(&["z"]), names(&["z"]))]);
        assert!(plan.starts.is_empty());
        assert_eq!(plan.adds[0].patterns.len(), 1);
        assert_eq!(
            Arc::strong_count(&plan.adds[0].new_counters[0].1.counters),
            2
        );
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
                .and_then(|c| c.expand(Arc::new(PortCounters::new()), None, None))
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
            size: Some(Box::new(model::Size {
                choice: "fixed".into(),
                fixed: Some(64),
                ..Default::default()
            })),
            ..terse.clone()
        };
        check(&without_size, &with_default_size).unwrap_err();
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
    fn resuming_running_flows_starts_and_adds_nothing() {
        let (on_p1, on_p2) = (names(&["a", "b"]), names(&["c"]));
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", on_p2.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("b", "p1", 10),
            flow("c", "p2", 10),
        ]);
        // All flows of a port, and only some of them.
        for target in [&["b", "a"][..], &["a", "c"][..]] {
            let plan = plan_resume(
                &names(target),
                &running,
                &current,
                &counters(&["a", "b", "c"]),
                &limited(u64::MAX),
            )
            .unwrap();

            assert!(plan.starts.is_empty(), "{target:?}");
            assert!(plan.adds.is_empty(), "{target:?}");
        }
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
            &limited(u64::MAX),
        )
        .unwrap();

        assert!(plan.adds.is_empty());
        assert_eq!(
            summary(&plan.starts),
            [("p2", names(&["z", "a"]), names(&["a"]))]
        );
        assert_eq!(plan.starts[0].patterns.len(), 2);
        // z's pattern counts into the existing counters.
        assert_eq!(Arc::strong_count(&old["z"].counters), 2);
        assert_eq!(
            Arc::strong_count(&plan.starts[0].new_counters[0].1.counters),
            2
        );
    }

    #[test]
    fn resumed_flows_are_limited_to_a_total_table_size_across_ports() {
        let (on_p2, idle) = (names(&["f1"]), names(&[]));
        // f1 runs on p2, which this resume does not touch.
        let running = RunningFlows::from([("p1", idle.as_slice()), ("p2", on_p2.as_slice())]);
        let (f1, f2) = (sized("f1", "p2", 1000), sized("f2", "p1", 100));
        let needed = table_bytes(&f1) + table_bytes(&f2);
        let current = flows(&[f1, f2]);
        let resume = |limit| {
            plan_resume(
                &names(&["f2"]),
                &running,
                &current,
                &HashMap::new(),
                &limited(limit),
            )
        };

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
    fn resuming_stopped_flows_of_a_port_with_a_worker_adds_only_those() {
        let (on_p1, idle) = (names(&["a", "p"]), names(&[]));
        let running = RunningFlows::from([("p1", on_p1.as_slice()), ("p2", idle.as_slice())]);
        let current = flows(&[
            flow("a", "p1", 10),
            flow("p", "p1", 10),
            flow("b", "p1", 10),
            flow("c", "p1", 10),
            flow("d", "p2", 10),
        ]);
        let old = counters(&["a", "c"]);

        let plan = plan_resume(
            &names(&["c", "a", "d", "b", "c"]),
            &running,
            &current,
            &old,
            &limited(u64::MAX),
        )
        .unwrap();

        assert_eq!(
            summary(&plan.adds),
            [("p1", names(&["c", "b"]), names(&["b"]))]
        );
        assert_eq!(
            summary(&plan.starts),
            [("p2", names(&["d"]), names(&["d"]))]
        );
        assert_eq!(plan.adds[0].patterns.len(), 2);
        assert_eq!(plan.starts[0].patterns.len(), 1);
        // c's pattern counts into the existing counters.
        assert_eq!(Arc::strong_count(&old["c"].counters), 2);
        assert_eq!(Arc::strong_count(&old["a"].counters), 1);
        assert_eq!(
            Arc::strong_count(&plan.adds[0].new_counters[0].1.counters),
            2
        );
    }

    #[test]
    fn flows_added_to_a_worker_are_limited_together_with_its_running_ones() {
        let on_p1 = names(&["f1"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let (f1, f2) = (sized("f1", "p1", 1000), sized("f2", "p1", 100));
        let needed = table_bytes(&f1) + table_bytes(&f2);
        let current = flows(&[f1, f2]);
        let resume = |limit| {
            plan_resume(
                &names(&["f2"]),
                &running,
                &current,
                &HashMap::new(),
                &limited(limit),
            )
        };

        assert_eq!(resume(needed).unwrap().adds.len(), 1);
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
    fn a_flow_of_a_tx_worker_is_started_or_paused_and_any_other_stopped() {
        let (mut worker_flows, _) = abc();
        for paused in [false, true] {
            if paused {
                worker_flows.pause(&names(&["b"]));
            }
            let b = if paused { "paused" } else { "started" };
            for (name, expected) in [("a", "started"), ("b", b), ("x", "stopped")] {
                assert_eq!(
                    flow_transmit(name, Some(&worker_flows)),
                    expected,
                    "{name} {paused}"
                );
            }
        }
        assert_eq!(flow_transmit("a", None), "stopped");
    }

    /// A flow at 10 % of the line rate.
    fn percent(name: &str, tx: &str) -> model::Flow {
        model::Flow {
            rate: Some(
                serde_json::from_value(json!({"choice": "percentage", "percentage": 10})).unwrap(),
            ),
            ..flow(name, tx, 10)
        }
    }

    fn rates(plan: &[PortStart]) -> Vec<Option<Rate>> {
        plan.iter()
            .flat_map(|start| start.patterns.iter().map(TxPattern::rate))
            .collect()
    }

    /// 1 Gbit/s on p1 and 10 Gbit/s on any other port.
    fn speeds(port: &str) -> Result<Option<u32>> {
        Ok(Some(if port == "p1" { 1_000 } else { 10_000 }))
    }

    #[test]
    fn started_and_resumed_flows_take_the_link_speed_of_their_own_port() {
        let (idle, on_p2) = (names(&[]), names(&["c"]));
        let running = RunningFlows::from([("p1", idle.as_slice()), ("p2", on_p2.as_slice())]);
        let current = flows(&[percent("a", "p1"), percent("b", "p2"), percent("c", "p2")]);
        let resources = Resources {
            table_bytes: u64::MAX,
            link_speed: &speeds,
            signatures: &SIGNATURES,
        };
        let target = names(&["a", "b"]);

        let started = plan_start(&target, &running, &current, &resources).unwrap();
        let resumed =
            plan_resume(&target, &running, &current, &HashMap::new(), &resources).unwrap();

        let (slow, fast) = (
            Some(Rate::LineBps(100_000_000)),
            Some(Rate::LineBps(1_000_000_000)),
        );
        assert_eq!(rates(&started.starts), [slow]);
        assert_eq!(rates(&started.adds), [fast]);
        assert_eq!(rates(&resumed.starts), [slow]);
        assert_eq!(rates(&resumed.adds), [fast]);
    }

    type LinkSpeed = dyn Fn(&str) -> Result<Option<u32>>;

    #[test]
    fn a_link_speed_that_is_needed_but_not_known_fails_the_start() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        let current = flows(&[percent("a", "p1")]);
        let unknown = |_: &str| Ok(None);
        let unreadable = |_: &str| -> Result<Option<u32>> { bail!("the device is gone") };
        let lookups: [(&LinkSpeed, &str); 2] = [
            (&unknown, "e.g. because the link is down"),
            (&unreadable, "the device is gone"),
        ];

        for (link_speed, cause) in lookups {
            let resources = Resources {
                table_bytes: u64::MAX,
                link_speed,
                signatures: &SIGNATURES,
            };
            let a = names(&["a"]);
            let start = plan_start(&a, &running, &current, &resources).map(|_| ());
            let resume =
                plan_resume(&a, &running, &current, &HashMap::new(), &resources).map(|_| ());

            for err in [start.unwrap_err(), resume.unwrap_err()] {
                let msg = format!("{err:#}");
                for part in ["flow \"a\"", "port \"p1\"", cause] {
                    assert!(msg.contains(part), "{msg}");
                }
                assert_eq!(msg.matches("flow \"a\"").count(), 1, "{msg}");
            }
        }
    }

    #[test]
    fn flows_without_a_percentage_start_without_the_link_speed_being_read() {
        let (idle, on_p2) = (names(&[]), names(&["c"]));
        let running = RunningFlows::from([("p1", idle.as_slice()), ("p2", on_p2.as_slice())]);
        // c stays in its worker, which this start does not touch.
        let current = flows(&[flow("a", "p1", 10), percent("c", "p2")]);

        plan_start(&names(&["a"]), &running, &current, &limited(u64::MAX)).unwrap();
    }

    #[test]
    fn a_start_reads_no_link_speed_for_the_running_flows_of_its_port() {
        let on_p1 = names(&["c"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[flow("a", "p1", 10), percent("c", "p1")]);

        plan_start(&names(&["a"]), &running, &current, &limited(u64::MAX)).unwrap();
    }

    /// [`flow`] received on "p2".
    fn received(name: &str, tx: &str) -> model::Flow {
        let mut flow = flow(name, tx, 10);
        flow.tx_rx.port.as_mut().unwrap().rx_names = names(&["p2"]);
        flow
    }

    /// The signature in the first frame of the pattern of the flow `name`.
    fn planned_signature(plan: &PortStart, name: &str) -> Option<Signature> {
        let at = plan.flow_names.iter().position(|n| n == name).unwrap();
        Signature::read(&plan.patterns[at].frame_at(0))
    }

    #[test]
    fn every_started_flow_gets_a_fresh_signature_of_its_own() {
        let on_p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", on_p1.as_slice())]);
        let current = flows(&[
            received("a", "p1"),
            received("b", "p1"),
            received("c", "p1"),
        ]);
        let old = signed_counters(&["a", "b"]);

        let plan = plan_start(&names(&["b", "c"]), &running, &current, &limited(u64::MAX)).unwrap();

        let [port] = &plan.adds[..] else {
            panic!("one port");
        };
        let fresh: HashMap<&str, &FlowCounters> = port
            .new_counters
            .iter()
            .map(|(name, c)| (name.as_str(), c))
            .collect();
        // The running "a" is not planned, so its pattern keeps what it has.
        assert!(plan.starts.is_empty());
        assert_eq!(port.flow_names, names(&["b", "c"]));
        assert_eq!(port.patterns.len(), 2);
        assert_eq!(fresh.len(), 2);
        let (a, b, c) = (
            old["a"].signature,
            fresh["b"].signature,
            fresh["c"].signature,
        );
        assert_ne!(b, old["b"].signature);
        assert!(b != c && b != a && c != a);
        for (name, signature) in [("b", b), ("c", c)] {
            assert_eq!(planned_signature(port, name), signature, "{name}");
        }
    }

    #[test]
    fn a_resumed_flow_keeps_its_signature_and_gets_one_only_with_new_counters() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        let current = flows(&[received("a", "p1"), received("b", "p1")]);
        let old = signed_counters(&["a"]);

        let plan = plan_resume(
            &names(&["a", "b"]),
            &running,
            &current,
            &old,
            &limited(u64::MAX),
        )
        .unwrap();

        let [port] = &plan.starts[..] else {
            panic!("one port");
        };
        let [(name, fresh)] = &port.new_counters[..] else {
            panic!("new counters for \"b\" only");
        };
        assert_eq!(name, "b");
        assert_ne!(fresh.signature, old["a"].signature);
        assert_eq!(planned_signature(port, "a"), old["a"].signature);
        assert_eq!(planned_signature(port, "b"), fresh.signature);
    }

    #[test]
    fn a_size_update_keeps_the_signature_of_a_flow() {
        let p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", &p1[..])]);
        let flows = flows(&[received("a", "p1")]);
        let counters = signed_counters(&["a"]);

        let plan = plan_update(&p1, SIZE, &running, &flows, &counters, &limited(u64::MAX)).unwrap();

        let frames = plan[0].flows[0].1.frames.as_ref().unwrap();
        assert_eq!(
            Signature::read(&frames[0].to_bytes()),
            counters["a"].signature
        );
    }

    #[test]
    fn a_size_update_of_a_running_flow_without_counters_is_an_error() {
        let p1 = names(&["a"]);
        let running = RunningFlows::from([("p1", &p1[..])]);
        let flows = flows(&[received("a", "p1")]);

        let plan = |properties| {
            let none = HashMap::new();
            plan_update(&p1, properties, &running, &flows, &none, &limited(u64::MAX))
        };

        let msg = format!("{:#}", plan(SIZE).unwrap_err());
        assert!(
            msg.contains("flow \"a\" is running without counters"),
            "{msg}"
        );
        // No frames are built for a new rate.
        plan(RATE).unwrap();
    }

    /// The names of the flows each port counts, in port name order, each found
    /// by its signature.
    fn counted<'a>(
        tables: &HashMap<String, FlowTable>,
        given: &[(&'a str, &FlowCounters)],
    ) -> BTreeMap<String, Vec<&'a str>> {
        tables
            .iter()
            .map(|(port, table)| {
                let mut names: Vec<&str> = given
                    .iter()
                    .filter(|(_, c)| {
                        c.signature
                            .and_then(|signature| table.get(&signature))
                            .is_some_and(|t| Arc::ptr_eq(t, &c.counters))
                    })
                    .map(|&(name, _)| name)
                    .collect();
                names.sort();
                assert_eq!(names.len(), table.len(), "{port}");
                (port.clone(), names)
            })
            .collect()
    }

    #[test]
    fn each_rx_port_counts_the_configured_flows_that_name_it() {
        let receiving = |name: &str, rx_names: &[&str]| {
            let mut flow = flow(name, "p1", 10);
            flow.tx_rx.port.as_mut().unwrap().rx_names = names(rx_names);
            flow
        };
        // Nothing is received on "p1".
        let current = flows(&[
            receiving("a", &["p2", "p3"]),
            receiving("b", &["p3"]),
            receiving("c", &[]),
            receiving("d", &["p2"]),
        ]);
        // "gone" is not configured any more, and "d" has no counters.
        let given = signed_counters(&["a", "b", "c", "gone"]);
        // Counters of frames that are not signed, of a flow that has rx_names
        // by now.
        let mut unsigned = signed_counters(&["a"]);
        unsigned.get_mut("a").unwrap().signature = None;
        // Both the old and the new counters of a flow that is restarted.
        let restarted = signed_counters(&["b"]);

        let tables = rx_tables(&current, given.iter().chain(&restarted).chain(&unsigned));

        let mut all: Vec<(&str, &FlowCounters)> =
            given.iter().map(|(n, c)| (n.as_str(), c)).collect();
        all.push(("b", &restarted["b"]));
        assert_eq!(
            counted(&tables, &all),
            BTreeMap::from([
                ("p2".to_string(), vec!["a"]),
                ("p3".to_string(), vec!["a", "b", "b"]),
            ])
        );
    }

    #[test]
    fn the_loss_is_the_share_of_the_sent_frames_that_were_not_received() {
        for (tx, rx, expected) in [
            (0, 0, 0.0),
            (0, 5, 0.0),
            (100, 100, 0.0),
            (100, 75, 25.0),
            (100, 0, 100.0),
            (100, 101, 0.0),
        ] {
            assert_eq!(loss(tx, rx), expected, "({tx}, {rx})");
        }
    }

    #[test]
    fn publishing_replaces_the_flows_of_every_port() {
        let all = signed_counters(&["old", "new"]);
        let (old, new) = (&all["old"], &all["new"]);
        let table = |flow: &FlowCounters| -> FlowTable {
            HashMap::from([(flow.signature.unwrap(), flow.counters.clone())])
        };
        let (p1, p2) = (RxFlows::default(), RxFlows::default());
        p1.set(table(old));
        p2.set(table(old));

        publish(
            [("p1", &p1), ("p2", &p2)],
            HashMap::from([("p1".to_string(), table(new))]),
        );

        assert!(new.is_counted_on(&p1) && !old.is_counted_on(&p1));
        // Nothing left to count.
        assert!(!new.is_counted_on(&p2) && !old.is_counted_on(&p2));
    }

    #[test]
    fn a_flow_without_rx_names_gets_counters_without_a_signature() {
        let idle = names(&[]);
        let running = RunningFlows::from([("p1", idle.as_slice())]);
        let current = flows(&[flow("a", "p1", 10)]);

        let plan = plan_start(&names(&["a"]), &running, &current, &limited(u64::MAX)).unwrap();

        let [port] = &plan.starts[..] else {
            panic!("one port");
        };
        assert_eq!(port.new_counters[0].1.signature, None);
        // Without an IP payload to hold it, a signature would show in the
        // zeros after the header.
        assert_eq!(port.patterns[0].frame_at(0)[34..], [0; 26]);
    }

    #[test]
    fn counters_are_stale_once_rx_names_are_given_to_their_flow_or_taken_from_it() {
        let current = flows(&[
            received("kept", "p1"),
            received("given", "p1"),
            flow("taken", "p1", 10),
            flow("never", "p1", 10),
            received("fresh", "p1"),
        ]);
        let mut old = signed_counters(&["kept", "given", "taken", "never", "gone"]);
        for name in ["given", "never"] {
            old.get_mut(name).unwrap().signature = None;
        }
        // Not configured, with and without a signature.
        let mut gone = old["gone"].clone();
        gone.signature = None;
        old.insert("gone too".to_string(), gone);

        let mut stale = stale_counters(&current, &old);

        stale.sort();
        assert_eq!(stale, names(&["given", "taken"]));
        // Which other ports receive makes no difference.
        let mut moved = received("kept", "p1");
        moved.tx_rx.port.as_mut().unwrap().rx_names = names(&["p3", "p4"]);
        assert!(stale_counters(&flows(&[moved]), &old).is_empty());
    }

    #[test]
    fn the_new_counters_of_a_resume_are_those_of_its_starts_and_its_additions() {
        let (on_p1, on_p2) = (names(&["x"]), names(&[]));
        let running = RunningFlows::from([("p1", &on_p1[..]), ("p2", &on_p2[..])]);
        let current = flows(&[
            received("x", "p1"),
            received("added", "p1"),
            received("started", "p2"),
        ]);
        let target = names(&["added", "started"]);
        let old = signed_counters(&["x"]);

        let plan = plan_resume(&target, &running, &current, &old, &limited(u64::MAX)).unwrap();

        assert_eq!((plan.starts.len(), plan.adds.len()), (1, 1));
        let collected = |counters: Vec<(String, FlowCounters)>| {
            let mut names: Vec<String> = counters.into_iter().map(|(name, _)| name).collect();
            names.sort();
            names
        };
        assert_eq!(collected(plan.new_counters()), names(&["added", "started"]));
        assert_eq!(
            collected(
                plan.adds
                    .iter()
                    .flat_map(|add| add.new_counters.clone())
                    .collect()
            ),
            names(&["added"])
        );
    }
}
