//! Daemon mode: the process starts idle and is driven entirely through
//! an Open Traffic Generator (OTG) REST API (see [`api`] and
//! [`otg`]). The API thread translates requests into [`Command`]s sent
//! over a channel; this module executes them serially on the main
//! lcore, which keeps every DPDK control-path call on one thread and
//! the worker lifecycle in one place.
//!
//! Ports are configured declaratively (`POST /config`): once added, a
//! port immediately starts its link and an Rx worker that runs for as
//! long as the port exists (needed for capture and Rx metrics).
//! Flows can also be changed one by one (the `PATCH /config` endpoints),
//! including the rate and size of those that are transmitting.
//! Only Tx (`traffic.flow_transmit`) and capture (`port.capture`) are
//! separately start/stoppable, matching the OTG control model.

mod access;
mod api;
mod flows;
mod http;
mod memory;
mod otg;
mod patch;
mod ports;

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::{Arc, RwLock, mpsc},
    time::{Duration, Instant},
};

use anyhow::{Context as aContext, Result, bail, ensure};
use tokio::sync::oneshot;
use tracing::{error, info, warn};

use crate::{
    backend::{
        Backend, CaptureSettings, Port as _, Worker,
        dpdk::{DpdkBackend, Lcore, PortLink},
    },
    capture_file,
    capture_format::CaptureFormat,
    config::{Config, PortConfig, find_duplicate_pci},
    daemon::{
        flows::{
            FlowCounters, Operation, PortStart, Resources, RunningFlows, TxPlan, WorkerFlows,
            apply_to_workers, check_running_flows, flow_transmit, loss, plan_resume, plan_start,
            plan_stop, publish, resolve_names, rx_tables, stale_counters, update_workers,
        },
        otg::{
            capture::{CaptureQuery, Packets},
            flow::FlowConfig,
            model,
            patch::{FlowsAppend, FlowsDelete, FlowsUpdate},
        },
        patch::PlannedUpdate,
        ports::{CurrentPort, PortOps, apply_plan, plan_ports},
    },
    proto::signature::SignatureSource,
    signal,
    worker::{
        StopFlag,
        pcap::PcapWorker,
        rx::RxWorker,
        rx_flows::{FlowTable, RxFlows},
        stats::{CounterSnapshot, PortCounters},
        tx::TxWorker,
    },
};

type DpdkPort = <DpdkBackend as Backend>::Port;

/// How long the daemon loop sleeps in `recv_timeout` before re-checking
/// the shutdown signal flag. Also bounds how long shutdown can take.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// A request from the API layer; the outcome is sent back over `reply`.
struct Request {
    cmd: Command,
    reply: oneshot::Sender<CmdResult>,
}

enum Command {
    SetConfig(model::Config),
    GetConfig,
    UpdateConfig(FlowsUpdate),
    AppendConfig(FlowsAppend),
    DeleteConfig(FlowsDelete),
    SetControlState(model::ControlAction),
    GetMetrics(model::MetricsSelector),
    GetCapture(CaptureQuery),
    GetVersion,
}

enum Reply {
    Empty,
    /// Success, with what of the request was accepted but ignored.
    Warnings(Vec<String>),
    Config(model::Config),
    Metrics(model::MetricsResponse),
    /// An open capture file and what of it to send.
    Capture {
        file: File,
        format: CaptureFormat,
        packets: Packets,
    },
    Version(model::Version),
}

/// Errors cross the channel as strings so the daemon loop never hands
/// `anyhow::Error` internals to another thread.
type CmdResult = std::result::Result<Reply, String>;

/// A worker occupying one lcore until reaped.
struct Task {
    handle: Lcore,
    stop: StopFlag,
    done: StopFlag,
}

/// Wraps a worker so its completion is observable without blocking on
/// the lcore: `done` is signaled by the worker itself when it returns.
struct Tracked<W> {
    inner: W,
    done: StopFlag,
}

impl<W: Worker> Worker for Tracked<W> {
    fn run(&self) {
        self.inner.run();
        self.done.signal();
    }
}

struct TxTask {
    task: Task,
    /// The flows in the worker.
    flows: WorkerFlows,
}

/// A file that a capture writes or has written.
struct CaptureFile {
    path: PathBuf,
    /// Kept with the file, because the config may change after the capture.
    format: CaptureFormat,
}

struct PcapTask {
    handle: Lcore,
    done: StopFlag,
    file: CaptureFile,
}

struct PortEntry {
    port: Arc<RwLock<DpdkPort>>,
    /// Reads the link of `port` without its lock.
    link: PortLink,
    location: PortConfig,
    /// Always running from the moment the port is added until it is
    /// removed from the config.
    rx: Task,
    tx: Option<TxTask>,
    pcap: Option<PcapTask>,
    /// Port-wide software counters (aggregate across every flow that
    /// has ever transmitted on this port, plus every received frame).
    counters: Arc<PortCounters>,
    /// File of the most recent finished capture, served by `GetCapture`.
    last_pcap: Option<CaptureFile>,
    /// Distinguishes capture files across start/stop cycles.
    pcap_seq: u32,
}

impl PortEntry {
    /// Flows in the running Tx worker; empty if none is running.
    fn tx_flow_names(&self) -> &[String] {
        self.tx.as_ref().map_or(&[], |tx| tx.flows.names())
    }

    /// Stops and reaps the Tx worker, if any.
    fn stop_tx(&mut self, backend: &mut DpdkBackend) {
        if let Some(TxTask { task, .. }) = self.tx.take() {
            task.stop.signal();
            backend.reap(task.handle);
        }
    }

    /// Reclaims lcores of tasks that finished on their own (a Tx worker
    /// that sent all its frames, for instance).
    fn reap_finished(&mut self, backend: &mut DpdkBackend) {
        if self.tx.as_ref().is_some_and(|t| t.task.done.is_signaled()) {
            self.stop_tx(backend);
        }
        if self.pcap.as_ref().is_some_and(|t| t.done.is_signaled()) {
            let t = self.pcap.take().unwrap();
            backend.reap(t.handle);
            self.last_pcap = Some(t.file);
        }
    }
}

/// Tracks the last snapshot of a set of monotonically increasing
/// counters so `GetMetrics` can report a current rate (delta over
/// elapsed time) instead of just the running totals.
#[derive(Default)]
struct RateHistory(HashMap<String, (Instant, [u64; 4])>);

impl RateHistory {
    /// Drops the snapshot of `key`, so that it starts anew.
    fn forget(&mut self, key: &str) {
        self.0.remove(key);
    }

    fn rates(&mut self, key: &str, values: [u64; 4]) -> [f64; 4] {
        let now = Instant::now();
        let rates = match self.0.get(key) {
            Some((prev_t, prev_v)) => {
                let dt = now.duration_since(*prev_t).as_secs_f64();
                if dt <= 0.0 {
                    [0.0; 4]
                } else {
                    let mut r = [0.0; 4];
                    for i in 0..4 {
                        r[i] = values[i].saturating_sub(prev_v[i]) as f64 / dt;
                    }
                    r
                }
            }
            None => [0.0; 4],
        };
        self.0.insert(key.to_string(), (now, values));
        rates
    }
}

/// Runs the daemon until a shutdown signal. Ports and workers only come into
/// being through API commands; at startup nothing but the API server runs.
pub fn run(backend: &mut DpdkBackend, config: &Config) -> Result<()> {
    let meminfo = fs::read_to_string("/proc/meminfo").context("Failed to read /proc/meminfo")?;
    let flow_table_limit = memory::flow_table_limit(&meminfo)?;
    info!("Frame tables of running flows are limited to {flow_table_limit} bytes.");
    let (cmd_tx, cmd_rx) = mpsc::channel::<Request>();
    let http_stop = StopFlag::new();
    let server = api::spawn(
        &config.daemon.listen,
        config.daemon.allowed_hosts.clone(),
        cmd_tx,
        http_stop.clone(),
    )?;
    info!("Daemon listening on {}.", config.daemon.listen);

    let mut daemon = Daemon {
        ports: HashMap::new(),
        flows: HashMap::new(),
        captures: HashMap::new(),
        layer1: Vec::new(),
        flow_counters: HashMap::new(),
        signatures: SignatureSource::new(),
        rx_flows: HashMap::new(),
        port_rates: RateHistory::default(),
        flow_rates: RateHistory::default(),
        flow_table_limit,
        pcap_dir: config.daemon.pcap_dir.clone(),
    };
    while !signal::shutdown_requested() {
        match cmd_rx.recv_timeout(POLL_INTERVAL) {
            Ok(req) => {
                let result = daemon
                    .execute(backend, req.cmd)
                    .map_err(|e| format!("{e:#}"));
                // The client may have hung up already; nothing to do then.
                let _ = req.reply.send(result);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // The API server is gone, so no command can ever arrive again.
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    info!("Shutting down daemon.");
    http_stop.signal();
    // Dropping the receiver fails any request still waiting on the daemon
    // loop (it is answered with 503), so that it does not sit out the API
    // server's shutdown grace period.
    drop(cmd_rx);
    // Every lcore worker must be reaped before the backend drops,
    // otherwise rte_eal_cleanup() spins forever.
    daemon.shutdown(backend);
    if server.join().is_err() {
        error!("API server thread panicked.");
    }
    Ok(())
}

/// What each port is transmitting, for the flow planning functions.
fn running_flows(ports: &HashMap<String, PortEntry>) -> RunningFlows<'_> {
    ports
        .iter()
        .map(|(name, e)| (name.as_str(), e.tx_flow_names()))
        .collect()
}

/// The link speed of the port `name`, as [`PortLink::speed`].
fn link_speed(ports: &HashMap<String, PortEntry>, name: &str) -> Result<Option<u32>> {
    let entry = ports
        .get(name)
        .with_context(|| format!("no port {name:?}"))?;
    entry.link.speed()
}

/// The name of the capture file number `seq` of the port `port`.
fn capture_file_name(port: &str, seq: u32, format: CaptureFormat) -> String {
    format!(
        "pktflow-{}-{seq}.{}",
        port.replace(['/', ' '], "_"),
        format.extension()
    )
}

/// Creates the file of a new capture. An existing file of that name is
/// unlinked rather than truncated: a download may still be streaming it.
fn create_capture_file(path: &Path) -> Result<File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(e)
                .with_context(|| format!("failed to replace capture file {}", path.display()));
        }
        _ => {}
    }
    capture_file::create_private(path)
        .with_context(|| format!("failed to create capture file {}", path.display()))
}

/// Parses and validates the port list of a `POST /config` request, keyed
/// by port name, with its `layer1` settings applied.
fn validate_ports(
    ports: &[model::Port],
    layer1: &[model::Layer1],
) -> Result<HashMap<String, PortConfig>> {
    let mut new_ports: HashMap<String, PortConfig> = HashMap::new();
    for p in ports {
        ensure!(
            new_ports
                .insert(p.name.clone(), p.parsed_location()?)
                .is_none(),
            "duplicate port name {:?}",
            p.name
        );
    }
    // Walk the request order so that the error names the ports stably.
    let pcis = ports
        .iter()
        .map(|p| (p.name.as_str(), new_ports[&p.name].pci()));
    if let Some((first, second, pci)) = find_duplicate_pci(pcis) {
        bail!("duplicate PCI address {pci} on ports {first:?} and {second:?}");
    }
    model::apply_layer1(layer1, &mut new_ports)?;
    Ok(new_ports)
}

/// Parses and validates `flows`, those of a `POST /config` request or those
/// appended or updated by a `PATCH`, against the `ports`, keyed by flow name.
fn validate_flows(
    flows: &[model::Flow],
    ports: &HashMap<String, PortConfig>,
) -> Result<HashMap<String, model::Flow>> {
    let mut new_flows: HashMap<String, model::Flow> = HashMap::new();
    for f in flows {
        let parsed =
            FlowConfig::try_from(f.clone()).with_context(|| format!("flow {:?}", f.name))?;
        ensure!(
            ports.contains_key(&parsed.tx_name),
            "flow {:?}: tx_name {:?} is not a configured port",
            f.name,
            parsed.tx_name
        );
        parsed.check_frame_size(ports[&parsed.tx_name].mtu())?;
        for rx in &parsed.rx_names {
            ensure!(
                ports.contains_key(rx),
                "flow {:?}: rx_names includes unknown port {:?}",
                f.name,
                rx
            );
        }
        ensure!(
            new_flows.insert(f.name.clone(), f.clone()).is_none(),
            "duplicate flow name {:?}",
            f.name
        );
    }
    Ok(new_flows)
}

/// Parses and validates the captures of a `POST /config` request against its
/// `ports`, keyed by capture name.
fn validate_captures(
    captures: &[model::Capture],
    ports: &HashMap<String, PortConfig>,
) -> Result<HashMap<String, model::Capture>> {
    let mut new_captures: HashMap<String, model::Capture> = HashMap::new();
    let mut listed = HashSet::new();
    for c in captures {
        CaptureSettings::try_from(c)?;
        for port_name in &c.port_names {
            ensure!(
                ports.contains_key(port_name),
                "capture {:?}: references unknown port {:?}",
                c.name,
                port_name
            );
        }
        ensure!(
            new_captures.insert(c.name.clone(), c.clone()).is_none(),
            "duplicate capture name {:?}",
            c.name
        );
        // A port has one capture, which says how to capture on it.
        for port_name in &c.port_names {
            ensure!(
                listed.insert(port_name),
                "capture {:?}: port {port_name:?} is listed more than once in captures",
                c.name
            );
        }
    }
    Ok(new_captures)
}

/// The settings of the capture that lists the port `port`.
fn capture_settings(
    captures: &HashMap<String, model::Capture>,
    port: &str,
) -> Result<CaptureSettings> {
    let capture = captures
        .values()
        .find(|c| c.port_names.iter().any(|p| p == port))
        .with_context(|| format!("no capture is configured for port {port:?}"))?;
    CaptureSettings::try_from(capture)
}

/// What outlives a port's removal, so that it can be restored.
struct SavedPort {
    location: PortConfig,
    counters: Arc<PortCounters>,
    last_pcap: Option<CaptureFile>,
    pcap_seq: u32,
}

/// The flows that the port `name` counts, shared with its entry of
/// `rx_flows`, which is created if missing. A restored or re-added port so gets
/// the same ones again.
fn port_rx_flows(rx_flows: &mut HashMap<String, RxFlows>, name: &str) -> RxFlows {
    rx_flows.entry(name.to_string()).or_default().clone()
}

/// Drops the entries of `rx_flows` for ports that are not among `ports`.
fn retain_rx_flows<V>(rx_flows: &mut HashMap<String, RxFlows>, ports: &HashMap<String, V>) {
    rx_flows.retain(|name, _| ports.contains_key(name));
}

/// [`PortOps`] on the real devices.
struct DpdkPortOps<'a> {
    ports: &'a mut HashMap<String, PortEntry>,
    rx_flows: &'a mut HashMap<String, RxFlows>,
    backend: &'a mut DpdkBackend,
}

impl DpdkPortOps<'_> {
    /// Initializes and starts the device and its Rx worker. On failure the
    /// device is removed from the backend again.
    fn bring_up(&mut self, name: &str, saved: SavedPort) -> Result<()> {
        let pci = saved.location.pci().clone();
        let (port, link) = self.backend.add_port(&saved.location)?;
        let up = port.write().unwrap().start();
        if let Err(e) = up {
            drop(port);
            let _ = self.backend.remove_port(pci.as_str());
            return Err(e.context("failed to bring up the port"));
        }
        let stop = StopFlag::new();
        let worker = RxWorker::new(
            port.clone(),
            stop.clone(),
            saved.counters.clone(),
            port_rx_flows(self.rx_flows, name),
        );
        let handle = match self.backend.spawn(worker) {
            Ok(h) => h,
            Err(e) => {
                drop(port);
                let _ = self.backend.remove_port(pci.as_str());
                return Err(e.context("failed to start the Rx worker"));
            }
        };
        info!("Port {name:?} ({pci}) added.");
        self.ports.insert(
            name.to_string(),
            PortEntry {
                port,
                link,
                location: saved.location,
                rx: Task {
                    handle,
                    stop,
                    done: StopFlag::new(),
                },
                tx: None,
                pcap: None,
                counters: saved.counters,
                last_pcap: saved.last_pcap,
                pcap_seq: saved.pcap_seq,
            },
        );
        Ok(())
    }
}

impl PortOps for DpdkPortOps<'_> {
    type Saved = SavedPort;

    fn add(&mut self, name: &str, config: &PortConfig) -> Result<()> {
        self.bring_up(
            name,
            SavedPort {
                location: config.clone(),
                counters: Arc::new(PortCounters::new()),
                last_pcap: None,
                pcap_seq: 0,
            },
        )
    }

    /// The port must have no tx or capture task.
    fn remove(&mut self, name: &str) -> Result<SavedPort> {
        let PortEntry {
            port,
            location,
            rx,
            counters,
            last_pcap,
            pcap_seq,
            ..
        } = self
            .ports
            .remove(name)
            .with_context(|| format!("no port {name:?}"))?;
        rx.stop.signal();
        self.backend.reap(rx.handle);
        // The device is detached when the last `Arc` drops.
        drop(port);
        // Fails only for an unregistered PCI address, which is not expected
        // here; the port would not be restored.
        self.backend.remove_port(location.pci().as_str())?;
        info!("Port {name:?} ({}) removed.", location.pci());
        Ok(SavedPort {
            location,
            counters,
            last_pcap,
            pcap_seq,
        })
    }

    fn restore(&mut self, name: &str, saved: SavedPort) -> Result<()> {
        self.bring_up(name, saved)
    }
}

struct Daemon {
    ports: HashMap<String, PortEntry>,
    /// Stored verbatim so `GetConfig` echoes exactly what was
    /// configured; re-parsed into a [`FlowConfig`] wherever a flow is
    /// actually started or its metrics computed.
    flows: HashMap<String, model::Flow>,
    captures: HashMap<String, model::Capture>,
    layer1: Vec<model::Layer1>,
    /// Per-flow Tx and Rx counters, keyed by flow name. Persist across
    /// start/stop cycles like port counters do, except a `start`
    /// resets the counters of the flows it (re)starts. Those of a flow that
    /// `PATCH /config/delete` deletes are removed. Each comes with the
    /// signature that the frames of the flow carry.
    flow_counters: HashMap<String, FlowCounters>,
    signatures: SignatureSource,
    /// The flows that the Rx worker of each port counts, by port name, shared
    /// with it. Kept apart from [`PortEntry`], so that publishing can be
    /// tested without a DPDK port.
    rx_flows: HashMap<String, RxFlows>,
    port_rates: RateHistory,
    flow_rates: RateHistory,
    /// Most bytes the frame tables of all running flows may take. While flows
    /// are being started over or updated, their old and new tables coexist, so
    /// up to twice this may be used briefly.
    flow_table_limit: u64,
    pcap_dir: PathBuf,
}

impl Daemon {
    fn execute(&mut self, backend: &mut DpdkBackend, cmd: Command) -> Result<Reply> {
        // Reclaim workers that finished on their own (e.g. a fixed_packets
        // flow that sent everything) before any command, so read-only ones
        // like `GetMetrics` never report them as still running.
        self.reap_finished(backend);
        match cmd {
            Command::SetConfig(config) => self.set_config(backend, config),
            Command::GetConfig => Ok(self.get_config()),
            Command::UpdateConfig(update) => self.update_config(update, &self.port_configs()),
            Command::AppendConfig(append) => self.append_config(append, &self.port_configs()),
            Command::DeleteConfig(delete) => self.delete_config(delete),
            Command::SetControlState(action) => self.set_control_state(backend, action),
            Command::GetMetrics(selector) => self.get_metrics(selector),
            Command::GetCapture(req) => self.get_capture(backend, req),
            Command::GetVersion => Ok(Reply::Version(model::Version {
                api_spec_version: "1.61.0".into(),
                sdk_version: env!("CARGO_PKG_VERSION").into(),
                app_version: env!("CARGO_PKG_VERSION").into(),
            })),
        }
    }

    /// Reaps finished Tx/capture workers on every port.
    fn reap_finished(&mut self, backend: &mut DpdkBackend) {
        for entry in self.ports.values_mut() {
            entry.reap_finished(backend);
        }
    }

    fn get_config(&self) -> Reply {
        let mut ports: Vec<model::Port> = self
            .ports
            .iter()
            .map(|(name, e)| model::Port {
                name: name.clone(),
                location: e.location.to_location_string(),
            })
            .collect();
        ports.sort_by(|a, b| a.name.cmp(&b.name));
        Reply::Config(model::Config {
            ports,
            captures: self.captures.values().cloned().collect(),
            flows: self.flows.values().cloned().collect(),
            layer1: self.layer1.clone(),
        })
    }

    // -------------------------------------------------------------
    // POST /config
    // -------------------------------------------------------------

    fn set_config(&mut self, backend: &mut DpdkBackend, config: model::Config) -> Result<Reply> {
        let new_ports = validate_ports(&config.ports, &config.layer1)?;
        let warnings = config.warnings();

        let new_flows = validate_flows(&config.flows, &new_ports)?;

        let new_captures = validate_captures(&config.captures, &new_ports)?;

        let plan = plan_ports(
            self.ports.iter().map(|(name, e)| CurrentPort {
                name,
                config: &e.location,
                tx_running: e.tx.is_some(),
                capture_running: e.pcap.is_some(),
            }),
            &new_ports,
        )?;
        check_running_flows(&running_flows(&self.ports), &self.flows, &new_flows)?;
        let applied = apply_plan(
            &plan,
            &mut DpdkPortOps {
                ports: &mut self.ports,
                rx_flows: &mut self.rx_flows,
                backend,
            },
        );
        if let Err(e) = applied {
            // Those of the ports that were rolled back.
            retain_rx_flows(&mut self.rx_flows, &self.ports);
            return Err(e);
        }
        self.store_config(new_flows, new_captures, config.layer1, &new_ports);
        for warning in &warnings {
            warn!("{warning}");
        }
        Ok(Reply::Warnings(warnings))
    }

    /// What a `POST /config` stores once its `ports` are the existing ones.
    fn store_config(
        &mut self,
        flows: HashMap<String, model::Flow>,
        captures: HashMap<String, model::Capture>,
        layer1: Vec<model::Layer1>,
        ports: &HashMap<String, PortConfig>,
    ) {
        self.captures = captures;
        self.layer1 = layer1;
        // Before the flows are published, which gives every port that is new or
        // kept its table.
        retain_rx_flows(&mut self.rx_flows, ports);
        self.replace_flows(flows);
    }

    // -------------------------------------------------------------
    // PATCH /config, /config/append and /config/delete
    // -------------------------------------------------------------

    /// `ports` are the settings of the configured ports.
    fn update_config(
        &mut self,
        update: FlowsUpdate,
        ports: &HashMap<String, PortConfig>,
    ) -> Result<Reply> {
        // Everything that can fail is done here, before any change.
        let PlannedUpdate {
            flows: new_flows,
            workers: plan,
        } = patch::plan_config_update(
            &self.flows,
            &update,
            ports,
            &running_flows(&self.ports),
            &self.flow_counters,
            &Resources {
                table_bytes: self.flow_table_limit,
                link_speed: &|port| link_speed(&self.ports, port),
                signatures: &self.signatures,
            },
        )?;
        let workers = self
            .ports
            .iter_mut()
            .filter_map(|(name, e)| Some((name.as_str(), &mut e.tx.as_mut()?.flows)));
        for (port, flows) in update_workers(workers, plan)? {
            info!("Tx updated on port {port:?} for flows {flows:?}.");
        }
        // Not through `replace_flows`: only rates and sizes have changed, so
        // every flow keeps its counters and is counted where it was.
        self.flows = new_flows;
        Ok(Reply::Empty)
    }

    /// `ports` are the settings of the configured ports.
    fn append_config(
        &mut self,
        FlowsAppend(added): FlowsAppend,
        ports: &HashMap<String, PortConfig>,
    ) -> Result<Reply> {
        let new_flows = patch::append_flows(&self.flows, &added, ports)?;
        let warnings: Vec<String> = model::flow_warnings(&added).collect();
        self.replace_flows(new_flows);
        for warning in &warnings {
            warn!("{warning}");
        }
        Ok(Reply::Warnings(warnings))
    }

    fn delete_config(&mut self, FlowsDelete(names): FlowsDelete) -> Result<Reply> {
        let new_flows = patch::delete_flows(&self.flows, &names, &running_flows(&self.ports))?;
        for name in &names {
            self.forget_counters(name);
        }
        self.replace_flows(new_flows);
        Ok(Reply::Empty)
    }

    /// What each port has to count: the flows with counters and those of
    /// `added`, which are about to get theirs.
    fn rx_tables<'a>(
        &'a self,
        added: impl IntoIterator<Item = &'a (String, FlowCounters)>,
    ) -> HashMap<String, FlowTable> {
        let added = added.into_iter().map(|(name, c)| (name, c));
        rx_tables(&self.flows, self.flow_counters.iter().chain(added))
    }

    /// Tells every Rx worker what to count, as [`Daemon::rx_tables`] has it.
    fn publish_rx_flows<'a>(&'a self, added: impl IntoIterator<Item = &'a (String, FlowCounters)>) {
        let ports = self.rx_flows.iter().map(|(n, f)| (n.as_str(), f));
        publish(ports, self.rx_tables(added));
    }

    /// Replaces the stored flows by ones that may differ in more than rates and
    /// sizes. Forgets what has been counted for the flows whose counters no
    /// longer fit them, so that they are as flows never started, and tells the
    /// Rx workers what to count now.
    fn replace_flows(&mut self, flows: HashMap<String, model::Flow>) {
        self.flows = flows;
        for name in stale_counters(&self.flows, &self.flow_counters) {
            self.forget_counters(&name);
        }
        self.publish_rx_flows([]);
    }

    /// Removes what has been counted for the flow `name`, and its rate history.
    fn forget_counters(&mut self, name: &str) {
        self.flow_counters.remove(name);
        self.flow_rates.forget(name);
    }

    /// Runs `apply` on `plan`, which starts Tx of flows, with the Rx workers
    /// counting the new counters of the plan as well as the current ones. Afterwards, also if `apply` failed, they count the current ones
    /// only, which drops replaced signatures and those of flows that did not
    /// start.
    fn with_published(
        &mut self,
        plan: TxPlan,
        apply: impl FnOnce(&mut Self, TxPlan) -> Result<()>,
    ) -> Result<()> {
        // Before any Tx starts, so that no frame is received before its flow
        // is known.
        self.publish_rx_flows(&plan.new_counters());
        let applied = apply(self, plan);
        self.publish_rx_flows([]);
        applied
    }

    fn port_configs(&self) -> HashMap<String, PortConfig> {
        self.ports
            .iter()
            .map(|(name, e)| (name.clone(), e.location.clone()))
            .collect()
    }

    // -------------------------------------------------------------
    // POST /control/state
    // -------------------------------------------------------------

    fn set_control_state(
        &mut self,
        backend: &mut DpdkBackend,
        action: model::ControlAction,
    ) -> Result<Reply> {
        match action {
            model::ControlAction::PortLink { port_names, up } => {
                for name in self.resolve_port_names(&port_names)? {
                    self.ports[&name].port.write().unwrap().set_link(up)?;
                }
                Ok(Reply::Empty)
            }
            model::ControlAction::PortCapture { port_names, start } => {
                for name in self.resolve_port_names(&port_names)? {
                    if start {
                        self.start_pcap(backend, &name)?;
                    } else {
                        self.stop_pcap(backend, &name)?;
                    }
                }
                Ok(Reply::Empty)
            }
            model::ControlAction::FlowTransmit { flow_names, state } => {
                let target = self.resolve_flow_names(&flow_names)?;
                match state {
                    model::TransmitState::Start => self.start_flows(backend, &target),
                    model::TransmitState::Stop => self.stop_flows(backend, &target),
                    model::TransmitState::Pause => self.pause_flows(&target),
                    model::TransmitState::Resume => self.resume_flows(backend, &target),
                }
            }
        }
    }

    fn resolve_port_names(&self, names: &[String]) -> Result<Vec<String>> {
        resolve_names("port", names, &self.ports)
    }

    fn resolve_flow_names(&self, names: &[String]) -> Result<Vec<String>> {
        resolve_names("flow", names, &self.flows)
    }

    fn start_pcap(&mut self, backend: &mut DpdkBackend, name: &str) -> Result<()> {
        let dir = self.pcap_dir.clone();
        let pci = self.ports[name].location.pci().clone();
        let settings = capture_settings(&self.captures, name)?;
        let format = settings.format;
        let entry = self.ports.get_mut(name).unwrap();
        entry.reap_finished(backend);
        ensure!(
            entry.pcap.is_none(),
            "capture is already running on port {name:?}"
        );
        let path = dir.join(capture_file_name(name, entry.pcap_seq, format));
        entry.pcap_seq += 1;
        let file = create_capture_file(&path)?;
        let session = match backend.setup_capture(pci.as_str(), file, settings) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&path);
                return Err(e);
            }
        };
        let done = StopFlag::new();
        let worker = Tracked {
            inner: PcapWorker::new(session),
            done: done.clone(),
        };
        let handle = match backend.spawn(worker) {
            Ok(h) => h,
            Err(e) => {
                entry.port.write().unwrap().disable_capture();
                let _ = fs::remove_file(&path);
                return Err(e);
            }
        };
        info!("Capture started on port {name:?} to {}.", path.display());
        entry.pcap = Some(PcapTask {
            handle,
            done,
            file: CaptureFile { path, format },
        });
        Ok(())
    }

    fn stop_pcap(&mut self, backend: &mut DpdkBackend, name: &str) -> Result<()> {
        let entry = self
            .ports
            .get_mut(name)
            .with_context(|| format!("no port {name:?}"))?;
        entry.reap_finished(backend);
        let Some(task) = entry.pcap.take() else {
            // Stopping a capture that is not running is a no-op, matching
            // idempotent OTG state transitions.
            return Ok(());
        };
        entry.port.write().unwrap().disable_capture();
        backend.reap(task.handle);
        entry.last_pcap = Some(task.file);
        info!("Capture stopped on port {name:?}.");
        Ok(())
    }

    fn start_flows(&mut self, backend: &mut DpdkBackend, target: &[String]) -> Result<Reply> {
        // Everything that can fail on the request is done here, before
        // anything is changed.
        let plan = plan_start(
            target,
            &running_flows(&self.ports),
            &self.flows,
            &Resources {
                table_bytes: self.flow_table_limit,
                link_speed: &|port| link_speed(&self.ports, port),
                signatures: &self.signatures,
            },
        )?;
        self.with_published(plan, |daemon, plan| daemon.apply_tx_plan(backend, plan))?;
        Ok(Reply::Empty)
    }

    /// Starts a Tx worker on the port of each of `plan`, with no flow paused,
    /// in place of any worker the port still has.
    fn spawn_tx(&mut self, backend: &mut DpdkBackend, plan: Vec<PortStart>) -> Result<()> {
        for start in plan {
            let port_name = start.port;
            let entry = self
                .ports
                .get_mut(&port_name)
                .with_context(|| format!("no port {port_name:?}"))?;
            entry.stop_tx(backend);
            let stop = StopFlag::new();
            let done = StopFlag::new();
            let flows = WorkerFlows::new(start.flow_names, start.patterns);
            let worker = Tracked {
                inner: TxWorker::new(
                    entry.port.clone(),
                    flows.queue(),
                    stop.clone(),
                    entry.counters.clone(),
                ),
                done: done.clone(),
            };
            let handle = backend.spawn(worker)?;
            // Only now, so that a failed spawn does not reset flow metrics.
            self.flow_counters.extend(start.new_counters);
            info!(
                "Tx started on port {port_name:?} ({} flows).",
                flows.names().len()
            );
            entry.tx = Some(TxTask {
                task: Task { handle, stop, done },
                flows,
            });
        }
        Ok(())
    }

    fn stop_flows(&mut self, backend: &mut DpdkBackend, target: &[String]) -> Result<Reply> {
        for stop in plan_stop(target, &running_flows(&self.ports)) {
            let port_name = stop.port;
            let entry = self
                .ports
                .get_mut(&port_name)
                .with_context(|| format!("no port {port_name:?}"))?;
            if stop.whole_worker {
                entry.stop_tx(backend);
                info!("Tx stopped on port {port_name:?}.");
            } else {
                let tx = entry
                    .tx
                    .as_mut()
                    .with_context(|| format!("no Tx worker on port {port_name:?}"))?;
                // The worker goes on with its other flows.
                tx.flows.stop(&stop.flows);
                info!(
                    "Tx stopped on port {port_name:?} for flows {:?}.",
                    stop.flows
                );
            }
        }
        Ok(Reply::Empty)
    }

    fn pause_flows(&mut self, target: &[String]) -> Result<Reply> {
        for (port_name, entry) in &mut self.ports {
            let Some(tx) = entry.tx.as_mut() else {
                continue;
            };
            // The worker goes on with its other flows.
            let paused = tx.flows.pause(target);
            if !paused.is_empty() {
                info!("Tx paused on port {port_name:?} for flows {paused:?}.");
            }
        }
        Ok(Reply::Empty)
    }

    fn resume_flows(&mut self, backend: &mut DpdkBackend, target: &[String]) -> Result<Reply> {
        let plan = plan_resume(
            target,
            &running_flows(&self.ports),
            &self.flows,
            &self.flow_counters,
            &Resources {
                table_bytes: self.flow_table_limit,
                link_speed: &|port| link_speed(&self.ports, port),
                signatures: &self.signatures,
            },
        )?;
        self.with_published(plan, |daemon, plan| daemon.apply_tx_plan(backend, plan))?;
        Ok(Reply::Empty)
    }

    /// Applies the `plan` of a start or a resume: starts its new Tx workers,
    /// and gives the running ones their additions.
    fn apply_tx_plan(&mut self, backend: &mut DpdkBackend, plan: TxPlan) -> Result<()> {
        // The starts can fail, so they come first.
        self.spawn_tx(backend, plan.starts)?;
        let workers = self
            .ports
            .iter_mut()
            .filter_map(|(name, e)| Some((name.as_str(), &mut e.tx.as_mut()?.flows)));
        let applied =
            apply_to_workers(workers, plan.adds, &plan.operation, &mut self.flow_counters);
        let done = match plan.operation {
            Operation::Start => "started",
            Operation::Resume(_) => "resumed",
        };
        for (port_name, flows) in applied.changed {
            info!("Tx {done} on port {port_name:?} for flows {flows:?}.");
        }
        // Workers that ended after the planning are started anew.
        self.spawn_tx(backend, applied.restarts)
    }

    // -------------------------------------------------------------
    // POST /monitor/metrics
    // -------------------------------------------------------------

    fn get_metrics(&mut self, selector: model::MetricsSelector) -> Result<Reply> {
        match selector {
            model::MetricsSelector::Port(names) => {
                let names = self.resolve_port_names(&names)?;
                let mut metrics = Vec::with_capacity(names.len());
                for name in names {
                    let entry = &self.ports[&name];
                    let snap = entry.counters.snapshot();
                    // A link that cannot be read is reported as down.
                    let link = entry.link.up().unwrap_or(false);
                    let r = self.port_rates.rates(
                        &name,
                        [snap.tx_frames, snap.rx_frames, snap.tx_bytes, snap.rx_bytes],
                    );
                    metrics.push(model::PortMetric {
                        name: name.clone(),
                        location: entry.location.to_location_string(),
                        link: if link { "up" } else { "down" },
                        capture: if entry.pcap.is_some() {
                            "started"
                        } else {
                            "stopped"
                        },
                        transmit: if entry.tx.is_some() {
                            "started"
                        } else {
                            "stopped"
                        },
                        frames_tx: snap.tx_frames,
                        frames_rx: snap.rx_frames,
                        bytes_tx: snap.tx_bytes,
                        bytes_rx: snap.rx_bytes,
                        frames_tx_rate: r[0],
                        frames_rx_rate: r[1],
                        bytes_tx_rate: r[2],
                        bytes_rx_rate: r[3],
                    });
                }
                metrics.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(Reply::Metrics(model::MetricsResponse {
                    choice: "port_metrics",
                    port_metrics: Some(metrics),
                    flow_metrics: None,
                }))
            }
            model::MetricsSelector::Flow(names) => {
                let names = self.resolve_flow_names(&names)?;
                let mut metrics = Vec::with_capacity(names.len());
                for name in names {
                    let parsed = FlowConfig::try_from(self.flows[&name].clone())?;
                    let kept = self.flow_counters.get(&name);
                    let snap = kept
                        .map(|c| c.counters.snapshot())
                        .unwrap_or(CounterSnapshot {
                            tx_frames: 0,
                            tx_bytes: 0,
                            rx_frames: 0,
                            rx_bytes: 0,
                        });
                    // What has been sent without a signature is not lost, just
                    // not measured.
                    let (frames_rx, bytes_rx, loss) = if kept.is_some_and(|c| c.signature.is_some())
                    {
                        let loss = loss(snap.tx_frames, snap.rx_frames);
                        (snap.rx_frames, snap.rx_bytes, loss)
                    } else {
                        (0, 0, 0.0)
                    };
                    let r = self
                        .flow_rates
                        .rates(&name, [snap.tx_frames, snap.tx_bytes, frames_rx, 0]);
                    let worker = self
                        .ports
                        .get(&parsed.tx_name)
                        .and_then(|e| e.tx.as_ref())
                        .map(|tx| &tx.flows);
                    let transmit = flow_transmit(&name, worker);
                    metrics.push(model::FlowMetric {
                        name: name.clone(),
                        port_tx: parsed.tx_name,
                        port_rx: parsed.rx_names.first().cloned().unwrap_or_default(),
                        transmit,
                        frames_tx: snap.tx_frames,
                        frames_rx,
                        bytes_tx: snap.tx_bytes,
                        bytes_rx,
                        frames_tx_rate: r[0],
                        frames_rx_rate: r[2],
                        loss,
                    });
                }
                metrics.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(Reply::Metrics(model::MetricsResponse {
                    choice: "flow_metrics",
                    port_metrics: None,
                    flow_metrics: Some(metrics),
                }))
            }
        }
    }

    // -------------------------------------------------------------
    // POST /monitor/capture
    // -------------------------------------------------------------

    fn get_capture(&mut self, backend: &mut DpdkBackend, req: CaptureQuery) -> Result<Reply> {
        self.stop_pcap(backend, &req.port_name)?;
        let entry = self
            .ports
            .get(&req.port_name)
            .with_context(|| format!("no port {:?}", req.port_name))?;
        let CaptureFile { path, format } = entry
            .last_pcap
            .as_ref()
            .with_context(|| format!("no finished capture for port {:?}", req.port_name))?;
        let file = File::open(path)
            .with_context(|| format!("failed to open capture file {}", path.display()))?;
        Ok(Reply::Capture {
            file,
            format: *format,
            packets: req.packets,
        })
    }

    /// Stops and reaps everything so the backend can drop safely.
    fn shutdown(&mut self, backend: &mut DpdkBackend) {
        for (name, entry) in self.ports.iter_mut() {
            entry.stop_tx(backend);
            if let Some(t) = entry.pcap.take() {
                entry.port.write().unwrap().disable_capture();
                backend.reap(t.handle);
                info!(
                    "Capture on port {name:?} finished at {}.",
                    t.file.path.display()
                );
            }
            entry.rx.stop.signal();
            backend.reap(entry.rx.handle);
        }
        self.ports.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Read, os::unix::fs::PermissionsExt};

    use super::*;
    use crate::daemon::otg::{bounded::KeptJson, patch::Properties};

    fn port(name: &str, location: &str) -> model::Port {
        model::Port {
            name: name.into(),
            location: location.into(),
        }
    }

    /// A daemon without ports that stores `flows`.
    fn daemon_with(flows: &[model::Flow]) -> Daemon {
        Daemon {
            ports: HashMap::new(),
            flows: flows.iter().map(|f| (f.name.clone(), f.clone())).collect(),
            captures: HashMap::new(),
            layer1: Vec::new(),
            flow_counters: HashMap::new(),
            signatures: SignatureSource::new(),
            rx_flows: HashMap::new(),
            port_rates: RateHistory::default(),
            flow_rates: RateHistory::default(),
            flow_table_limit: u64::MAX,
            pcap_dir: PathBuf::new(),
        }
    }

    /// Fresh counters for a flow of `daemon`.
    fn flow_counters(daemon: &Daemon) -> FlowCounters {
        FlowCounters {
            signature: Some(daemon.signatures.next()),
            counters: Arc::default(),
        }
    }

    /// The names of the stored flows, of those with counters and of those with
    /// a rate history, each sorted.
    fn kept(daemon: &Daemon) -> [Vec<String>; 3] {
        let sorted = |mut names: Vec<String>| {
            names.sort();
            names
        };
        [
            sorted(daemon.flows.keys().cloned().collect()),
            sorted(daemon.flow_counters.keys().cloned().collect()),
            sorted(daemon.flow_rates.0.keys().cloned().collect()),
        ]
    }

    #[test]
    fn a_delete_removes_the_flows_and_their_metrics_or_nothing() {
        let mut daemon = daemon_with(&[flow_between("a", "p1", &[]), flow_between("b", "p1", &[])]);
        for name in ["a", "b"] {
            // Unsigned, as a flow without rx_names gets them.
            let counters = FlowCounters {
                signature: None,
                ..flow_counters(&daemon)
            };
            daemon.flow_counters.insert(name.to_string(), counters);
            daemon.flow_rates.rates(name, [1; 4]);
        }
        let delete = |names: &[&str]| FlowsDelete(names.iter().map(|n| n.to_string()).collect());

        assert!(daemon.delete_config(delete(&["a", "x"])).is_err());
        assert_eq!(kept(&daemon), [["a", "b"]; 3]);

        daemon.delete_config(delete(&["a"])).unwrap();
        assert_eq!(kept(&daemon), [["b"]; 3]);
    }

    /// [`flow_between`] "p1" and no other, at `pps` and with `gap` bytes
    /// between frames, which is ignored with a warning unless it is 12.
    fn flow_at(name: &str, pps: u64, gap: u32) -> model::Flow {
        let mut flow = flow_between(name, "p1", &[]);
        flow.rate = serde_json::from_value(serde_json::json!({"pps": pps})).unwrap();
        flow.duration =
            serde_json::from_value(serde_json::json!({"continuous": {"gap": gap}})).unwrap();
        flow
    }

    fn stored(flows: &[model::Flow]) -> HashMap<String, model::Flow> {
        flows.iter().map(|f| (f.name.clone(), f.clone())).collect()
    }

    #[test]
    fn an_update_stores_the_new_flows_or_changes_nothing() {
        let before = [flow_at("a", 1, 12), flow_at("b", 2, 12)];
        let mut daemon = daemon_with(&before);
        let update = |flows: Vec<model::Flow>| FlowsUpdate {
            properties: Properties {
                rate: true,
                size: false,
            },
            flows,
        };

        let bad = update(vec![flow_at("a", 7, 12), flow_at("x", 7, 12)]);
        assert!(daemon.update_config(bad, &two_ports()).is_err());
        assert_eq!(daemon.flows, stored(&before));

        let good = update(vec![flow_at("a", 7, 12)]);
        daemon.update_config(good, &two_ports()).unwrap();
        assert_eq!(
            daemon.flows,
            stored(&[flow_at("a", 7, 12), flow_at("b", 2, 12)])
        );
    }

    #[test]
    fn an_append_stores_the_new_flows_or_changes_nothing() {
        let before = [flow_at("a", 1, 20)];
        let mut daemon = daemon_with(&before);
        let append = |flows: &[model::Flow]| FlowsAppend(flows.to_vec());

        let bad = append(&[flow_at("b", 1, 20), flow_at("a", 1, 20)]);
        assert!(daemon.append_config(bad, &two_ports()).is_err());
        assert_eq!(daemon.flows, stored(&before));

        let added = [flow_at("b", 2, 20), flow_at("c", 3, 12)];
        let reply = daemon.append_config(append(&added), &two_ports()).unwrap();

        let Reply::Warnings(warnings) = reply else {
            panic!("expected warnings");
        };
        // Not those of the flow stored before.
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("flow \"b\""), "{warnings:?}");
        assert_eq!(
            daemon.flows,
            stored(&[before[0].clone(), added[0].clone(), added[1].clone()])
        );
    }

    #[test]
    fn a_forgotten_rate_history_starts_anew() {
        let mut history = RateHistory::default();
        history.rates("a", [10; 4]);
        history.rates("b", [10; 4]);

        history.forget("a");

        assert!(!history.0.contains_key("a"));
        assert!(history.0.contains_key("b"));
    }

    #[test]
    fn a_new_capture_leaves_an_open_one_of_the_same_name_intact() {
        let path = std::env::temp_dir().join(format!(
            "pktflow-test-{}-recreate.pcapng",
            std::process::id()
        ));
        fs::write(&path, b"first capture").unwrap();
        // As held by a download in progress.
        let mut open = File::open(&path).unwrap();

        create_capture_file(&path).unwrap();
        let new_content = fs::read(&path);
        fs::remove_file(&path).unwrap();

        let mut content = String::new();
        open.read_to_string(&mut content).unwrap();
        assert_eq!(content, "first capture");
        assert_eq!(new_content.unwrap(), b"");
    }

    #[test]
    fn a_capture_file_is_created_when_none_exists() {
        let path =
            std::env::temp_dir().join(format!("pktflow-test-{}-create.pcapng", std::process::id()));

        let created = create_capture_file(&path);
        let content = fs::read(&path);
        let _ = fs::remove_file(&path);

        created.unwrap();
        assert_eq!(content.unwrap(), b"");
    }

    #[test]
    fn a_new_capture_file_is_accessible_only_to_its_owner() {
        let path = std::env::temp_dir().join(format!(
            "pktflow-test-{}-private.pcapng",
            std::process::id()
        ));

        let created = create_capture_file(&path);
        let metadata = fs::metadata(&path);
        let _ = fs::remove_file(&path);

        created.unwrap();
        assert_eq!(metadata.unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_replaced_capture_file_is_accessible_only_to_its_owner() {
        let path = std::env::temp_dir().join(format!(
            "pktflow-test-{}-replace-mode.pcapng",
            std::process::id()
        ));
        fs::write(&path, b"old capture").unwrap();
        // Set explicitly so that the umask does not matter.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let created = create_capture_file(&path);
        let metadata = fs::metadata(&path);
        let _ = fs::remove_file(&path);

        created.unwrap();
        assert_eq!(metadata.unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_capture_file_that_cannot_be_replaced_is_reported_with_its_path() {
        // Removing a directory as a file fails, even for root.
        let path = std::env::temp_dir().join(format!(
            "pktflow-test-{}-directory.pcapng",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();

        let result = create_capture_file(&path);
        fs::remove_dir(&path).unwrap();

        let msg = format!("{:#}", result.unwrap_err());
        assert!(msg.contains("failed to replace capture file"), "{msg}");
        assert!(msg.contains(&path.display().to_string()), "{msg}");
    }

    #[test]
    fn ports_sharing_a_pci_address_are_rejected() {
        let err = validate_ports(
            &[port("tx", "0000:0a:00.0"), port("rx", "0000:0A:00.0?rxq=2")],
            &[],
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("duplicate PCI address 0000:0a:00.0"), "{msg}");
        assert!(msg.contains("ports \"tx\" and \"rx\""), "{msg}");
    }

    #[test]
    fn duplicate_port_names_are_rejected() {
        let err = validate_ports(
            &[port("p1", "0000:02:00.0"), port("p1", "0000:02:00.1")],
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate port name"), "{err}");
    }

    #[test]
    fn distinct_ports_keep_their_own_settings() {
        let ports = validate_ports(
            &[
                port("tx", "0000:0a:00.0?rxq=2&txq=3&rxd=128"),
                port("rx", "0000:0a:00.1"),
            ],
            &[],
        )
        .unwrap();
        assert_eq!(
            ports,
            HashMap::from([
                (
                    "tx".to_string(),
                    PortConfig::new("0000:0a:00.0", 2, 3, 128).unwrap()
                ),
                (
                    "rx".to_string(),
                    PortConfig::new("0000:0a:00.1", 1, 1, 1024).unwrap()
                ),
            ])
        );
    }

    #[test]
    fn layer1_is_applied_to_the_configured_ports() {
        let layer1 = [model::Layer1 {
            name: "l1".into(),
            port_names: vec!["p1".into()],
            mtu: Some(9000),
            other: Default::default(),
        }];
        let ports = validate_ports(&[port("p1", "0000:02:00.0")], &layer1).unwrap();
        assert_eq!(ports["p1"].mtu(), 9000);
    }

    #[test]
    fn a_flow_too_long_for_its_tx_port_is_rejected() {
        let flow = |size: u32| -> model::Flow {
            serde_json::from_value(serde_json::json!({
                "name": "f1",
                "tx_rx": {"choice": "port", "port": {"tx_name": "p2", "rx_names": ["p1"]}},
                "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {}}],
                "size": {"fixed": size},
            }))
            .unwrap()
        };
        // Only the Tx port counts, not the Rx one with its default MTU.
        let ports = HashMap::from([
            (
                "p1".to_string(),
                PortConfig::new("0000:0a:00.0", 1, 1, 1024).unwrap(),
            ),
            (
                "p2".to_string(),
                PortConfig::new("0000:0a:00.1", 1, 1, 1024)
                    .unwrap()
                    .with_mtu(9000)
                    .unwrap(),
            ),
        ]);
        validate_flows(&[flow(9022)], &ports).unwrap();
        let msg = format!("{:#}", validate_flows(&[flow(9023)], &ports).unwrap_err());
        assert!(msg.contains("limit of 9022"), "{msg}");
    }

    /// A flow from `tx_name` to `rx_names`, between the ports of
    /// [`two_ports`].
    fn flow_between(name: &str, tx_name: &str, rx_names: &[&str]) -> model::Flow {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "tx_rx": {"choice": "port", "port": {"tx_name": tx_name, "rx_names": rx_names}},
            "packet": [{"choice": "ethernet"}, {"choice": "ipv4", "ipv4": {}}],
        }))
        .unwrap()
    }

    fn two_ports() -> HashMap<String, PortConfig> {
        validate_ports(
            &[port("p1", "0000:0a:00.0"), port("p2", "0000:0a:00.1")],
            &[],
        )
        .unwrap()
    }

    fn flow_error(flows: &[model::Flow]) -> String {
        format!("{:#}", validate_flows(flows, &two_ports()).unwrap_err())
    }

    /// A flow "f2" of one header more than a flow can have.
    fn flow_of_4_headers() -> model::Flow {
        let mut flow = flow_between("f2", "p1", &[]);
        flow.packet = serde_json::from_value(serde_json::json!([
            {"choice": "ethernet"},
            {"choice": "vlan", "vlan": {}},
            {"choice": "ipv4", "ipv4": {}},
            {"choice": "ipv4", "ipv4": {}},
        ]))
        .unwrap();
        flow
    }

    #[test]
    fn a_flow_of_more_than_3_headers_is_rejected_wherever_it_is_in_the_list() {
        let first = flow_between("f1", "p1", &[]);
        for flows in [vec![flow_of_4_headers()], vec![first, flow_of_4_headers()]] {
            let msg = flow_error(&flows);
            assert!(
                msg.ends_with(
                    "flow \"f2\": \"packet\" has more than 3 headers, the most a flow can have"
                ),
                "{msg}"
            );
        }
    }

    #[test]
    fn an_append_of_a_flow_of_more_than_3_headers_stores_nothing() {
        let before = [flow_between("a", "p1", &[])];
        let mut daemon = daemon_with(&before);
        let added = vec![flow_between("f1", "p1", &[]), flow_of_4_headers()];

        let Err(err) = daemon.append_config(FlowsAppend(added), &two_ports()) else {
            panic!("accepted");
        };

        let msg = format!("{err:#}");
        assert!(msg.contains("flow \"f2\""), "{msg}");
        assert!(msg.contains("more than 3 headers"), "{msg}");
        assert_eq!(daemon.flows, stored(&before));
    }

    #[test]
    fn a_flow_from_an_unknown_tx_port_is_rejected() {
        assert_eq!(
            flow_error(&[flow_between("f1", "p3", &["p2"])]),
            "flow \"f1\": tx_name \"p3\" is not a configured port"
        );
    }

    #[test]
    fn a_flow_to_an_unknown_rx_port_is_rejected() {
        assert_eq!(
            flow_error(&[flow_between("f1", "p1", &["p2", "p3"])]),
            "flow \"f1\": rx_names includes unknown port \"p3\""
        );
    }

    #[test]
    fn duplicate_flow_names_are_rejected() {
        let flows = [
            flow_between("f1", "p1", &["p2"]),
            flow_between("f1", "p2", &["p1"]),
        ];
        assert_eq!(flow_error(&flows), "duplicate flow name \"f1\"");
    }

    fn capture(name: &str, port_names: &[&str]) -> model::Capture {
        serde_json::from_value(serde_json::json!({"name": name, "port_names": port_names})).unwrap()
    }

    fn kept_json(value: serde_json::Value) -> KeptJson {
        serde_json::from_value(value).unwrap()
    }

    fn capture_error(captures: &[model::Capture]) -> String {
        format!(
            "{:#}",
            validate_captures(captures, &two_ports()).unwrap_err()
        )
    }

    #[test]
    fn valid_captures_are_returned_by_name() {
        let captures = [capture("c1", &["p1"]), capture("c2", &["p2"])];
        let by_name = validate_captures(&captures, &two_ports()).unwrap();
        assert_eq!(by_name.len(), 2);
        assert_eq!(by_name["c1"].port_names, ["p1"]);
        assert_eq!(by_name["c2"].port_names, ["p2"]);
    }

    #[test]
    fn a_capture_of_an_unknown_port_is_rejected() {
        assert_eq!(
            capture_error(&[capture("c1", &["p1", "p3"])]),
            "capture \"c1\": references unknown port \"p3\""
        );
    }

    #[test]
    fn duplicate_capture_names_are_rejected() {
        assert_eq!(
            capture_error(&[capture("c1", &["p1"]), capture("c1", &["p2"])]),
            "duplicate capture name \"c1\""
        );
    }

    #[test]
    fn each_port_gets_the_settings_of_the_capture_that_lists_it() {
        let mut first = capture("c1", &["p1"]);
        first.format = "pcap".into();
        first.filters = vec![kept_json(serde_json::json!({"custom": {"value": "01"}}))];
        let mut second = capture("c2", &["p2"]);
        second.format = "pcapng".into();
        second.filters = vec![kept_json(serde_json::json!({"custom": {"value": "02"}}))];
        let captures = validate_captures(&[first, second], &two_ports()).unwrap();

        for (port, format, matching, other) in [
            ("p1", CaptureFormat::Pcap, 0x01, 0x02),
            ("p2", CaptureFormat::Pcapng, 0x02, 0x01),
        ] {
            let settings = capture_settings(&captures, port).unwrap();
            assert_eq!(settings.format, format, "{port}");
            assert!(settings.filter.matches(&[matching]), "{port}");
            assert!(!settings.filter.matches(&[other]), "{port}");
        }
        assert_eq!(
            capture_settings(&captures, "p3").unwrap_err().to_string(),
            "no capture is configured for port \"p3\""
        );
    }

    #[test]
    fn a_port_listed_twice_in_captures_is_rejected() {
        for captures in [
            vec![capture("c1", &["p1", "p1"])],
            vec![capture("c2", &["p1"]), capture("c1", &["p2", "p1"])],
        ] {
            assert_eq!(
                capture_error(&captures),
                "capture \"c1\": port \"p1\" is listed more than once in captures"
            );
        }
    }

    #[test]
    fn an_invalid_capture_filter_or_format_is_rejected() {
        let mut filtered = capture("c1", &["p1"]);
        filtered.filters = vec![kept_json(serde_json::json!({"choice": "tcp"}))];
        let msg = capture_error(&[filtered]);
        assert!(msg.starts_with("capture \"c1\": filter 0: "), "{msg}");
        let mut formatted = capture("c1", &["p1"]);
        formatted.format = "erf".into();
        let msg = capture_error(&[formatted]);
        assert!(msg.starts_with("capture \"c1\": format \"erf\""), "{msg}");
    }

    #[test]
    fn a_capture_file_is_named_after_its_port_number_and_format() {
        assert_eq!(
            capture_file_name("p1", 0, CaptureFormat::Pcap),
            "pktflow-p1-0.pcap"
        );
        // Nothing of the port name leads out of the directory.
        assert_eq!(
            capture_file_name("../a b", 12, CaptureFormat::Pcapng),
            "pktflow-.._a_b-12.pcapng"
        );
    }

    fn flow_metrics(daemon: &mut Daemon) -> Vec<model::FlowMetric> {
        let selector = model::MetricsSelector::Flow(Vec::new());
        let Ok(Reply::Metrics(response)) = daemon.get_metrics(selector) else {
            panic!("expected metrics");
        };
        response.flow_metrics.unwrap()
    }

    #[test]
    fn flow_metrics_report_what_was_received_only_where_frames_are_signed() {
        let mut daemon = daemon_with(&[
            flow_between("a", "p1", &["p2"]),
            flow_between("b", "p1", &["p2"]),
        ]);
        for name in ["a", "b"] {
            let mut flow = flow_counters(&daemon);
            // The frames of "b" are not signed.
            flow.signature = flow.signature.filter(|_| name == "a");
            flow.counters.add_tx(100, 6400);
            flow.counters.add_rx(75, 4800);
            daemon.flow_counters.insert(name.to_string(), flow);
            // As an earlier request left it.
            daemon.flow_rates.rates(name, [0; 4]);
        }

        let metrics = flow_metrics(&mut daemon);

        let [a, b] = &metrics[..] else {
            panic!("two flows");
        };
        assert_eq!((a.frames_tx, a.bytes_tx), (100, 6400));
        assert_eq!((a.frames_rx, a.bytes_rx, a.loss), (75, 4800, 25.0));
        assert!(a.frames_rx_rate > 0.0);
        let share = a.frames_rx_rate / a.frames_tx_rate;
        assert!((share - 0.75).abs() < 1e-9, "{share}");
        assert_eq!((b.frames_tx, b.bytes_tx), (100, 6400));
        assert_eq!(
            (b.frames_rx, b.bytes_rx, b.frames_rx_rate, b.loss),
            (0, 0, 0.0, 0.0)
        );
    }

    #[test]
    fn the_tables_to_publish_hold_current_and_added_flows_until_deleted() {
        let mut daemon = daemon_with(&[
            flow_between("a", "p1", &["p2"]),
            flow_between("b", "p1", &["p2"]),
        ]);
        let current = flow_counters(&daemon);
        let added = [("b".to_string(), flow_counters(&daemon))];
        daemon
            .flow_counters
            .insert("a".to_string(), current.clone());
        let published = |daemon: &Daemon| -> HashSet<_> {
            let tables = daemon.rx_tables(&added);
            tables
                .get("p2")
                .map(|t| t.keys().copied().collect())
                .unwrap_or_default()
        };

        assert_eq!(
            published(&daemon),
            HashSet::from([current.signature.unwrap(), added[0].1.signature.unwrap()])
        );

        daemon
            .delete_config(FlowsDelete(vec!["a".to_string()]))
            .unwrap();
        assert_eq!(
            published(&daemon),
            HashSet::from([added[0].1.signature.unwrap()])
        );
    }

    #[test]
    fn an_append_drops_the_counters_that_do_not_fit_the_flow_any_more() {
        let mut daemon = daemon_with(&[]);
        // As left by a flow without rx_names that POST /config removed.
        let mut stale = flow_counters(&daemon);
        stale.signature = None;
        stale.counters.add_tx(1000, 60_000);
        daemon.flow_counters.insert("a".to_string(), stale);
        // Of a flow that stays unconfigured, which are left alone.
        let other = flow_counters(&daemon);
        daemon.flow_counters.insert("z".to_string(), other);
        for name in ["a", "z"] {
            daemon.flow_rates.rates(name, [1; 4]);
        }

        let appended = FlowsAppend(vec![flow_between("a", "p1", &["p2"])]);
        daemon.append_config(appended, &two_ports()).unwrap();

        assert_eq!(kept(&daemon)[1..], [["z"], ["z"]]);
        let [a] = &flow_metrics(&mut daemon)[..] else {
            panic!("one flow");
        };
        assert_eq!(
            (a.frames_tx, a.bytes_tx, a.frames_rx, a.loss),
            (0, 0, 0, 0.0)
        );
    }

    /// A daemon that stores `flows`, with what the Rx worker of "p2" shares.
    fn daemon_receiving(flows: &[model::Flow]) -> (Daemon, RxFlows) {
        let mut daemon = daemon_with(flows);
        let rx_flows = RxFlows::default();
        daemon.rx_flows.insert("p2".to_string(), rx_flows.clone());
        (daemon, rx_flows)
    }

    /// Runs `with_published` for a restart of "a", whose `outcome` it gets
    /// after `spawn` has run, and returns the old and the new counters of "a".
    fn restart(
        daemon: &mut Daemon,
        rx_flows: &RxFlows,
        spawn: impl FnOnce(&mut Daemon, FlowCounters) -> Result<()>,
    ) -> (FlowCounters, FlowCounters, Result<()>) {
        let old = flow_counters(daemon);
        daemon.flow_counters.insert("a".to_string(), old.clone());
        let new = flow_counters(daemon);
        let plan = TxPlan {
            starts: vec![PortStart {
                port: "p1".to_string(),
                flow_names: Vec::new(),
                patterns: Vec::new(),
                new_counters: vec![("a".to_string(), new.clone())],
            }],
            adds: Vec::new(),
            operation: Operation::Start,
        };
        let outcome = daemon.with_published(plan, |daemon, _| {
            // Frames of both may arrive while the flow is started over.
            assert!(new.is_counted_on(rx_flows), "added");
            assert!(old.is_counted_on(rx_flows), "current");
            spawn(daemon, new.clone())
        });
        (old, new, outcome)
    }

    #[test]
    fn flows_are_published_before_they_are_started_and_replaced_ones_dropped_after() {
        let (mut daemon, rx_flows) = daemon_receiving(&[flow_between("a", "p1", &["p2"])]);

        let (old, new, outcome) = restart(&mut daemon, &rx_flows, |daemon, new| {
            daemon.flow_counters.insert("a".to_string(), new);
            Ok(())
        });

        outcome.unwrap();
        assert!(new.is_counted_on(&rx_flows));
        assert!(!old.is_counted_on(&rx_flows));
    }

    #[test]
    fn flows_that_fail_to_start_are_published_no_longer() {
        let (mut daemon, rx_flows) = daemon_receiving(&[flow_between("a", "p1", &["p2"])]);

        let (old, new, outcome) = restart(&mut daemon, &rx_flows, |_, _| bail!("no lcore"));

        assert_eq!(outcome.unwrap_err().to_string(), "no lcore");
        assert!(!new.is_counted_on(&rx_flows));
        assert!(old.is_counted_on(&rx_flows));
    }

    #[test]
    fn a_delete_takes_the_flow_from_what_the_ports_count() {
        let (mut daemon, rx_flows) = daemon_receiving(&[flow_between("a", "p1", &["p2"])]);
        let flow = flow_counters(&daemon);
        daemon.flow_counters.insert("a".to_string(), flow.clone());
        daemon.publish_rx_flows([]);
        assert!(flow.is_counted_on(&rx_flows));

        daemon
            .delete_config(FlowsDelete(vec!["a".to_string()]))
            .unwrap();

        assert!(!flow.is_counted_on(&rx_flows));
    }

    #[test]
    fn a_stored_config_drops_the_counters_that_do_not_fit_and_publishes_the_rest() {
        let mut daemon = daemon_with(&[
            flow_between("gains", "p1", &[]),
            flow_between("loses", "p1", &["p2"]),
            flow_between("moves", "p1", &["p2"]),
        ]);
        let p2 = RxFlows::default();
        daemon.rx_flows.insert("p2".to_string(), p2.clone());
        daemon
            .rx_flows
            .insert("gone".to_string(), RxFlows::default());
        let mut kept_counters = HashMap::new();
        for name in ["gains", "loses", "moves"] {
            let mut flow = flow_counters(&daemon);
            flow.signature = flow.signature.filter(|_| name != "gains");
            flow.counters.add_tx(100, 6400);
            flow.counters.add_rx(75, 4800);
            daemon.flow_counters.insert(name.to_string(), flow.clone());
            daemon.flow_rates.rates(name, [1; 4]);
            kept_counters.insert(name, flow);
        }
        // As the port that is added with the config gets one.
        let p3 = RxFlows::default();
        daemon.rx_flows.insert("p3".to_string(), p3.clone());

        let flows = stored(&[
            flow_between("gains", "p1", &["p2"]),
            flow_between("loses", "p1", &[]),
            flow_between("moves", "p1", &["p3"]),
        ]);
        let captures = HashMap::from([("c1".to_string(), capture("c1", &["p1"]))]);
        let layer1 = vec![model::Layer1 {
            name: "l1".into(),
            port_names: vec!["p1".into()],
            mtu: Some(9000),
            other: Default::default(),
        }];
        let ports = validate_ports(
            &[
                port("p1", "0000:0a:00.0"),
                port("p2", "0000:0a:00.1"),
                port("p3", "0000:0a:00.2"),
            ],
            &[],
        )
        .unwrap();
        daemon.store_config(flows.clone(), captures.clone(), layer1.clone(), &ports);

        assert_eq!(daemon.flows, flows);
        let names: Vec<&String> = daemon.captures.keys().collect();
        assert_eq!(names, ["c1"]);
        assert_eq!(daemon.layer1, layer1);
        assert_eq!(kept(&daemon)[1..], [["moves"], ["moves"]]);
        let mut rx_ports: Vec<&String> = daemon.rx_flows.keys().collect();
        rx_ports.sort();
        assert_eq!(rx_ports, ["p2", "p3"]);
        assert!(kept_counters["moves"].is_counted_on(&p3));
        assert!(!kept_counters["moves"].is_counted_on(&p2));
        assert!(!kept_counters["loses"].is_counted_on(&p2));
        for metric in flow_metrics(&mut daemon) {
            if metric.name != "moves" {
                assert_eq!(
                    (
                        metric.frames_tx,
                        metric.frames_rx,
                        metric.bytes_rx,
                        metric.frames_rx_rate,
                        metric.loss
                    ),
                    (0, 0, 0, 0.0, 0.0),
                    "{}",
                    metric.name
                );
            }
        }
    }

    #[test]
    fn a_flow_appended_again_with_its_counters_is_counted_at_once() {
        let (mut daemon, p2) = daemon_receiving(&[]);
        // Left by a flow that POST /config removed.
        let kept = flow_counters(&daemon);
        daemon.flow_counters.insert("a".to_string(), kept.clone());

        let appended = FlowsAppend(vec![flow_between("a", "p1", &["p2"])]);
        daemon.append_config(appended, &two_ports()).unwrap();

        assert!(kept.is_counted_on(&p2));
    }

    #[test]
    fn a_port_shares_its_table_with_the_entry_of_the_map_every_time() {
        let mut rx_flows = HashMap::new();
        let flow = FlowCounters {
            signature: Some(SignatureSource::new().next()),
            counters: Arc::default(),
        };
        let table = HashMap::from([(flow.signature.unwrap(), flow.counters.clone())]);

        let first = port_rx_flows(&mut rx_flows, "p1");
        let again = port_rx_flows(&mut rx_flows, "p1");
        rx_flows["p1"].set(table);

        assert_eq!(rx_flows.len(), 1);
        assert!(flow.is_counted_on(&first));
        assert!(flow.is_counted_on(&again));
    }

    /// Resources that need no port.
    fn resources(daemon: &Daemon) -> Resources<'_> {
        Resources {
            table_bytes: daemon.flow_table_limit,
            link_speed: &|port| panic!("the link speed of port {port:?} was read"),
            signatures: &daemon.signatures,
        }
    }

    #[test]
    fn the_flows_of_a_start_plan_are_counted_while_it_is_applied() {
        let (mut daemon, p2) = daemon_receiving(&[
            flow_between("running", "p1", &["p2"]),
            flow_between("added", "p1", &["p2"]),
            flow_between("started", "p2", &["p2"]),
        ]);
        let (on_p1, on_p2) = (vec!["running".to_string()], Vec::new());
        let plan = plan_start(
            &["added".to_string(), "started".to_string()],
            &RunningFlows::from([("p1", &on_p1[..]), ("p2", &on_p2[..])]),
            &daemon.flows,
            &resources(&daemon),
        )
        .unwrap();

        let mut applied = false;
        daemon
            .with_published(plan, |_, plan| {
                assert!(plan.adds[0].new_counters[0].1.is_counted_on(&p2), "add");
                assert!(plan.starts[0].new_counters[0].1.is_counted_on(&p2), "start");
                applied = true;
                Ok(())
            })
            .unwrap();

        assert!(applied);
    }

    #[test]
    fn the_flows_of_a_resume_plan_are_counted_while_it_is_applied() {
        let (mut daemon, p2) = daemon_receiving(&[
            flow_between("running", "p1", &["p2"]),
            flow_between("added", "p1", &["p2"]),
            flow_between("started", "p2", &["p2"]),
        ]);
        let (on_p1, on_p2) = (vec!["running".to_string()], Vec::new());
        let plan = plan_resume(
            &["added".to_string(), "started".to_string()],
            &RunningFlows::from([("p1", &on_p1[..]), ("p2", &on_p2[..])]),
            &daemon.flows,
            &daemon.flow_counters,
            &resources(&daemon),
        )
        .unwrap();

        let mut applied = false;
        daemon
            .with_published(plan, |_, plan| {
                assert!(plan.adds[0].new_counters[0].1.is_counted_on(&p2), "add");
                assert!(plan.starts[0].new_counters[0].1.is_counted_on(&p2), "start");
                applied = true;
                Ok(())
            })
            .unwrap();

        assert!(applied);
    }
}
