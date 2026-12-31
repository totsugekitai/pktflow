//! Daemon mode: the process starts idle and is driven entirely through
//! an Open Traffic Generator (OTG) REST API (see [`api`] and
//! [`otg`]). The API thread translates requests into [`Command`]s sent
//! over a channel; this module executes them serially on the main
//! lcore, which keeps every DPDK control-path call on one thread and
//! the worker lifecycle in one place.
//!
//! Ports are configured declaratively (`POST /config`): once added, a
//! port immediately starts its link and an Rx worker that runs for as
//! long as the port exists (needed for capture and future Rx metrics).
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
        dpdk::{DpdkBackend, Lcore},
    },
    capture_file,
    capture_format::CaptureFormat,
    config::{Config, PortConfig, find_duplicate_pci},
    daemon::{
        flows::{
            PortStart, Resources, RunningFlows, WorkerFlows, check_running_flows, flow_transmit,
            paused_flows, plan_resume, plan_start, plan_stop, resolve_names, resume_workers,
            update_workers,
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
    signal,
    worker::{
        StopFlag,
        pcap::PcapWorker,
        rx::RxWorker,
        stats::{CounterSnapshot, PortCounters},
        tx::TxWorker,
    },
};

type DpdkPort = <DpdkBackend as Backend>::Port;

/// How long the daemon loop sleeps in `recv_timeout` before re-checking
/// the SIGINT flag. Also bounds how long shutdown can take.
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

/// Runs the daemon until SIGINT. Ports and workers only come into being
/// through API commands; at startup nothing but the API server runs.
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
        port_rates: RateHistory::default(),
        flow_rates: RateHistory::default(),
        flow_table_limit,
        pcap_dir: config.daemon.pcap_dir.clone(),
    };
    while !signal::sigint_received() {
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

/// The link speed of the port `name`, as [`crate::backend::Port::link_speed`].
fn link_speed(ports: &HashMap<String, PortEntry>, name: &str) -> Result<Option<u32>> {
    let entry = ports
        .get(name)
        .with_context(|| format!("no port {name:?}"))?;
    entry.port.read().unwrap().link_speed()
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

/// [`PortOps`] on the real devices.
struct DpdkPortOps<'a> {
    ports: &'a mut HashMap<String, PortEntry>,
    backend: &'a mut DpdkBackend,
}

impl DpdkPortOps<'_> {
    /// Initializes and starts the device and its Rx worker. On failure the
    /// device is removed from the backend again.
    fn bring_up(&mut self, name: &str, saved: SavedPort) -> Result<()> {
        let pci = saved.location.pci().clone();
        let port = self.backend.add_port(&saved.location)?;
        let up = port.write().unwrap().start();
        if let Err(e) = up {
            drop(port);
            let _ = self.backend.remove_port(pci.as_str());
            return Err(e.context("failed to bring up the port"));
        }
        let stop = StopFlag::new();
        let worker = RxWorker::new(port.clone(), stop.clone(), saved.counters.clone());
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
    /// Per-flow Tx counters, keyed by flow name. Persist across
    /// start/stop cycles like port counters do, except a `start`
    /// resets the counters of the flows it (re)starts. Those of a flow that
    /// `PATCH /config/delete` deletes are removed.
    flow_counters: HashMap<String, Arc<PortCounters>>,
    port_rates: RateHistory,
    flow_rates: RateHistory,
    /// Most bytes the frame tables of all running flows may take. While a
    /// port's flows are being restarted, or flows are being updated, the old
    /// and new tables coexist, so up to twice this may be used briefly.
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
        apply_plan(
            &plan,
            &mut DpdkPortOps {
                ports: &mut self.ports,
                backend,
            },
        )?;

        self.flows = new_flows;
        self.captures = new_captures;
        for warning in &warnings {
            warn!("{warning}");
        }
        self.layer1 = config.layer1;
        Ok(Reply::Warnings(warnings))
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
            &Resources {
                table_bytes: self.flow_table_limit,
                link_speed: &|port| link_speed(&self.ports, port),
            },
        )?;
        let workers = self
            .ports
            .iter_mut()
            .filter_map(|(name, e)| Some((name.as_str(), &mut e.tx.as_mut()?.flows)));
        for (port, flows) in update_workers(workers, plan)? {
            info!("Tx updated on port {port:?} for flows {flows:?}.");
        }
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
        self.flows = new_flows;
        for warning in &warnings {
            warn!("{warning}");
        }
        Ok(Reply::Warnings(warnings))
    }

    fn delete_config(&mut self, FlowsDelete(names): FlowsDelete) -> Result<Reply> {
        let new_flows = patch::delete_flows(&self.flows, &names, &running_flows(&self.ports))?;
        self.flows = new_flows;
        for name in &names {
            self.flow_counters.remove(name);
            self.flow_rates.forget(name);
        }
        Ok(Reply::Empty)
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
        // Everything that can fail on the request is done here, before any
        // running Tx is stopped.
        let paused = paused_flows(
            self.ports
                .values()
                .filter_map(|e| e.tx.as_ref())
                .map(|tx| &tx.flows),
        );
        let plan = plan_start(
            target,
            &running_flows(&self.ports),
            &self.flows,
            &self.flow_counters,
            &Resources {
                table_bytes: self.flow_table_limit,
                link_speed: &|port| link_speed(&self.ports, port),
            },
            &paused,
        )?;
        self.spawn_tx(backend, plan)?;
        Ok(Reply::Empty)
    }

    /// (Re)starts the Tx workers of `plan`, with no flow paused.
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
            },
        )?;
        // The starts can fail, so they come first.
        self.spawn_tx(backend, plan.starts)?;
        let workers = self
            .ports
            .iter_mut()
            .filter_map(|(name, e)| Some((name.as_str(), &mut e.tx.as_mut()?.flows)));
        let resumed = resume_workers(workers, plan.adds, target, &mut self.flow_counters);
        for (port_name, flows) in resumed.changed {
            info!("Tx resumed on port {port_name:?} for flows {flows:?}.");
        }
        // Workers that ended after the planning are started anew.
        self.spawn_tx(backend, resumed.restarts)?;
        Ok(Reply::Empty)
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
                    let link = entry.port.read().unwrap().link_up().unwrap_or(false);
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
                    let snap = self
                        .flow_counters
                        .get(&name)
                        .map(|c| c.snapshot())
                        .unwrap_or(CounterSnapshot {
                            tx_frames: 0,
                            tx_bytes: 0,
                            rx_frames: 0,
                            rx_bytes: 0,
                        });
                    let r = self
                        .flow_rates
                        .rates(&name, [snap.tx_frames, snap.tx_bytes, 0, 0]);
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
                        // Rx-side flow classification is not implemented (issue #8).
                        frames_tx: snap.tx_frames,
                        frames_rx: 0,
                        bytes_tx: snap.tx_bytes,
                        bytes_rx: 0,
                        frames_tx_rate: r[0],
                        frames_rx_rate: 0.0,
                        loss: 0.0,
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
    use crate::daemon::otg::patch::Properties;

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
            port_rates: RateHistory::default(),
            flow_rates: RateHistory::default(),
            flow_table_limit: u64::MAX,
            pcap_dir: PathBuf::new(),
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
            daemon
                .flow_counters
                .insert(name.to_string(), Arc::default());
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
        first.filters = vec![serde_json::json!({"custom": {"value": "01"}})];
        let mut second = capture("c2", &["p2"]);
        second.format = "pcapng".into();
        second.filters = vec![serde_json::json!({"custom": {"value": "02"}})];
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
        filtered.filters = vec![serde_json::json!({"choice": "tcp"})];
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
}
