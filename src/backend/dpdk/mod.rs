use std::{
    fs::File,
    sync::{Arc, RwLock},
};

use anyhow::{Context as aContext, Result};
use tracing::trace;

use crate::{
    backend::{Backend, CaptureSettings, Worker},
    config::PortConfig,
};

pub mod capture;
mod context;
mod launch;
mod lcore;
mod mbuf;
mod mempool;
mod port;
mod queue;
mod runtime;
pub mod tsc;

mod ffi {
    #![allow(non_camel_case_types)]
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use context::{AllInited, Context};
pub use lcore::Lcore;
use lcore::check_lcore_ids;
pub use port::PortLink;
use runtime::Runtime;

pub struct DpdkBackend {
    ctx: Context<AllInited>,
}

impl DpdkBackend {
    /// Initializes the DPDK EAL. TSC-based utilities (e.g. [`tsc::Tsc`])
    /// only work after this call.
    pub fn builder(eal_args: &[String], lcores: &[u32]) -> Result<DpdkBackendBuilder> {
        check_lcore_ids(lcores)?;
        let rt = Runtime::new(eal_args)?;
        Ok(DpdkBackendBuilder {
            rt,
            lcores: lcores.to_vec(),
        })
    }
}

impl DpdkBackend {
    /// Attaches a capture to the Rx path of the port identified by `pci`.
    /// Must be called before the Rx worker starts polling. The returned
    /// session is meant to be consumed by a pcap worker.
    pub fn setup_capture(
        &self,
        pci: &str,
        file: File,
        settings: CaptureSettings,
    ) -> Result<capture::CaptureSession> {
        let port = self
            .ctx
            .port_by_pci(pci)
            .with_context(|| format!("No port {pci} to capture"))?;
        capture::setup(&mut port.write().unwrap(), file, settings)
    }

    /// Configures and registers a device at runtime. The device must have
    /// been bound to a DPDK driver before the EAL was initialized. Returns
    /// the port, and the handle that reads its link without the lock of the
    /// port.
    pub fn add_port(&mut self, cfg: &PortConfig) -> Result<(Arc<RwLock<port::Port>>, PortLink)> {
        let port = self.ctx.add_port(cfg)?;
        // No worker has the port yet, so the lock is free.
        let link = port.read().unwrap().link();
        Ok((port, link))
    }

    /// Unregisters a port added with [`DpdkBackend::add_port`]. No worker
    /// may still hold the port when this is called.
    pub fn remove_port(&mut self, pci: &str) -> Result<()> {
        self.ctx.remove_port(pci)
    }

    /// Waits for the worker on `handle` and returns its lcore to the pool
    /// so a later spawn can reuse it. One-shot mode uses [`Backend::wait`]
    /// instead because it never respawns.
    pub fn reap(&mut self, handle: Lcore) {
        self.wait(handle);
        self.ctx.lcore_manager.release(handle);
    }
}

pub struct DpdkBackendBuilder {
    rt: Arc<Runtime>,
    lcores: Vec<u32>,
}

impl DpdkBackendBuilder {
    pub fn build(self, port_configs: &[PortConfig]) -> Result<DpdkBackend> {
        let ctx = Context::new(self.rt, &self.lcores).init_ports(port_configs)?;
        Ok(DpdkBackend { ctx })
    }
}

impl Backend for DpdkBackend {
    type Port = port::Port;
    type Handle = Lcore;

    fn port(&self, name: &str) -> Option<Arc<RwLock<Self::Port>>> {
        self.ctx.port_by_pci(name).cloned()
    }

    fn spawn<W: Worker + 'static>(&mut self, worker: W) -> Result<Self::Handle> {
        self.ctx
            .lcore_manager
            .distribute_with(|lcore| launch::launch(lcore, worker))
    }

    fn wait(&self, handle: Self::Handle) {
        trace!("start waiting [{}]", handle.id());
        unsafe {
            ffi::dpdk_lcore_wait(handle.id());
        }
        trace!("finish waiting [{}]", handle.id());
    }
}
