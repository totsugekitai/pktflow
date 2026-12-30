//! Planning and applying the port changes of a `POST /config` request.
//! Nothing here touches DPDK; devices are reached through [`PortOps`].

use std::collections::{BTreeMap, HashMap};

use anyhow::{Error, Result, anyhow, ensure};

use crate::config::PortConfig;

/// A port that currently exists.
pub struct CurrentPort<'a> {
    pub name: &'a str,
    pub config: &'a PortConfig,
    pub tx_running: bool,
    pub capture_running: bool,
}

/// Port changes to apply, each list in name order.
#[derive(Debug, PartialEq, Eq)]
pub struct PortPlan {
    pub remove: Vec<(String, PortConfig)>,
    pub add: Vec<(String, PortConfig)>,
}

/// Decides which ports to remove and add to get from `current` to `new`.
pub fn plan_ports<'a>(
    current: impl IntoIterator<Item = CurrentPort<'a>>,
    new: &HashMap<String, PortConfig>,
) -> Result<PortPlan> {
    let current: BTreeMap<&str, CurrentPort> = current.into_iter().map(|p| (p.name, p)).collect();
    let removed = || current.values().filter(|p| !new.contains_key(p.name));
    for CurrentPort {
        name,
        tx_running,
        capture_running,
        ..
    } in removed()
    {
        ensure!(
            !(*tx_running || *capture_running),
            "port {name:?} still has a running tx/capture task; stop it before removing the port from the config"
        );
    }
    for (name, port) in &current {
        ensure!(
            new.get(*name).is_none_or(|config| config == port.config),
            "port {name:?}: changing its location/rxq/txq/rxd/mtu requires removing and re-adding it"
        );
    }
    let mut add: Vec<(String, PortConfig)> = new
        .iter()
        .filter(|(name, _)| !current.contains_key(name.as_str()))
        .map(|(name, config)| (name.clone(), config.clone()))
        .collect();
    add.sort_by(|a, b| a.0.cmp(&b.0));
    let remove = removed()
        .map(|p| (p.name.to_string(), p.config.clone()))
        .collect();
    Ok(PortPlan { remove, add })
}

/// The device operations [`apply_plan`] is made of.
pub trait PortOps {
    /// What is needed to bring a removed port back.
    type Saved;

    /// Brings up a new port. Leaves nothing behind on failure.
    fn add(&mut self, name: &str, config: &PortConfig) -> Result<()>;
    /// Removes a port. On error nothing is returned to restore it from, so
    /// the caller does not bring the port back.
    fn remove(&mut self, name: &str) -> Result<Self::Saved>;
    fn restore(&mut self, name: &str, saved: Self::Saved) -> Result<()>;
}

/// Removes, then adds the ports of `plan`. If any step fails, the previous
/// ports are brought back.
pub fn apply_plan<O: PortOps>(plan: &PortPlan, ops: &mut O) -> Result<()> {
    let mut removed = Vec::with_capacity(plan.remove.len());
    for port in &plan.remove {
        let (name, _) = port;
        match ops.remove(name) {
            Ok(saved) => removed.push((port, saved)),
            Err(e) => {
                let cause = e.context(format!("failed to remove port {name:?}"));
                return Err(roll_back(ops, &[], removed, cause));
            }
        }
    }
    for (index, (name, config)) in plan.add.iter().enumerate() {
        if let Err(e) = ops.add(name, config) {
            let cause = e.context(format!("failed to add port {name:?} ({})", config.pci()));
            return Err(roll_back(ops, &plan.add[..index], removed, cause));
        }
    }
    Ok(())
}

/// Removes the `added` ports and restores the `removed` ones, carrying on
/// past failures. Returns `cause`, extended with those failures.
fn roll_back<O: PortOps>(
    ops: &mut O,
    added: &[(String, PortConfig)],
    removed: Vec<(&(String, PortConfig), O::Saved)>,
    cause: Error,
) -> Error {
    // Added ports go first: they may occupy the devices of removed ones.
    let mut failures: Vec<String> = added
        .iter()
        .rev()
        .filter_map(|(name, config)| {
            let e = ops.remove(name).err()?;
            Some(rollback_failure(name, config, &e))
        })
        .collect();
    failures.extend(removed.into_iter().filter_map(|((name, config), saved)| {
        let e = ops.restore(name, saved).err()?;
        Some(rollback_failure(name, config, &e))
    }));
    if failures.is_empty() {
        cause
    } else {
        anyhow!("{cause:#}; rollback failed for {}", failures.join("; "))
    }
}

fn rollback_failure(name: &str, config: &PortConfig, e: &Error) -> String {
    format!("port {name:?} ({}): {e:#}", config.pci())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pci: &str) -> PortConfig {
        PortConfig::new(pci, 1, 1, 1024).unwrap()
    }

    fn new_ports(ports: &[(&str, &str)]) -> HashMap<String, PortConfig> {
        ports
            .iter()
            .map(|(name, pci)| (name.to_string(), config(pci)))
            .collect()
    }

    /// Plans from `current` (name, PCI address, busy) to `new`.
    fn plan(current: &[(&str, &str, bool)], new: &[(&str, &str)]) -> Result<PortPlan> {
        let current: Vec<_> = current
            .iter()
            .map(|&(name, pci, busy)| (name, config(pci), busy))
            .collect();
        plan_ports(
            current.iter().map(|(name, config, busy)| CurrentPort {
                name,
                config,
                tx_running: *busy,
                capture_running: false,
            }),
            &new_ports(new),
        )
    }

    /// In-memory ports that, like the backend, refuse to share a PCI address.
    #[derive(Default)]
    struct FakeOps {
        ports: BTreeMap<String, PortConfig>,
        /// Every successful or failed call, in order.
        calls: Vec<String>,
        /// Calls that fail, written like the entries of `calls`.
        failing: Vec<&'static str>,
    }

    impl FakeOps {
        fn with(ports: &[(&str, &str)]) -> Self {
            Self {
                ports: new_ports(ports).into_iter().collect(),
                ..Self::default()
            }
        }

        fn call(&mut self, op: &str, name: &str) -> Result<()> {
            let call = format!("{op} {name}");
            self.calls.push(call.clone());
            if self.failing.contains(&call.as_str()) {
                // Two layers, so that a message dropping the cause is noticed.
                return Err(anyhow!("injected {call}").context("device error"));
            }
            Ok(())
        }

        fn insert(&mut self, name: &str, config: PortConfig) -> Result<()> {
            ensure!(
                self.ports.values().all(|c| c.pci() != config.pci()),
                "PCI address in use"
            );
            self.ports.insert(name.to_string(), config);
            Ok(())
        }
    }

    impl PortOps for FakeOps {
        type Saved = PortConfig;

        fn add(&mut self, name: &str, config: &PortConfig) -> Result<()> {
            self.call("add", name)?;
            self.insert(name, config.clone())
        }

        fn remove(&mut self, name: &str) -> Result<PortConfig> {
            self.call("remove", name)?;
            self.ports
                .remove(name)
                .ok_or_else(|| anyhow!("no port {name}"))
        }

        fn restore(&mut self, name: &str, saved: PortConfig) -> Result<()> {
            self.call("restore", name)?;
            self.insert(name, saved)
        }
    }

    fn port_plan(remove: &[(&str, &str)], add: &[(&str, &str)]) -> PortPlan {
        let entries = |ports: &[(&str, &str)]| {
            ports
                .iter()
                .map(|(name, pci)| (name.to_string(), config(pci)))
                .collect()
        };
        PortPlan {
            remove: entries(remove),
            add: entries(add),
        }
    }

    fn names(ports: &[(String, PortConfig)]) -> Vec<&str> {
        ports.iter().map(|(name, _)| name.as_str()).collect()
    }

    #[test]
    fn apply_removes_everything_before_adding() {
        // "a" is renamed to "c" on the same device.
        let mut ops = FakeOps::with(&[("a", "0000:01:00.0"), ("b", "0000:02:00.0")]);
        apply_plan(
            &port_plan(
                &[("a", "0000:01:00.0"), ("b", "0000:02:00.0")],
                &[("c", "0000:01:00.0"), ("d", "0000:02:00.0")],
            ),
            &mut ops,
        )
        .unwrap();
        assert_eq!(ops.calls, ["remove a", "remove b", "add c", "add d"]);
        assert_eq!(
            ops.ports.into_iter().collect::<HashMap<_, _>>(),
            new_ports(&[("c", "0000:01:00.0"), ("d", "0000:02:00.0")])
        );
    }

    #[test]
    fn plan_removes_and_adds_the_difference_in_name_order() {
        let got = plan(
            &[("a", "0000:01:00.0", false), ("b", "0000:02:00.0", false)],
            &[("b", "0000:02:00.0"), ("c", "0000:03:00.0")],
        )
        .unwrap();
        assert_eq!(names(&got.remove), ["a"]);
        assert_eq!(got.add, [("c".to_string(), config("0000:03:00.0"))]);

        // Enough entries that HashMap iteration order cannot pass by luck.
        let got = plan(
            &[
                ("h", "0000:01:00.0", false),
                ("c", "0000:02:00.0", false),
                ("f", "0000:03:00.0", false),
                ("a", "0000:04:00.0", false),
                ("g", "0000:05:00.0", false),
                ("d", "0000:06:00.0", false),
                ("b", "0000:07:00.0", false),
                ("e", "0000:08:00.0", false),
            ],
            &[
                ("p", "0000:11:00.0"),
                ("k", "0000:12:00.0"),
                ("n", "0000:13:00.0"),
                ("i", "0000:14:00.0"),
                ("o", "0000:15:00.0"),
                ("l", "0000:16:00.0"),
                ("j", "0000:17:00.0"),
                ("m", "0000:18:00.0"),
            ],
        )
        .unwrap();
        assert_eq!(names(&got.remove), ["a", "b", "c", "d", "e", "f", "g", "h"]);
        assert_eq!(names(&got.add), ["i", "j", "k", "l", "m", "n", "o", "p"]);
    }

    #[test]
    fn plan_rejects_removing_a_busy_port() {
        let err = plan(
            &[
                ("idle", "0000:01:00.0", false),
                ("tx0", "0000:02:00.0", true),
            ],
            &[],
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("port \"tx0\" still has a running"), "{msg}");

        let got = plan(
            &[
                ("idle", "0000:01:00.0", false),
                ("tx0", "0000:02:00.0", true),
            ],
            &[("tx0", "0000:02:00.0")],
        )
        .unwrap();
        assert_eq!(names(&got.remove), ["idle"]);
    }

    #[test]
    fn plan_rejects_changing_the_location_of_a_port() {
        let err = plan(&[("p1", "0000:01:00.0", false)], &[("p1", "0000:02:00.0")]).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("port \"p1\": changing its location"), "{msg}");
    }

    #[test]
    fn plan_rejects_changing_only_a_queue_setting_of_a_port() {
        let old = PortConfig::new("0000:01:00.0", 1, 1, 1024).unwrap();
        for (rxq, txq, rxd) in [(2, 1, 1024), (1, 2, 1024), (1, 1, 2048)] {
            let current = CurrentPort {
                name: "p1",
                config: &old,
                tx_running: false,
                capture_running: false,
            };
            let changed = PortConfig::new("0000:01:00.0", rxq, txq, rxd).unwrap();
            let err = plan_ports([current], &HashMap::from([("p1".to_string(), changed)]))
                .expect_err(&format!("rxq={rxq} txq={txq} rxd={rxd} was accepted"));
            let msg = format!("{err:#}");
            assert!(msg.contains("port \"p1\": changing its location"), "{msg}");
        }
    }

    #[test]
    fn plan_rejects_changing_the_mtu_of_a_port() {
        let old = config("0000:01:00.0");
        let current = CurrentPort {
            name: "p1",
            config: &old,
            tx_running: false,
            capture_running: false,
        };
        let changed = config("0000:01:00.0").with_mtu(9000).unwrap();

        let err = plan_ports([current], &HashMap::from([("p1".to_string(), changed)])).unwrap_err();

        let msg = format!("{err:#}");
        assert!(msg.contains("port \"p1\""), "{msg}");
        assert!(msg.contains("mtu"), "{msg}");
        assert!(msg.contains("removing and re-adding"), "{msg}");
    }

    #[test]
    fn apply_undoes_added_ports_when_a_later_add_fails() {
        let mut ops = FakeOps {
            failing: vec!["add b"],
            ..FakeOps::default()
        };
        let err = apply_plan(
            &port_plan(&[], &[("a", "0000:01:00.0"), ("b", "0000:02:00.0")]),
            &mut ops,
        )
        .unwrap_err();
        assert_eq!(ops.calls, ["add a", "add b", "remove a"]);
        assert!(ops.ports.is_empty(), "{:?}", ops.ports);
        let msg = format!("{err:#}");
        assert!(
            msg.contains("failed to add port \"b\" (0000:02:00.0): device error: injected add b"),
            "{msg}"
        );
    }

    #[test]
    fn apply_restores_removed_ports_after_undoing_added_ones() {
        let before = [("a", "0000:01:00.0"), ("b", "0000:02:00.0")];
        let mut ops = FakeOps {
            failing: vec!["add d"],
            ..FakeOps::with(&before)
        };
        // "c" takes over the device of "a", so "a" only fits once "c" is gone.
        apply_plan(
            &port_plan(
                &[("a", "0000:01:00.0"), ("b", "0000:02:00.0")],
                &[("c", "0000:01:00.0"), ("d", "0000:03:00.0")],
            ),
            &mut ops,
        )
        .unwrap_err();
        assert_eq!(
            ops.calls,
            [
                "remove a",
                "remove b",
                "add c",
                "add d",
                "remove c",
                "restore a",
                "restore b"
            ]
        );
        assert_eq!(
            ops.ports.into_iter().collect::<HashMap<_, _>>(),
            new_ports(&before)
        );
    }

    #[test]
    fn apply_continues_rollback_and_reports_ports_it_could_not_roll_back() {
        let mut ops = FakeOps {
            failing: vec!["add e", "remove d", "restore a"],
            ..FakeOps::with(&[("a", "0000:01:00.0"), ("b", "0000:02:00.0")])
        };
        let err = apply_plan(
            &port_plan(
                &[("a", "0000:01:00.0"), ("b", "0000:02:00.0")],
                &[
                    ("c", "0000:03:00.0"),
                    ("d", "0000:04:00.0"),
                    ("e", "0000:05:00.0"),
                ],
            ),
            &mut ops,
        )
        .unwrap_err();
        assert_eq!(
            ops.calls[5..],
            ["remove d", "remove c", "restore a", "restore b"]
        );
        let left: Vec<_> = ops.ports.keys().collect();
        assert_eq!(left, ["b", "d"]);
        let msg = format!("{err:#}");
        assert!(
            msg.contains("failed to add port \"e\" (0000:05:00.0): device error: injected add e"),
            "{msg}"
        );
        assert!(
            msg.contains("port \"d\" (0000:04:00.0): device error: injected remove d"),
            "{msg}"
        );
        assert!(
            msg.contains("port \"a\" (0000:01:00.0): device error: injected restore a"),
            "{msg}"
        );
        assert!(!msg.contains("port \"b\""), "{msg}");
        assert!(!msg.contains("port \"c\""), "{msg}");
    }

    #[test]
    fn apply_restores_removed_ports_when_a_later_removal_fails() {
        let before = [("a", "0000:01:00.0"), ("b", "0000:02:00.0")];
        let mut ops = FakeOps {
            failing: vec!["remove b"],
            ..FakeOps::with(&before)
        };
        let err = apply_plan(
            &port_plan(
                &[("a", "0000:01:00.0"), ("b", "0000:02:00.0")],
                &[("c", "0000:03:00.0")],
            ),
            &mut ops,
        )
        .unwrap_err();
        assert_eq!(ops.calls, ["remove a", "remove b", "restore a"]);
        assert_eq!(
            ops.ports.into_iter().collect::<HashMap<_, _>>(),
            new_ports(&before)
        );
        let msg = format!("{err:#}");
        assert!(
            msg.contains("failed to remove port \"b\": device error: injected remove b"),
            "{msg}"
        );
    }

    #[test]
    fn plan_rejects_removing_a_port_running_either_tx_or_capture() {
        let pci = config("0000:01:00.0");
        let remove = |tx_running, capture_running| {
            let current = CurrentPort {
                name: "p1",
                config: &pci,
                tx_running,
                capture_running,
            };
            plan_ports([current], &HashMap::new())
        };
        for (tx_running, capture_running) in [(true, false), (false, true), (true, true)] {
            let msg = format!("{:#}", remove(tx_running, capture_running).unwrap_err());
            assert!(msg.contains("port \"p1\" still has a running"), "{msg}");
        }
        assert_eq!(names(&remove(false, false).unwrap().remove), ["p1"]);
    }
}
