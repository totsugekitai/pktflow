//! The OTG requests that change a part of the configuration (`PATCH /config`,
//! `PATCH /config/append` and `PATCH /config/delete`), validated from their
//! wire types in [`model`].

use anyhow::{Context, Result, bail, ensure};

use crate::daemon::otg::model::{self, ConfigResources, ConfigUpdate};

/// The flow properties an update changes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Properties {
    pub rate: bool,
    pub size: bool,
}

/// A validated update of flows.
#[derive(Debug)]
pub struct FlowsUpdate {
    pub properties: Properties,
    /// The flows that give the listed properties; nothing else of them counts.
    pub flows: Vec<model::Flow>,
}

/// The flows of a validated append, in request order.
#[derive(Debug)]
pub struct FlowsAppend(pub Vec<model::Flow>);

/// The names of the flows of a validated delete, in request order.
#[derive(Debug)]
pub struct FlowsDelete(pub Vec<String>);

/// The `flows` of a request whose `choice` has to select them.
fn choose_flows<T>(choice: Option<&str>, flows: Option<T>) -> Result<T> {
    match choice {
        Some("flows") => flows.context("choice \"flows\" requires a \"flows\" field"),
        Some("protocols") => bail!(
            "choice \"protocols\" is not supported because pktflow does not emulate protocols"
        ),
        Some(other) => bail!("unsupported choice {other:?} (only \"flows\")"),
        None => bail!("\"choice\" is required (\"flows\")"),
    }
}

impl TryFrom<ConfigUpdate> for FlowsUpdate {
    type Error = anyhow::Error;

    fn try_from(request: ConfigUpdate) -> Result<Self> {
        let update = choose_flows(request.choice.as_deref(), request.flows)?;
        ensure!(
            !update.property_names.is_empty(),
            "\"property_names\" must not be empty (\"rate\" and/or \"size\")"
        );
        let properties =
            update
                .property_names
                .iter()
                .try_fold(Properties::default(), |properties, name| {
                    match name.as_str() {
                        "rate" => Ok(Properties {
                            rate: true,
                            ..properties
                        }),
                        "size" => Ok(Properties {
                            size: true,
                            ..properties
                        }),
                        other => bail!(
                            "property name {other:?} is not supported (only \"rate\" and \"size\")"
                        ),
                    }
                })?;
        Ok(Self {
            properties,
            flows: update.flows,
        })
    }
}

/// The flows of all `entries`, in order.
fn join_entries<T>(entries: Vec<ConfigResources<T>>) -> Result<Vec<T>> {
    let flows = entries
        .into_iter()
        .enumerate()
        .map(|(i, entry)| {
            choose_flows(entry.choice.as_deref(), entry.flows).with_context(|| format!("entry {i}"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(flows.into_iter().flatten().collect())
}

impl TryFrom<Vec<ConfigResources<model::Flow>>> for FlowsAppend {
    type Error = anyhow::Error;

    fn try_from(entries: Vec<ConfigResources<model::Flow>>) -> Result<Self> {
        join_entries(entries).map(Self)
    }
}

impl TryFrom<Vec<ConfigResources<String>>> for FlowsDelete {
    type Error = anyhow::Error;

    fn try_from(entries: Vec<ConfigResources<String>>) -> Result<Self> {
        join_entries(entries).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn flow(name: &str) -> Value {
        json!({"name": name, "tx_rx": {"choice": "port", "port": {"tx_name": "p1"}}})
    }

    fn update(body: Value) -> Result<FlowsUpdate> {
        FlowsUpdate::try_from(serde_json::from_value::<ConfigUpdate>(body)?)
    }

    fn update_error(body: Value) -> String {
        format!("{:#}", update(body).unwrap_err())
    }

    fn append(body: Value) -> Result<Vec<String>> {
        let entries: Vec<ConfigResources<model::Flow>> = serde_json::from_value(body)?;
        let FlowsAppend(flows) = FlowsAppend::try_from(entries)?;
        Ok(flows.into_iter().map(|f| f.name).collect())
    }

    fn delete(body: Value) -> Result<Vec<String>> {
        let entries: Vec<ConfigResources<String>> = serde_json::from_value(body)?;
        Ok(FlowsDelete::try_from(entries)?.0)
    }

    #[test]
    fn an_update_names_the_properties_and_gives_the_flows() {
        for (properties, rate, size) in [
            (json!(["rate"]), true, false),
            (json!(["size"]), false, true),
            (json!(["rate", "size"]), true, true),
            (json!(["size", "size"]), false, true),
        ] {
            let mut given = flow("a");
            given["rate"] = json!({"choice": "pps", "pps": 7});

            let parsed = update(json!({"choice": "flows", "flows": {
                "property_names": properties, "flows": [given, flow("b")],
            }}))
            .unwrap();

            assert_eq!(parsed.properties, Properties { rate, size });
            let names: Vec<&str> = parsed.flows.iter().map(|f| f.name.as_str()).collect();
            assert_eq!(names, ["a", "b"]);
            assert_eq!(parsed.flows[0].rate.as_ref().unwrap().pps, Some(7));
        }
    }

    #[test]
    fn an_update_of_no_flows_is_accepted() {
        let parsed = update(json!({"choice": "flows", "flows": {
            "property_names": ["rate"], "flows": [],
        }}))
        .unwrap();

        assert!(parsed.flows.is_empty());
    }

    #[test]
    fn an_update_needs_the_choice_flows_and_its_field() {
        for (body, expected) in [
            (json!({}), "\"choice\" is required"),
            (
                json!({"choice": "protocols", "protocols": {}}),
                "does not emulate protocols",
            ),
            (json!({"choice": "ports"}), "\"ports\""),
            (json!({"choice": "flows"}), "requires a \"flows\" field"),
        ] {
            let msg = update_error(body.clone());
            assert!(msg.contains(expected), "{body}: {msg}");
        }
    }

    #[test]
    fn an_update_needs_known_property_names() {
        for (flows, expected) in [
            (
                json!({"property_names": [], "flows": []}),
                "must not be empty",
            ),
            (json!({"flows": []}), "must not be empty"),
            (
                json!({"property_names": ["rate", "duration"], "flows": []}),
                "\"duration\" is not supported (only \"rate\" and \"size\")",
            ),
            (json!({"property_names": ["rate"]}), "missing field `flows`"),
        ] {
            let msg = update_error(json!({"choice": "flows", "flows": flows}));
            assert!(msg.contains(expected), "{msg}");
        }
    }

    #[test]
    fn appends_and_deletes_join_the_flows_of_their_entries_in_order() {
        let appended = append(json!([
            {"choice": "flows", "flows": [flow("b"), flow("a")]},
            {"choice": "flows", "flows": []},
            {"choice": "flows", "flows": [flow("c")]},
        ]));
        let deleted = delete(json!([
            {"choice": "flows", "flows": ["b", "a"]},
            {"choice": "flows", "flows": ["a"]},
        ]));

        assert_eq!(appended.unwrap(), ["b", "a", "c"]);
        assert_eq!(deleted.unwrap(), ["b", "a", "a"]);
    }

    #[test]
    fn empty_appends_and_deletes_are_accepted() {
        for body in [json!([]), json!([{"choice": "flows", "flows": []}])] {
            assert!(append(body.clone()).unwrap().is_empty(), "{body}");
            assert!(delete(body.clone()).unwrap().is_empty(), "{body}");
        }
    }

    #[test]
    fn each_entry_of_an_append_or_delete_needs_the_choice_flows_and_its_field() {
        let good = json!({"choice": "flows", "flows": []});
        for (entry, expected) in [
            (json!({"flows": []}), "\"choice\" is required"),
            (json!({"choice": "protocols"}), "does not emulate protocols"),
            (json!({"choice": "ports"}), "\"ports\""),
            (json!({"choice": "flows"}), "requires a \"flows\" field"),
        ] {
            let body = json!([good, entry]);
            for err in [
                append(body.clone()).unwrap_err(),
                delete(body.clone()).unwrap_err(),
            ] {
                let msg = format!("{err:#}");
                assert!(msg.contains(expected), "{body}: {msg}");
                assert!(msg.contains("entry 1"), "{body}: {msg}");
            }
        }
    }

    #[test]
    fn an_append_and_a_delete_are_arrays() {
        let object = json!({"choice": "flows", "flows": []});

        assert!(append(object.clone()).is_err());
        assert!(delete(object).is_err());
    }
}
