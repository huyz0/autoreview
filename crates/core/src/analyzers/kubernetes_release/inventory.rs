use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use autoreview_schema::{Location, Side};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{location, EvidenceSpan};

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(deny_unknown_fields)]
pub(super) struct Id {
    #[serde(default)]
    pub group: String,
    pub kind: String,
    #[serde(default)]
    pub namespace: String,
    pub name: String,
}

impl Id {
    pub fn new(group: &str, kind: &str, namespace: &str, name: &str) -> Self {
        Self {
            group: group.into(),
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Resource {
    pub object: Value,
    pub at: EvidenceSpan,
    pub owner: Option<String>,
    pub logical_id: Option<String>,
    #[serde(default)]
    pub cluster_scoped: bool,
    #[serde(default)]
    pub origins: BTreeMap<String, EvidenceSpan>,
}

impl Resource {
    pub fn validate(&self, namespace: &str) -> Result<()> {
        anyhow::ensure!(
            self.id(namespace).is_some(),
            "Kubernetes release resource must identify its API version, kind and name"
        );
        anyhow::ensure!(
            self.at.valid()
                && self
                    .origins
                    .iter()
                    .all(|(pointer, at)| pointer.starts_with('/') && at.valid()),
            "invalid Kubernetes release source location"
        );
        anyhow::ensure!(
            self.owner
                .as_ref()
                .is_none_or(|name| !name.trim().is_empty())
                && self
                    .logical_id
                    .as_ref()
                    .is_none_or(|name| !name.trim().is_empty()),
            "empty Kubernetes release owner or logical ID"
        );
        Ok(())
    }

    pub fn id(&self, default_namespace: &str) -> Option<Id> {
        let api_version = self.object.get("apiVersion")?.as_str()?;
        let (group, version) = api_group(api_version);
        let kind = self.object.get("kind")?.as_str()?;
        let name = self.object.pointer("/metadata/name")?.as_str()?;
        if kind.is_empty() || name.is_empty() || version.is_empty() {
            return None;
        }
        let namespace = self
            .object
            .pointer("/metadata/namespace")
            .and_then(Value::as_str);
        let cluster_scoped = self.cluster_scoped || is_cluster_scoped(group, kind);
        if cluster_scoped && namespace.is_some_and(|ns| !ns.is_empty()) {
            return None;
        }
        Some(Id::new(
            group,
            kind,
            if cluster_scoped {
                ""
            } else {
                namespace
                    .filter(|ns| !ns.is_empty())
                    .unwrap_or(default_namespace)
            },
            name,
        ))
    }

    pub fn field(&self, pointer: &str) -> &Value {
        self.object.pointer(pointer).unwrap_or(&Value::Null)
    }

    pub fn site(&self, field: &str, side: Side) -> Location {
        location(self.origins.get(field).unwrap_or(&self.at), side)
    }

    pub fn proof(&self, field: &str, side: Side) -> Vec<Location> {
        self.origins
            .iter()
            .filter(|(pointer, _)| {
                pointer
                    .strip_prefix(field)
                    .is_some_and(|tail| tail.starts_with('/'))
            })
            .map(|(_, span)| location(span, side))
            .chain(std::iter::once(self.site(field, side)))
            .collect()
    }

    pub fn touches(&self, changed: &BTreeSet<&str>) -> bool {
        std::iter::once(&self.at)
            .chain(self.origins.values())
            .any(|span| changed.contains(span.path.as_str()))
    }

    pub fn managed_by(&self, release: &str) -> bool {
        self.owner.as_deref() == Some(release)
    }

    pub fn hook_events(&self) -> impl Iterator<Item = &str> {
        self.field("/metadata/annotations/helm.sh~1hook")
            .as_str()
            .into_iter()
            .flat_map(|value| value.split(',').map(str::trim))
    }
}

fn is_cluster_scoped(group: &str, kind: &str) -> bool {
    matches!(
        (group, kind),
        ("", "Namespace" | "Node" | "PersistentVolume")
            | (
                "rbac.authorization.k8s.io",
                "ClusterRole" | "ClusterRoleBinding"
            )
            | ("apiextensions.k8s.io", "CustomResourceDefinition")
            | ("apiregistration.k8s.io", "APIService")
            | (
                "storage.k8s.io",
                "StorageClass" | "CSIDriver" | "CSINode" | "VolumeAttachment"
            )
            | ("gateway.networking.k8s.io", "GatewayClass")
            | ("networking.k8s.io", "IngressClass")
            | ("scheduling.k8s.io", "PriorityClass")
            | ("node.k8s.io", "RuntimeClass")
            | (
                "admissionregistration.k8s.io",
                "ValidatingWebhookConfiguration"
                    | "MutatingWebhookConfiguration"
                    | "ValidatingAdmissionPolicy"
                    | "ValidatingAdmissionPolicyBinding"
            )
    )
}

pub(super) fn api_group(version: &str) -> (&str, &str) {
    version.split_once('/').unwrap_or(("", version))
}

pub(super) struct Inventory<'a> {
    by_id: BTreeMap<Id, Vec<&'a Resource>>,
}

impl<'a> Inventory<'a> {
    pub fn new(resources: &'a [Resource], namespace: &str) -> Self {
        let mut by_id: BTreeMap<Id, Vec<&Resource>> = BTreeMap::new();
        for resource in resources {
            if let Some(id) = resource.id(namespace) {
                by_id.entry(id).or_default().push(resource);
            }
        }
        Self { by_id }
    }

    pub fn unique(&self) -> impl Iterator<Item = (&Id, &'a Resource)> {
        self.by_id.iter().filter_map(|(id, resources)| {
            let [resource] = resources.as_slice() else {
                return None;
            };
            Some((id, *resource))
        })
    }

    pub fn entries(&self) -> impl Iterator<Item = (&Id, &[&'a Resource])> {
        self.by_id
            .iter()
            .map(|(id, resources)| (id, resources.as_slice()))
    }

    pub fn candidates(&self, id: &Id) -> &[&'a Resource] {
        self.by_id.get(id).map(Vec::as_slice).unwrap_or_default()
    }

    pub fn get(&self, id: &Id) -> Option<&'a Resource> {
        let [resource] = self.candidates(id) else {
            return None;
        };
        Some(*resource)
    }

    pub fn namespace_matches(&self, name: &str, selector: &Value) -> Option<bool> {
        if selector.as_object()?.is_empty() {
            return Some(true);
        }
        let id = Id {
            group: String::new(),
            kind: "Namespace".into(),
            namespace: String::new(),
            name: name.into(),
        };
        selector_matches(selector, self.get(&id)?.field("/metadata/labels"))
    }
}

pub(super) fn pod_template(id: &Id) -> Option<&'static str> {
    match (id.group.as_str(), id.kind.as_str()) {
        ("apps", "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet") | ("batch", "Job") => {
            Some("/spec/template")
        }
        ("batch", "CronJob") => Some("/spec/jobTemplate/spec/template"),
        ("", "Pod") => Some(""),
        _ => None,
    }
}

pub(super) fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub(super) fn map_matches(selector: &Map<String, Value>, labels: &Value) -> bool {
    selector
        .iter()
        .all(|(key, value)| labels.get(key) == Some(value))
}

pub(super) fn selector_matches(selector: &Value, labels: &Value) -> Option<bool> {
    let selector = selector.as_object()?;
    let matches_labels = match selector.get("matchLabels") {
        Some(expected) => map_matches(expected.as_object()?, labels),
        None => true,
    };
    let mut matches_expressions = true;
    if let Some(expressions) = selector.get("matchExpressions") {
        for expression in expressions.as_array()? {
            matches_expressions &= expression_matches(expression, labels)?;
        }
    }
    Some(matches_labels && matches_expressions)
}

fn expression_matches(expression: &Value, labels: &Value) -> Option<bool> {
    let key = expression.get("key")?.as_str()?;
    let value = labels.get(key);
    let has_value = list(&expression["values"])
        .iter()
        .any(|expected| Some(expected) == value);
    match expression.get("operator")?.as_str()? {
        "In" => Some(has_value),
        "NotIn" => Some(!has_value),
        "Exists" => Some(value.is_some()),
        "DoesNotExist" => Some(value.is_none()),
        _ => None,
    }
}
