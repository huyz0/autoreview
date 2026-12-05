use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use serde::Deserialize;
use serde_json::Value;

use super::{
    inventory::{list, Id, Inventory, Resource},
    make_finding,
    rules::IMMUTABLE,
    Analysis, EvidenceSpan, Review,
};
use crate::analyzers::{artifact_policy::read_snapshot_file, marked_yaml};
use crate::FileChange;

pub(super) fn check(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    for (id, resource) in after
        .unique()
        .filter(|(_, resource)| resource.managed_by(&review.scope.release))
    {
        let Some(prior) = before.get(id) else {
            continue;
        };
        if let Some(field) = changed_field(id, prior, resource) {
            review.report(
                &IMMUTABLE,
                resource.site(field, Side::New),
                vec![prior.site(field, Side::Old)],
                message(id, field),
            );
        }
    }
}

fn message(id: &Id, field: &str) -> String {
    format!("{} {} changes {field}. The Kubernetes API rejects an in-place update of that field on the existing object.", id.kind, id.name)
}

fn changed_field(id: &Id, previous: &Resource, next: &Resource) -> Option<&'static str> {
    let version = next.field("/apiVersion").as_str()?;
    if previous.field("/apiVersion").as_str()? != version {
        return None;
    }
    match (version, id.kind.as_str()) {
        ("apps/v1", "Deployment" | "StatefulSet" | "DaemonSet") => {
            let old = selector(previous.field("/spec/selector"))?;
            let new = selector(next.field("/spec/selector"))?;
            (old != new).then_some("/spec/selector")
        }
        ("v1", "ConfigMap") if previous.field("/immutable").as_bool() == Some(true) => {
            ["/data", "/binaryData"]
                .into_iter()
                .find(|field| string_map(previous.field(field)) != string_map(next.field(field)))
        }
        ("v1", "Secret") if previous.field("/immutable").as_bool() == Some(true) => {
            // Render evidence uses stable fingerprints in data. Skip stringData,
            // whose API write-time base64 normalization is a distinct proof.
            if previous.field("/stringData").is_null() && next.field("/stringData").is_null() {
                (string_map(previous.field("/data")) != string_map(next.field("/data")))
                    .then_some("/data")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn string_map(value: &Value) -> BTreeMap<&str, &str> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.as_str(), value.as_str()?)))
        .collect()
}

type Selector<'a> = BTreeSet<(&'a str, &'a str, BTreeSet<&'a str>)>;

fn selector(value: &Value) -> Option<Selector<'_>> {
    let mut result = BTreeSet::new();
    for (key, value) in string_map(value.get("matchLabels").unwrap_or(&Value::Null)) {
        result.insert((key, "In", BTreeSet::from([value])));
    }
    for requirement in list(&value["matchExpressions"]) {
        let key = requirement.get("key")?.as_str()?;
        let operation = requirement.get("operator")?.as_str()?;
        let values = list(&requirement["values"])
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()?;
        result.insert((key, operation, values));
    }
    (!result.is_empty()).then_some(result)
}

pub struct PlainManifest {
    previous_path: String,
    id: Id,
    resource: Resource,
    spans: BTreeMap<&'static str, (u32, u32)>,
}

pub fn collect_plain_manifests(root: &Path, changes: &[FileChange]) -> Vec<PlainManifest> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    changes
        .iter()
        .filter(|change| change.additions > 0 || change.deletions > 0)
        .flat_map(|change| {
            parse_file(
                &root,
                &change.path,
                change.old_path.as_deref().unwrap_or(&change.path),
            )
        })
        .collect()
}

pub fn compare_plain(base: &Path, after: &[PlainManifest]) -> Vec<AgentFinding> {
    let Ok(base) = base.canonicalize() else {
        return Vec::new();
    };
    let mut by_path = BTreeMap::<&str, Vec<&PlainManifest>>::new();
    for resource in after {
        by_path
            .entry(&resource.previous_path)
            .or_default()
            .push(resource);
    }
    by_path
        .into_iter()
        .flat_map(|(path, candidates)| compare_file(&base, path, candidates))
        .collect()
}

fn compare_file(base: &Path, path: &str, candidates: Vec<&PlainManifest>) -> Vec<AgentFinding> {
    let previous = parse_file(base, path, path);
    let old = previous
        .iter()
        .map(|item| (&item.id, item))
        .collect::<BTreeMap<_, _>>();
    let mut findings = Vec::new();
    for next in candidates {
        let Some(prior) = old.get(&next.id) else {
            continue;
        };
        if let Some(field) = changed_field(&next.id, &prior.resource, &next.resource) {
            findings.push(make_finding(
                &IMMUTABLE,
                next.site(field, Side::New),
                vec![prior.site(field, Side::Old)],
                message(&next.id, field),
            ));
        }
    }
    findings
}

impl PlainManifest {
    pub fn covered_by(&self, analysis: &Analysis) -> bool {
        analysis.covered_manifests.iter().any(|(path, id)| {
            path == &self.resource.at.path
                && id.kind == self.id.kind
                && id.group == self.id.group
                && id.name == self.id.name
                && (self.id.namespace.is_empty() || id.namespace == self.id.namespace)
        })
    }

    fn site(&self, field: &str, side: Side) -> Location {
        let mut at = self.resource.site(field, side);
        if let Some(&(start, end)) = self.spans.get(field) {
            at.range = LocationRange {
                start_line: start,
                end_line: Some(end),
                ..Default::default()
            };
        }
        at
    }
}

fn parse_file(root: &Path, path: &str, previous_path: &str) -> Vec<PlainManifest> {
    if !matches!(
        Path::new(path).extension().and_then(|ext| ext.to_str()),
        Some("yaml" | "yml" | "json")
    ) {
        return Vec::new();
    }
    let Some(source) = read_snapshot_file(root, Path::new(path)) else {
        return Vec::new();
    };
    if !source.contains("apiVersion") || !source.contains("kind") || source.contains("{{") {
        return Vec::new();
    }
    parse_documents(&source, path, previous_path).unwrap_or_default()
}

fn parse_documents(source: &str, path: &str, previous_path: &str) -> Option<Vec<PlainManifest>> {
    let mut candidates = Vec::new();
    let mut marked = marked_yaml::documents(source);
    for document in serde_yaml::Deserializer::from_str(source) {
        let marked = marked.next()?.ok()?;
        let value = serde_yaml::Value::deserialize(document).ok()?;
        let object = serde_json::to_value(value).ok()?;
        if let Some(resource) = plain_resource(path, previous_path, object, &marked) {
            candidates.push(resource);
        }
    }
    let mut counts = BTreeMap::new();
    for candidate in &candidates {
        *counts.entry(candidate.id.clone()).or_insert(0) += 1;
    }
    candidates.retain(|candidate| counts[&candidate.id] == 1);
    Some(candidates)
}

fn plain_resource(
    path: &str,
    previous_path: &str,
    object: Value,
    marked: &marked_yaml::Node,
) -> Option<PlainManifest> {
    let resource = Resource {
        object,
        at: EvidenceSpan {
            path: path.into(),
            line: marked.line,
        },
        owner: None,
        logical_id: None,
        cluster_scoped: false,
        origins: BTreeMap::new(),
    };
    let id = resource.id("")?;
    let fields: &[&str] = match (resource.field("/apiVersion").as_str()?, id.kind.as_str()) {
        ("apps/v1", "Deployment" | "StatefulSet" | "DaemonSet") => &["/spec/selector"],
        ("v1", "ConfigMap") => &["/data", "/binaryData"],
        ("v1", "Secret") => &["/data"],
        _ => return None,
    };
    let spans = fields
        .iter()
        .filter_map(|pointer| {
            let mut value = marked;
            let mut line = marked.line;
            for field in pointer.trim_start_matches('/').split('/') {
                let (key, node) = value.field(field)?;
                line = key.line;
                value = node;
            }
            Some((*pointer, (line, value.end_line.max(line))))
        })
        .collect();
    Some(PlainManifest {
        previous_path: previous_path.into(),
        id,
        resource,
        spans,
    })
}
