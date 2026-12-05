mod configuration;
mod gateway;
mod helm;
mod immutable;
mod inventory;
mod network;
mod rules;
mod workloads;

#[cfg(test)]
mod tests;

use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result};
use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use serde::Deserialize;

use super::artifact_policy::{read_revision_artifact, EvidenceSpan, Rule};
use inventory::{Inventory, Resource};

pub use immutable::{collect_plain_manifests, compare_plain};
pub(super) use rules::RULES;
pub const TOOL: &str = "autoreview-kubernetes-release";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bundle {
    version: u32,
    base: String,
    head: String,
    producer: String,
    scopes: Vec<Scope>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    release: String,
    namespace: String,
    kubernetes_version: String,
    values_profile: String,
    helm_version: Option<String>,
    before: Snapshot,
    after: Snapshot,
    #[serde(default)]
    contracts: Contracts,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Contracts {
    #[serde(default)]
    complete_workloads: bool,
    #[serde(default)]
    reapply_replicas: bool,
    #[serde(default)]
    hpa_requests_are_effective: bool,
    #[serde(default)]
    drain_workloads: Vec<inventory::Id>,
    #[serde(default)]
    shared_services: Vec<inventory::Id>,
    #[serde(default)]
    update_dry_run: bool,
    #[serde(default)]
    complete_configuration: bool,
    #[serde(default)]
    complete_gateways: bool,
    #[serde(default)]
    complete_network_policies: bool,
    #[serde(default)]
    network_paths: Vec<network::Connection>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Snapshot {
    resources: Vec<Resource>,
    #[serde(default)]
    helm_probes: Vec<helm::Probe>,
}

#[derive(Default)]
pub struct Analysis {
    pub findings: Vec<AgentFinding>,
    pub warnings: Vec<CoverageGap>,
    covered_manifests: BTreeSet<(String, inventory::Id)>,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CoverageGap {
    pub category: &'static str,
    pub message: String,
}

pub fn compare(
    root: &Path,
    artifact: &str,
    base: &str,
    head: &str,
    changed: &BTreeSet<&str>,
) -> Result<Analysis> {
    let bytes = read_revision_artifact(root, artifact, "Kubernetes release evidence")?;
    let bundle: Bundle =
        serde_json::from_slice(&bytes).context("invalid Kubernetes release evidence")?;
    anyhow::ensure!(
        bundle.version == 1,
        "unsupported Kubernetes release evidence version"
    );
    anyhow::ensure!(
        bundle.base == base && bundle.head == head,
        "Kubernetes release evidence revisions do not match the review merge base and head"
    );
    anyhow::ensure!(
        !bundle.producer.trim().is_empty(),
        "Kubernetes release evidence requires a producer"
    );
    evaluate(&bundle, changed)
}

fn evaluate(bundle: &Bundle, changed: &BTreeSet<&str>) -> Result<Analysis> {
    anyhow::ensure!(
        bundle.scopes.len() <= 32,
        "too many Kubernetes release evidence scopes"
    );
    let mut keys = BTreeSet::new();
    let mut analysis = Analysis::default();
    for scope in &bundle.scopes {
        let key = [
            &scope.release,
            &scope.namespace,
            &scope.kubernetes_version,
            &scope.values_profile,
        ];
        anyhow::ensure!(
            key.iter().all(|item| !item.trim().is_empty()),
            "Kubernetes release scope identifiers must be nonempty"
        );
        anyhow::ensure!(
            keys.insert(key),
            "duplicate Kubernetes release evidence scope"
        );
        scope.validate()?;
        if scope.touches(changed) {
            review_scope(scope, bundle, changed, &mut analysis);
        }
    }
    Ok(analysis)
}

impl Scope {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.helm_version
                .as_ref()
                .is_none_or(|v| !v.trim().is_empty()),
            "empty Helm version"
        );
        anyhow::ensure!(
            self.contracts.network_paths.len() <= 256,
            "too many Kubernetes network paths"
        );
        for path in &self.contracts.network_paths {
            path.validate()?;
        }
        for snapshot in [&self.before, &self.after] {
            anyhow::ensure!(
                snapshot.resources.len() <= 1_024 && snapshot.helm_probes.len() <= 256,
                "Kubernetes release snapshot exceeds its resource or probe budget"
            );
            helm::validate(&snapshot.helm_probes)?;
            for resource in &snapshot.resources {
                resource.validate(&self.namespace)?;
            }
        }
        Ok(())
    }

    fn touches(&self, changed: &BTreeSet<&str>) -> bool {
        [&self.before, &self.after].into_iter().any(|snapshot| {
            snapshot
                .resources
                .iter()
                .any(|resource| resource.touches(changed))
                || snapshot
                    .helm_probes
                    .iter()
                    .any(|probe| probe.touches(changed))
        })
    }
}

fn review_scope(scope: &Scope, bundle: &Bundle, changed: &BTreeSet<&str>, analysis: &mut Analysis) {
    let old = Inventory::new(&scope.before.resources, &scope.namespace);
    let new = Inventory::new(&scope.after.resources, &scope.namespace);
    analysis.covered_manifests.extend(
        new.unique()
            .filter(|(id, resource)| resource.managed_by(&scope.release) && old.get(id).is_some())
            .map(|(id, resource)| (resource.at.path.clone(), id.clone())),
    );
    let mut review = Review {
        scope,
        bundle,
        changed,
        analysis,
        warnings: BTreeSet::new(),
    };
    configuration::check(&old, &new, &mut review);
    workloads::check(&old, &new, &mut review);
    if !scope.contracts.update_dry_run {
        immutable::check(&old, &new, &mut review);
    }
    gateway::check(&old, &new, &mut review);
    network::check(&old, &new, &mut review);
    if scope.helm_version.is_some() {
        helm::check(&old, &new, &mut review);
    }
    review.analysis.warnings.extend(review.warnings);
}

struct Review<'a> {
    scope: &'a Scope,
    bundle: &'a Bundle,
    changed: &'a BTreeSet<&'a str>,
    analysis: &'a mut Analysis,
    warnings: BTreeSet<CoverageGap>,
}

impl Review<'_> {
    fn report(&mut self, rule: &Rule, at: Location, related: Vec<Location>, message: String) {
        if !std::iter::once(&at)
            .chain(&related)
            .any(|loc| self.changed.contains(loc.path.as_str()))
        {
            return;
        }
        let mut finding = make_finding(rule, at, related, message);
        finding.meta.get_or_insert_with(Default::default).extend([
            ("release".into(), self.scope.release.as_str().into()),
            ("namespace".into(), self.scope.namespace.as_str().into()),
            (
                "valuesProfile".into(),
                self.scope.values_profile.as_str().into(),
            ),
            (
                "kubernetesVersion".into(),
                self.scope.kubernetes_version.as_str().into(),
            ),
            (
                "evidenceProducer".into(),
                self.bundle.producer.as_str().into(),
            ),
            ("evidenceBase".into(), self.bundle.base.as_str().into()),
            ("evidenceHead".into(), self.bundle.head.as_str().into()),
        ]);
        self.analysis.findings.push(finding);
    }

    fn incomplete(&mut self, rule: &Rule, detail: &str) {
        self.warnings.insert(CoverageGap {
            category: rule.category,
            message: format!(
                "{} has partial coverage for release {} in namespace {} ({}): {detail}",
                rule.id, self.scope.release, self.scope.namespace, self.scope.values_profile
            ),
        });
    }
}

fn make_finding(
    rule: &Rule,
    at: Location,
    mut related: Vec<Location>,
    message: String,
) -> AgentFinding {
    related.retain(|loc| loc.path != at.path || loc.range != at.range || loc.side != at.side);
    let mut seen = BTreeSet::new();
    related.retain(|loc| {
        seen.insert((
            matches!(loc.side, Side::Old),
            loc.path.clone(),
            loc.range.start_line,
            loc.range.end_line,
        ))
    });
    let mut result = rule.finding(&at.path, at.range, "", message);
    result.location = at;
    result.related_locations = (!related.is_empty()).then_some(related);
    result
}

fn location(span: &EvidenceSpan, side: Side) -> Location {
    Location {
        path: span.path.clone(),
        range: LocationRange {
            start_line: span.line,
            end_line: Some(span.line),
            ..Default::default()
        },
        snippet: String::new(),
        side,
    }
}
