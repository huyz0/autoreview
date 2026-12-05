use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result};
use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use serde::Deserialize;

use super::artifact_policy::{read_revision_artifact, relative_artifact_path, Rule};

pub const TOOL: &str = "autoreview-rust-performance";
const SETTING: &str = "artifactChecks.rustPerformanceEvidence";

pub(super) const RETAINED_BYTES: Rule = Rule {
    id: "rust-bytes-view-retains-over-budget-allocation",
    category: "performance",
    subcategory: "performance.allocations",
    tool: TOOL,
    title: "Small Bytes view retains an allocation above its budget",
    reference: "https://docs.rs/bytes/latest/bytes/struct.Bytes.html#method.slice",
    enabled_by: SETTING,
};

pub(super) const SEQUENTIAL_REQUESTS: Rule = Rule {
    id: "rust-independent-requests-miss-concurrency-budget",
    category: "performance",
    subcategory: "performance.concurrency",
    tool: TOOL,
    title: "Independent requests fall below the declared concurrency budget",
    reference: "https://docs.rs/tokio/latest/tokio/macro.join.html",
    enabled_by: SETTING,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bundle {
    version: u32,
    base: String,
    head: String,
    producer: String,
    before: Vec<Scope>,
    after: Vec<Scope>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    package: String,
    target: String,
    profile: String,
    workload: String,
    observations: Vec<Observation>,
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Observation {
    BytesView {
        site: Site,
        view_bytes: u64,
        retained_backing_bytes: u64,
        max_retained_bytes: u64,
        view_is_last_backing_owner: bool,
    },
    SequentialRequests {
        site: Site,
        request_count: u32,
        peak_in_flight: u32,
        min_in_flight: u32,
        max_allowed_in_flight: u32,
        operations_may_overlap: bool,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Site {
    id: String,
    at: Span,
    #[serde(default)]
    related: Vec<Span>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Span {
    path: String,
    line: u32,
}

pub struct Analysis {
    pub findings: Vec<AgentFinding>,
    pub warnings: Vec<String>,
}

pub fn compare(
    root: &Path,
    artifact: &str,
    base: &str,
    head: &str,
    changed: &BTreeSet<&str>,
) -> Result<Analysis> {
    let contents = read_revision_artifact(root, artifact, "Rust performance evidence file")?;
    let evidence: Bundle =
        serde_json::from_slice(&contents).context("invalid Rust performance evidence")?;
    anyhow::ensure!(
        evidence.version == 1,
        "unsupported Rust performance evidence version {}",
        evidence.version
    );
    anyhow::ensure!(
        evidence.base == base && evidence.head == head,
        "Rust performance evidence revisions do not match the review merge base and head"
    );
    anyhow::ensure!(
        !evidence.producer.trim().is_empty(),
        "Rust performance evidence producer is required"
    );
    evaluate(&evidence, changed)
}

fn evaluate(evidence: &Bundle, changed: &BTreeSet<&str>) -> Result<Analysis> {
    let before = index_scopes(&evidence.before)?;
    let after = index_scopes(&evidence.after)?;
    let mut analysis = Analysis {
        findings: Vec::new(),
        warnings: Vec::new(),
    };
    for (key, scope) in after {
        let Some(prior) = before.get(&key) else {
            if scope
                .observations
                .iter()
                .any(|item| item.site().touches(changed))
            {
                analysis.warnings.push(format!(
                    "no Rust performance baseline for package {}, target {}, profile {}, workload {}",
                    scope.package, scope.target, scope.profile, scope.workload
                ));
            }
            continue;
        };
        let previous = index_observations(&prior.observations)?;
        for (key, item) in index_observations(&scope.observations)? {
            let site = item.site();
            if !site.touches(changed) {
                continue;
            }
            if let Some(prior) = previous.get(&key) {
                if item.policy() != prior.policy() {
                    analysis.warnings.push(format!(
                        "Rust performance policy changed for {} in workload {}",
                        item.rule().id,
                        scope.workload
                    ));
                    continue;
                }
                if prior.violation().is_some() {
                    continue;
                }
            }
            let Some(message) = item.violation() else {
                continue;
            };
            let mut finding = item
                .rule()
                .finding(&site.at.path, site.at.range(), "", message);
            if !site.related.is_empty() {
                finding.related_locations = Some(site.related.iter().map(Span::location).collect());
            }
            finding.meta.get_or_insert_with(Default::default).extend([
                ("evidenceProducer".into(), evidence.producer.as_str().into()),
                ("evidenceBase".into(), evidence.base.as_str().into()),
                ("evidenceHead".into(), evidence.head.as_str().into()),
                ("package".into(), scope.package.as_str().into()),
                ("target".into(), scope.target.as_str().into()),
                ("profile".into(), scope.profile.as_str().into()),
                ("workload".into(), scope.workload.as_str().into()),
            ]);
            analysis.findings.push(finding);
        }
    }
    Ok(analysis)
}

type ScopeKey<'a> = (&'a str, &'a str, &'a str, &'a str);

fn index_scopes(scopes: &[Scope]) -> Result<BTreeMap<ScopeKey<'_>, &Scope>> {
    let mut index = BTreeMap::new();
    for scope in scopes {
        let key = (
            scope.package.as_str(),
            scope.target.as_str(),
            scope.profile.as_str(),
            scope.workload.as_str(),
        );
        anyhow::ensure!(
            [key.0, key.1, key.2, key.3]
                .iter()
                .all(|value| !value.trim().is_empty()),
            "Rust performance evidence scope fields must be nonempty"
        );
        anyhow::ensure!(
            index.insert(key, scope).is_none(),
            "duplicate Rust performance evidence scope"
        );
    }
    Ok(index)
}

fn index_observations(
    observations: &[Observation],
) -> Result<BTreeMap<(&str, &str), &Observation>> {
    let mut index = BTreeMap::new();
    for item in observations {
        let site = item.site();
        anyhow::ensure!(
            !site.id.trim().is_empty() && site.at.valid() && site.related.iter().all(Span::valid),
            "invalid Rust performance evidence site"
        );
        anyhow::ensure!(
            item.valid(),
            "invalid measurements or policy for {}",
            item.rule().id
        );
        anyhow::ensure!(
            index
                .insert((item.rule().id, site.id.as_str()), item)
                .is_none(),
            "duplicate Rust performance evidence site"
        );
    }
    Ok(index)
}

impl Observation {
    fn rule(&self) -> &'static Rule {
        match self {
            Self::BytesView { .. } => &RETAINED_BYTES,
            Self::SequentialRequests { .. } => &SEQUENTIAL_REQUESTS,
        }
    }

    fn site(&self) -> &Site {
        match self {
            Self::BytesView { site, .. } | Self::SequentialRequests { site, .. } => site,
        }
    }

    fn policy(&self) -> (u64, u64) {
        match self {
            Self::BytesView {
                max_retained_bytes, ..
            } => (*max_retained_bytes, 0),
            Self::SequentialRequests {
                min_in_flight,
                max_allowed_in_flight,
                ..
            } => (u64::from(*min_in_flight), u64::from(*max_allowed_in_flight)),
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::BytesView {
                view_bytes,
                retained_backing_bytes,
                max_retained_bytes,
                ..
            } => *max_retained_bytes > 0 && view_bytes <= retained_backing_bytes,
            Self::SequentialRequests {
                request_count,
                peak_in_flight,
                min_in_flight,
                max_allowed_in_flight,
                ..
            } => {
                *min_in_flight > 0
                    && min_in_flight <= max_allowed_in_flight
                    && *peak_in_flight > 0
                    && peak_in_flight <= request_count
            }
        }
    }

    fn violation(&self) -> Option<String> {
        match self {
            Self::BytesView { view_bytes, retained_backing_bytes, max_retained_bytes, view_is_last_backing_owner: true, .. }
                if view_bytes <= max_retained_bytes && retained_backing_bytes > max_retained_bytes =>
                Some(format!("The {view_bytes}-byte view keeps its {retained_backing_bytes}-byte allocation alive at the measured retention point. The workload budget is {max_retained_bytes} bytes.")),
            Self::SequentialRequests { operations_may_overlap: true, request_count, peak_in_flight: 1, min_in_flight, .. }
                if *min_in_flight > 1 && request_count >= min_in_flight =>
                Some(format!("The measured path runs {request_count} independent requests one at a time. The declared workload requires at least {min_in_flight} in flight and permits them to overlap.")),
            _ => None,
        }
    }
}

impl Site {
    fn touches(&self, changed: &BTreeSet<&str>) -> bool {
        changed.contains(self.at.path.as_str())
            || self
                .related
                .iter()
                .any(|span| changed.contains(span.path.as_str()))
    }
}

impl Span {
    fn valid(&self) -> bool {
        self.line > 0 && relative_artifact_path(&self.path)
    }

    fn range(&self) -> LocationRange {
        LocationRange {
            start_line: self.line,
            end_line: Some(self.line),
            ..Default::default()
        }
    }

    fn location(&self) -> Location {
        Location {
            path: self.path.clone(),
            range: self.range(),
            snippet: String::new(),
            side: Side::New,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn scope(retained: u64, peak: u32) -> Value {
        json!({
            "package": "app", "target": "linux", "profile": "release", "workload": "steady",
            "observations": [
                {
                    "kind": "bytes-view",
                    "site": {"id": "cache-slot", "at": {"path": "src/cache.rs", "line": 2},
                        "related": [{"path": "src/cache_policy.rs", "line": 3}]},
                    "viewBytes": 8, "retainedBackingBytes": retained, "maxRetainedBytes": 64,
                    "viewIsLastBackingOwner": true
                },
                {
                    "kind": "sequential-requests",
                    "site": {"id": "fetch", "at": {"path": "src/client.rs", "line": 5}},
                    "requestCount": 4, "peakInFlight": peak, "minInFlight": 2, "maxAllowedInFlight": 4,
                    "operationsMayOverlap": true
                }
            ]
        })
    }

    #[test]
    fn compares_the_same_workload_and_preserves_related_source() {
        let bundle: Bundle = serde_json::from_value(json!({
            "version": 1, "base": "old", "head": "new", "producer": "fixture-ci",
            "before": [scope(32, 2)], "after": [scope(128, 1)]
        }))
        .unwrap();
        let paths = BTreeSet::from(["src/cache_policy.rs", "src/client.rs"]);
        let result = evaluate(&bundle, &paths).unwrap();
        assert!(result.warnings.is_empty());
        assert_eq!(result.findings.len(), 2);
        let retained = result
            .findings
            .iter()
            .find(|finding| finding.source.rule_id.as_deref() == Some(RETAINED_BYTES.id))
            .unwrap();
        assert_eq!(retained.location.path, "src/cache.rs");
        assert_eq!(
            retained.related_locations.as_ref().unwrap()[0].path,
            "src/cache_policy.rs"
        );
        assert_eq!(retained.meta.as_ref().unwrap()["evidenceHead"], "new");
    }

    #[test]
    fn ignores_preexisting_regressions_and_requires_matching_policy_and_scope() {
        let paths = BTreeSet::from(["src/cache.rs", "src/client.rs"]);
        let mut bundle = json!({
            "version": 1, "base": "old", "head": "new", "producer": "fixture-ci",
            "before": [scope(128, 1)], "after": [scope(128, 1)]
        });
        let evaluate_fixture =
            |value| evaluate(&serde_json::from_value(value).unwrap(), &paths).unwrap();
        assert!(evaluate_fixture(bundle.clone()).findings.is_empty());
        bundle["after"][0]["observations"][0]["maxRetainedBytes"] = json!(32);
        assert_eq!(evaluate_fixture(bundle.clone()).warnings.len(), 1);
        bundle["before"][0]["target"] = json!("windows");
        let result = evaluate_fixture(bundle);
        assert!(result.findings.is_empty());
        assert!(result.warnings[0].contains("no Rust performance baseline"));
    }
}
