mod facts;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use super::artifact_policy::{EvidenceSite, EvidenceSpan, read_revision_artifact};
use facts::Fact;

pub(super) use facts::RULES;
pub const TOOL: &str = "autoreview-ecosystem-contracts";
pub const RESOURCE_TIMEOUT: &str = facts::RESOURCE_TIMEOUT.id;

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
    module: String,
    profile: String,
    before: Vec<Observation>,
    after: Vec<Observation>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Observation {
    site: EvidenceSite,
    framework_version: Option<String>,
    fact: Fact,
}

#[derive(Default)]
pub struct Analysis {
    pub findings: Vec<AgentFinding>,
    pub gaps: Vec<Gap>,
}

pub struct Gap {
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
    let bytes = read_revision_artifact(root, artifact, "Ecosystem contract evidence")?;
    let evidence: Bundle =
        serde_json::from_slice(&bytes).context("invalid ecosystem contract evidence")?;
    anyhow::ensure!(
        evidence.version == 1,
        "unsupported ecosystem contract evidence version"
    );
    anyhow::ensure!(
        evidence.base == base && evidence.head == head,
        "ecosystem contract evidence revisions do not match the review merge base and head"
    );
    anyhow::ensure!(
        !evidence.producer.trim().is_empty(),
        "ecosystem contract evidence needs a producer"
    );
    evidence.evaluate(changed)
}

impl Bundle {
    fn evaluate(&self, changed: &BTreeSet<&str>) -> Result<Analysis> {
        let mut scopes = BTreeSet::new();
        let mut analysis = Analysis::default();
        for scope in &self.scopes {
            anyhow::ensure!(
                !scope.module.trim().is_empty() && !scope.profile.trim().is_empty(),
                "empty ecosystem contract scope"
            );
            anyhow::ensure!(
                scopes.insert((&scope.module, &scope.profile)),
                "duplicate ecosystem contract scope"
            );
            let before = index_observations(&scope.before)?;
            for (key, after) in index_observations(&scope.after)? {
                let old = before.get(&key).copied();
                if after.touches(changed) || old.is_some_and(|item| item.touches(changed)) {
                    scope.compare_observation(old, after, self, &mut analysis);
                }
            }
        }
        Ok(analysis)
    }
}

fn index_observations(
    input: &[Observation],
) -> Result<BTreeMap<(&'static str, &str), &Observation>> {
    let mut index = BTreeMap::new();
    for observation in input {
        let site = &observation.site;
        anyhow::ensure!(
            !site.id.trim().is_empty()
                && site.at.valid()
                && site.related.iter().all(EvidenceSpan::valid),
            "invalid ecosystem contract evidence location"
        );
        anyhow::ensure!(
            observation
                .framework_version
                .as_ref()
                .is_none_or(|version| !version.trim().is_empty()),
            "ecosystem contract observation has an empty framework version"
        );
        anyhow::ensure!(
            index
                .insert((observation.fact.rule().id, site.id.as_str()), observation)
                .is_none(),
            "duplicate ecosystem contract site for a rule"
        );
    }
    Ok(index)
}

impl Scope {
    fn compare_observation(
        &self,
        old: Option<&Observation>,
        after: &Observation,
        bundle: &Bundle,
        analysis: &mut Analysis,
    ) {
        let rule = after.fact.rule();
        let comparable = after.framework_version.is_some()
            && old.is_none_or(|prior| {
                prior.framework_version == after.framework_version && prior.fact.verdict().is_some()
            });
        match (comparable, after.fact.verdict()) {
            (true, Some(true)) if old.is_none_or(|prior| prior.fact.verdict() == Some(false)) => {
                analysis.findings.push(self.finding(old, after, bundle));
            }
            (false, _) | (_, None) => analysis.gaps.push(Gap {
                category: rule.category,
                message: format!(
                    "{} could not resolve comparable contract facts in scope {} ({})",
                    rule.id, self.module, self.profile
                ),
            }),
            _ => {}
        }
    }

    fn finding(
        &self,
        old: Option<&Observation>,
        after: &Observation,
        bundle: &Bundle,
    ) -> AgentFinding {
        let at = location(&after.site.at, Side::New);
        let mut finding =
            after
                .fact
                .rule()
                .finding(&at.path, at.range, "", after.fact.message().into());
        let mut related: Vec<_> = after
            .site
            .related
            .iter()
            .map(|span| location(span, Side::New))
            .collect();
        if let Some(prior) = old {
            related.extend(
                prior
                    .site
                    .related
                    .iter()
                    .map(|span| location(span, Side::Old)),
            );
        }
        finding.related_locations = (!related.is_empty()).then_some(related);
        finding.meta.get_or_insert_with(Default::default).extend([
            ("module".into(), self.module.as_str().into()),
            ("profile".into(), self.profile.as_str().into()),
            (
                "frameworkVersion".into(),
                after.framework_version.as_deref().into(),
            ),
            ("evidenceProducer".into(), bundle.producer.as_str().into()),
            ("evidenceBase".into(), bundle.base.as_str().into()),
            ("evidenceHead".into(), bundle.head.as_str().into()),
        ]);
        finding
    }
}

impl Observation {
    fn touches(&self, changed: &BTreeSet<&str>) -> bool {
        std::iter::once(&self.site.at)
            .chain(&self.site.related)
            .any(|span| changed.contains(span.path.as_str()))
    }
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
