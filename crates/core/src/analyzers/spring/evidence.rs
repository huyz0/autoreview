mod ecosystem;
pub(in crate::analyzers) use ecosystem::{ARCHIVE_BUDGET, GRADLE_ORIGIN, JDBC_BATCH_SENTINEL, REACTOR_REPLAY};
mod jvm;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path};

use anyhow::{Context, Result};
use autoreview_schema::{AgentFinding, Side, SpringReviewConfig, SpringRuleFamily};
use serde::Deserialize;

use super::source::Origin;
use super::{add_related, finding, in_module};

const MAX_ARTIFACT: u64 = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bundle {
    version: u32,
    base: String,
    head: String,
    producer: String,
    before: Vec<Scope>,
    after: Vec<Scope>,
    #[serde(default)]
    sarif: Vec<Sarif>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    module: String,
    profile: String,
    #[serde(default)]
    jvm: Option<jvm::Jvm>,
    #[serde(default)]
    ecosystem: Option<ecosystem::Ecosystem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Sarif {
    module: String,
    profile: String,
    document: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Span {
    path: String,
    line: u32,
}

impl Span {
    fn origin(&self) -> Option<Origin> {
        (self.line > 0 && relative(&self.path)).then(|| Origin {
            path: self.path.clone(),
            line: self.line,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Site {
    id: String,
    at: Span,
    #[serde(default)]
    related: Vec<Span>,
}

struct Violation<'a> {
    rule: &'static str,
    category: &'static str,
    message: &'static str,
    site: &'a Site,
    related: Option<&'a Span>,
    side: Side,
}

impl Site {
    fn violation<'a>(
        &'a self,
        rule: &'static str,
        category: &'static str,
        message: &'static str,
    ) -> Violation<'a> {
        Violation {
            rule,
            category,
            message,
            site: self,
            related: None,
            side: Side::New,
        }
    }
}

type RuleKey<'a> = (&'static str, &'a str);

impl<'a> Violation<'a> {
    fn key(&self) -> RuleKey<'a> {
        (self.rule, &self.site.id)
    }
}

pub(super) fn analyze(
    repo: &Path,
    artifact: &str,
    base: &str,
    head: &str,
    changed: &BTreeSet<&str>,
    config: &SpringReviewConfig,
) -> Result<(Vec<AgentFinding>, Vec<String>)> {
    anyhow::ensure!(
        relative(artifact),
        "Spring evidenceFile must be a repository-relative path"
    );
    let full_path = repo
        .join(artifact)
        .canonicalize()
        .context("Spring evidence file is unavailable")?;
    anyhow::ensure!(
        full_path.starts_with(repo.canonicalize()?),
        "Spring evidence file resolves outside the repository"
    );
    let mut bytes = Vec::new();
    std::fs::File::open(full_path)?
        .take(MAX_ARTIFACT + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_ARTIFACT,
        "Spring evidence exceeds the byte budget"
    );
    let evidence: Bundle = serde_json::from_slice(&bytes).context("invalid Spring evidence")?;
    anyhow::ensure!(
        evidence.version == 1,
        "unsupported Spring evidence version {}",
        evidence.version
    );
    anyhow::ensure!(
        evidence.base == base && evidence.head == head,
        "Spring evidence revisions do not match the review merge base and head"
    );
    anyhow::ensure!(
        !evidence.producer.trim().is_empty(),
        "Spring evidence producer is required"
    );
    evaluate(&evidence, changed, config)
}

pub(super) fn eligible_path(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some(
            "pom.xml"
                | "build.gradle"
                | "build.gradle.kts"
                | "settings.gradle"
                | "settings.gradle.kts"
                | "gradle.lockfile"
                | "libs.versions.toml"
        )
    ) || [
        ".java",
        ".kt",
        ".kts",
        ".yml",
        ".yaml",
        ".properties",
        ".xml",
        ".json",
        ".sql",
        ".graphql",
        ".graphqls",
        ".proto",
    ]
    .iter()
    .any(|extension| path.ends_with(extension))
}

// An omitted collection was not examined. An explicit empty collection
// is a valid baseline and can be compared to a newly populated collection.
fn comparable<'a, T>(
    current: &'a Option<T>,
    baseline: &Option<T>,
    label: &'static str,
    missing: &mut Vec<&'static str>,
) -> Option<&'a T> {
    let current = current.as_ref()?;
    if baseline.is_none() {
        missing.push(label);
        return None;
    }
    Some(current)
}

fn evaluate(
    evidence: &Bundle,
    changed: &BTreeSet<&str>,
    config: &SpringReviewConfig,
) -> Result<(Vec<AgentFinding>, Vec<String>)> {
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let before = index_scopes(&evidence.before)?;
    let after = index_scopes(&evidence.after)?;
    for ((module, profile), scope) in after {
        if !module_selected(module, config) {
            continue;
        }
        let previous = before.get(&(module, profile)).copied();
        let mut missing = Vec::new();
        let mut prior_violations = BTreeSet::new();
        let mut next_violations = Vec::new();
        if let Some(jvm) = scope
            .jvm
            .as_ref()
            .filter(|_| config.enables(SpringRuleFamily::Jvm))
        {
            if let Some(prior) = previous.and_then(|scope| scope.jvm.as_ref()) {
                prior_violations.extend(
                    prior
                        .violations(jvm, &mut Vec::new())?
                        .iter()
                        .map(Violation::key),
                );
                let comparable_chains = prior.has_complete_chains() && jvm.has_complete_chains();
                next_violations.extend(jvm.violations(prior, &mut missing)?.into_iter().filter(
                    |item| {
                        comparable_chains
                            || !matches!(
                                item.rule,
                                "spring-route-security-chain-gap"
                                    | "spring-route-auth-policy-regression"
                                    | "spring-session-route-with-csrf-disabled"
                            )
                    },
                ));
                if jvm.routes.is_some() && !comparable_chains {
                    warnings.push(format!("module {module}, profile {profile}: security chain inventory is incomplete"));
                }
            } else {
                warnings.push(format!(
                    "module {module}, profile {profile}: no baseline JVM facts"
                ));
            }
        }
        if let Some(ecosystem) = &scope.ecosystem {
            if let Some(prior) = previous.and_then(|scope| scope.ecosystem.as_ref()) {
                prior_violations.extend(
                    prior
                        .violations(ecosystem, config, &mut Vec::new())
                        .iter()
                        .map(Violation::key),
                );
                next_violations.extend(ecosystem.violations(prior, config, &mut missing));
                next_violations.extend(ecosystem.regressions(prior, config, &mut missing)?);
            } else {
                warnings.push(format!(
                    "module {module}, profile {profile}: no baseline ecosystem facts"
                ));
            }
        }
        if !missing.is_empty() {
            warnings.push(format!(
                "module {module}, profile {profile}: no baseline facts for {}",
                missing.join(", "),
            ));
        }
        let mut emitted = BTreeSet::new();
        for violation in next_violations {
            if prior_violations.contains(&violation.key()) || !emitted.insert(violation.key()) {
                continue;
            }
            let Some(origin) = violation.site.at.origin() else {
                continue;
            };
            if violation.site.id.is_empty() || !module_path(&origin.path, module) {
                continue;
            }
            let related: Vec<_> = violation
                .related
                .into_iter()
                .filter_map(Span::origin)
                .map(|location| (location, Side::New))
                .chain(
                    violation
                        .site
                        .related
                        .iter()
                        .filter_map(Span::origin)
                        .map(|location| (location, violation.side)),
                )
                .collect();
            if !changed.contains(origin.path.as_str())
                && !related
                    .iter()
                    .any(|(location, _)| changed.contains(location.path.as_str()))
            {
                continue;
            }
            let mut item = finding(
                violation.rule,
                violation.category,
                violation.message,
                (&origin, violation.side),
                None,
                (module, profile),
            );
            for (location, side) in related {
                add_related(&mut item, &location, side);
            }
            add_provenance(&mut item, evidence, module, profile);
            findings.push(item);
        }
    }
    for artifact in evidence
        .sarif
        .iter()
        .filter(|_| config.enables(SpringRuleFamily::Sarif))
    {
        if !module_selected(&artifact.module, config) {
            continue;
        }
        let source = serde_json::to_string(&artifact.document)?;
        let report = match crate::analyzers::sarif::parse_sarif_document(&source, None) {
            Ok(report) => report,
            Err(_) => {
                warnings.push(format!(
                    "module {}, profile {}: invalid SARIF evidence",
                    artifact.module, artifact.profile
                ));
                continue;
            }
        };
        for mut item in report {
            let path = &item.location.path;
            if relative(path)
                && changed.contains(path.as_str())
                && module_path(path, &artifact.module)
            {
                add_provenance(&mut item, evidence, &artifact.module, &artifact.profile);
                findings.push(item);
            }
        }
    }
    warnings.sort();
    warnings.dedup();
    Ok((findings, warnings))
}

fn index_scopes(scopes: &[Scope]) -> Result<BTreeMap<(&str, &str), &Scope>> {
    let mut indexed = BTreeMap::new();
    for scope in scopes {
        anyhow::ensure!(
            (scope.module == "." || relative(&scope.module)) && !scope.profile.is_empty(),
            "invalid Spring evidence scope"
        );
        anyhow::ensure!(
            indexed
                .insert((scope.module.as_str(), scope.profile.as_str()), scope)
                .is_none(),
            "duplicate Spring evidence scope"
        );
    }
    Ok(indexed)
}

fn module_selected(module: &str, config: &SpringReviewConfig) -> bool {
    config.modules.is_empty() || config.modules.iter().any(|entry| entry == module)
}

fn module_path(path: &str, module: &str) -> bool {
    module == "." || in_module(path, module)
}

fn relative(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\\', ':', '\0', '\n', '\r'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && Path::new(path)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

fn add_provenance(item: &mut AgentFinding, evidence: &Bundle, module: &str, profile: &str) {
    item.meta.get_or_insert_with(Default::default).extend([
        (
            "springEvidenceProducer".into(),
            evidence.producer.as_str().into(),
        ),
        ("springEvidenceHead".into(), evidence.head.as_str().into()),
        ("module".into(), module.into()),
        ("profile".into(), profile.into()),
    ]);
}
