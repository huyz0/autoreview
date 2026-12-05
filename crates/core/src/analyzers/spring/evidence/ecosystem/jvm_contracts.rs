use std::collections::BTreeSet;

use anyhow::Result;
use serde::Deserialize;

use super::{index, Site, Violation};
use crate::analyzers::artifact_policy::Rule as EvidenceRule;

pub(in crate::analyzers) const REACTOR_REPLAY: EvidenceRule = EvidenceRule {
    id: "spring-reactor-retry-replays-external-write",
    category: "correctness",
    subcategory: "persistence.data-integrity",
    tool: "autoreview-spring",
    title: "Reactor retry can replay a non-idempotent external write",
    reference: "https://projectreactor.io/docs/core/release/reference/coreFeatures/error-handling.html#_retrying",
    enabled_by: "spring.evidenceFile",
};

pub(in crate::analyzers) const GRADLE_ORIGIN: EvidenceRule = EvidenceRule {
    id: "gradle-internal-dependency-origin-regression",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-spring",
    title: "Internal Gradle dependency resolves from an unapproved origin",
    reference: "https://docs.gradle.org/current/userguide/filtering_repository_content.html",
    enabled_by: "spring.evidenceFile",
};

pub(in crate::analyzers) const ARCHIVE_BUDGET: EvidenceRule = EvidenceRule {
    id: "jvm-archive-extraction-exceeds-aggregate-budget",
    category: "security",
    subcategory: "resource-limits.decompression",
    tool: "autoreview-spring",
    title: "Archive extraction accepts more than its declared aggregate budget",
    reference: "https://commons.apache.org/proper/commons-compress/examples.html#Statistics",
    enabled_by: "spring.evidenceFile",
};

pub(in crate::analyzers) const JDBC_BATCH_SENTINEL: EvidenceRule = EvidenceRule {
    id: "jvm-jdbc-batch-success-sentinel-treated-as-failure",
    category: "correctness",
    subcategory: "persistence.data-integrity",
    tool: "autoreview-spring",
    title: "JDBC batch success without a row count is treated as execution failure",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/java/sql/Statement.html#SUCCESS_NO_INFO",
    enabled_by: "spring.evidenceFile",
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RepositoryOrigin {
    site: Site,
    component: String,
    configuration: String,
    origin: String,
    approved_origins: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ArchiveBudget {
    site: Site,
    limit_bytes: u64,
    accepted_expanded_bytes: u64,
    within_per_entry_limits: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct JdbcBatch {
    site: Site,
    driver: String,
    driver_version: String,
    success_no_info_observed: bool,
    reports_execution_failure: bool,
    requires_exact_counts: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ReactiveRetry {
    site: Site,
    resubscribes_write: bool,
    may_retry_after_effect: bool,
    replay_safety: ReplaySafety,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum ReplaySafety {
    Idempotent,
    NonIdempotent,
    Unknown,
}

pub(super) fn origin_regressions<'a>(
    before: &[RepositoryOrigin],
    after: &'a [RepositoryOrigin],
) -> Result<Vec<Violation<'a>>> {
    let before = index(before.iter().map(|origin| (&origin.site, origin)))?;
    let after = index(after.iter().map(|origin| (&origin.site, origin)))?;
    Ok(after.values().filter_map(|(site, now)| {
        let (_, prior) = before.get(site.id.as_str())?;
        now.regresses(prior).then(|| site.violation(
            GRADLE_ORIGIN.id,
            GRADLE_ORIGIN.category,
            "This resolved internal component moved from an approved repository to a different origin outside its declared policy.",
        ))
    }).collect())
}
impl RepositoryOrigin {
    fn regresses(&self, prior: &Self) -> bool {
        !self.component.is_empty()
            && !self.configuration.is_empty()
            && !self.origin.is_empty()
            && !prior.origin.is_empty()
            && self.component == prior.component
            && self.configuration == prior.configuration
            && self.approved_origins == prior.approved_origins
            && self.origin != prior.origin
            && self.approved_origins.contains(&prior.origin)
            && !self.approved_origins.contains(&self.origin)
    }
}

impl ReactiveRetry {
    pub(super) fn violation(&self) -> Option<Violation<'_>> {
        (self.resubscribes_write
                && self.may_retry_after_effect
                && self.replay_safety == ReplaySafety::NonIdempotent).then(|| self.site.violation(
                    REACTOR_REPLAY.id,
                    REACTOR_REPLAY.category,
                    "The resolved retry can resubscribe after this non-idempotent external write has already taken effect.",
                ))
    }
}

impl ArchiveBudget {
    pub(super) fn violation(&self) -> Option<Violation<'_>> {
        (self.limit_bytes > 0
                && self.accepted_expanded_bytes > self.limit_bytes
                && self.within_per_entry_limits).then(|| self.site.violation(
                    ARCHIVE_BUDGET.id,
                    ARCHIVE_BUDGET.category,
                    "The extraction accepted more expanded bytes than its declared aggregate limit although each entry stayed within the per-entry limits.",
                ))
    }
}

impl JdbcBatch {
    pub(super) fn violation(&self) -> Option<Violation<'_>> {
        (!self.driver.trim().is_empty() && !self.driver_version.trim().is_empty()
                && self.success_no_info_observed && self.reports_execution_failure
                && !self.requires_exact_counts).then(|| self.site.violation(
                    JDBC_BATCH_SENTINEL.id,
                    JDBC_BATCH_SENTINEL.category,
                    "This application reports execution failure for an observed successful JDBC batch operation whose driver could not provide an exact row count.",
                ))
    }
}
