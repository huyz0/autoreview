use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use autoreview_schema::{Side, SpringReviewConfig, SpringRuleFamily};
use serde::Deserialize;

use super::{comparable, Site, Violation};
mod jvm_contracts;
use jvm_contracts::{ArchiveBudget, JdbcBatch, ReactiveRetry, RepositoryOrigin};
pub(in crate::analyzers) use jvm_contracts::{
    ARCHIVE_BUDGET, GRADLE_ORIGIN, JDBC_BATCH_SENTINEL, REACTOR_REPLAY,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Ecosystem {
    build: Option<Build>,
    repository_origins: Option<Vec<RepositoryOrigin>>,
    archive_budgets: Option<Vec<ArchiveBudget>>,
    reactive: Option<Vec<ReactiveSite>>,
    reactive_retries: Option<Vec<ReactiveRetry>>,
    clients: Option<Vec<Client>>,
    queries: Option<Vec<Query>>,
    jdbc_batches: Option<Vec<JdbcBatch>>,
    migrations: Option<Vec<Migration>>,
    kafka: Option<Vec<KafkaListener>>,
    batch: Option<Vec<BatchStep>>,
    openapi: Option<Vec<Operation>>,
    graphql: Option<Vec<GraphqlField>>,
    modulith: Option<Vec<ModuleDependency>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Build {
    site: Site,
    boot_line: String,
    cloud_train: String,
    supported_boot_lines: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReactiveSite {
    site: Site,
    blocking: bool,
    scheduler: Scheduler,
    subscription_owner: Option<SubscriptionOwner>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Scheduler {
    NonBlocking,
    BlockingAllowed,
    Unknown,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum SubscriptionOwner {
    Returned,
    ManagedLifecycle,
    Detached,
    Unknown,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Client {
    site: Site,
    policy_key: String,
    effective_deadline_ms: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Query {
    site: Site,
    named_parameters: Option<BTreeSet<String>>,
    bound_parameters: Option<BTreeSet<String>>,
    paginated: bool,
    fetches_collection: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Migration {
    site: Site,
    released: bool,
    checksum: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KafkaListener {
    site: Site,
    ack_mode: AckMode,
    uses_explicit_ack: bool,
    required_write_committed_before_ack: Option<bool>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum AckMode {
    Manual,
    ManualImmediate,
    ContainerManaged,
    Unknown,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BatchStep {
    site: Site,
    must_resume: bool,
    tracks_restart_state: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Operation {
    site: Site,
    required_requests: BTreeSet<String>,
    known_responses: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GraphqlField {
    site: Site,
    explicit_resolver_required: bool,
    resolver_bound: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ModuleDependency {
    site: Site,
    crosses_module: bool,
    allowed: bool,
}

impl Ecosystem {
    pub(super) fn violations(
        &self,
        prior: &Self,
        config: &SpringReviewConfig,
        missing: &mut Vec<&'static str>,
    ) -> Vec<Violation<'_>> {
        let mut result = Vec::new();
        if let Some(build) = covered(
            &self.build,
            &prior.build,
            SpringRuleFamily::Dependencies,
            config,
            "ecosystem.build",
            missing,
        )
        .filter(|build| !build.cloud_train.is_empty())
        {
            if !build.supported_boot_lines.is_empty()
                && !build.supported_boot_lines.contains(&build.boot_line)
            {
                result.push(build.site.violation("spring-cloud-boot-train-mismatch", "correctness",
                    "The resolved Spring Boot version is outside the supported Boot lines for this Spring Cloud train."));
            }
        }
        for item in covered(
            &self.reactive,
            &prior.reactive,
            SpringRuleFamily::Reactive,
            config,
            "ecosystem.reactive",
            missing,
        )
        .into_iter()
        .flatten()
        {
            if item.blocking && item.scheduler == Scheduler::NonBlocking {
                result.push(item.site.violation(
                    "spring-blocking-on-reactive-thread",
                    "performance",
                    "The resolved blocking operation runs on a nonblocking scheduler.",
                ));
            }
            if item.subscription_owner == Some(SubscriptionOwner::Detached) {
                result.push(item.site.violation(
                    "spring-detached-publisher",
                    "correctness",
                    "The subscription escapes the resolved request or managed lifecycle.",
                ));
            }
        }
        result.extend(
            covered(
                &self.reactive_retries,
                &prior.reactive_retries,
                SpringRuleFamily::Reactive,
                config,
                "ecosystem.reactiveRetries",
                missing,
            )
            .into_iter()
            .flatten()
            .filter_map(ReactiveRetry::violation),
        );
        result.extend(
            covered(
                &self.archive_budgets,
                &prior.archive_budgets,
                SpringRuleFamily::Contracts,
                config,
                "ecosystem.archiveBudgets",
                missing,
            )
            .into_iter()
            .flatten()
            .filter_map(ArchiveBudget::violation),
        );
        result.extend(
            covered(
                &self.jdbc_batches,
                &prior.jdbc_batches,
                SpringRuleFamily::Persistence,
                config,
                "ecosystem.jdbcBatches",
                missing,
            )
            .into_iter()
            .flatten()
            .filter_map(JdbcBatch::violation),
        );
        for client in covered(
            &self.clients,
            &prior.clients,
            SpringRuleFamily::Reactive,
            config,
            "ecosystem.clients",
            missing,
        )
        .into_iter()
        .flatten()
        {
            if config
                .client_deadlines
                .get(&client.policy_key)
                .is_some_and(|limit| {
                    client.effective_deadline_ms < limit.min_ms
                        || client.effective_deadline_ms > limit.max_ms
                })
            {
                result.push(client.site.violation(
                    "spring-client-timeout-mismatch",
                    "correctness",
                    "The resolved client deadline falls outside the declared bounds.",
                ));
            }
        }
        for query in covered(
            &self.queries,
            &prior.queries,
            SpringRuleFamily::Persistence,
            config,
            "ecosystem.queries",
            missing,
        )
        .into_iter()
        .flatten()
        {
            if query
                .named_parameters
                .as_ref()
                .zip(query.bound_parameters.as_ref())
                .is_some_and(|(declared, bound)| declared != bound)
            {
                result.push(query.site.violation("spring-jpa-query-parameter-mismatch", "correctness",
                    "Named parameters in the resolved JPA query differ from the repository bindings."));
            }
            if query.paginated && query.fetches_collection {
                result.push(query.site.violation("spring-jpa-paginated-collection-fetch", "performance",
                    "The resolved paginated query fetches a collection. Check how this provider applies the page limit."));
            }
        }
        for listener in covered(
            &self.kafka,
            &prior.kafka,
            SpringRuleFamily::Messaging,
            config,
            "ecosystem.kafka",
            missing,
        )
        .into_iter()
        .flatten()
        {
            if listener.uses_explicit_ack && listener.ack_mode == AckMode::ContainerManaged {
                result.push(listener.site.violation("spring-kafka-manual-ack-mode-mismatch", "correctness",
                    "This listener explicitly acknowledges records while its resolved container manages acknowledgments."));
            }
            if listener.uses_explicit_ack
                && listener.required_write_committed_before_ack == Some(false)
            {
                result.push(listener.site.violation(
                    "spring-kafka-ack-before-required-write",
                    "correctness",
                    "This listener can acknowledge a record before its required write commits.",
                ));
            }
        }
        for step in covered(
            &self.batch,
            &prior.batch,
            SpringRuleFamily::Messaging,
            config,
            "ecosystem.batch",
            missing,
        )
        .into_iter()
        .flatten()
        {
            if step.must_resume && !step.tracks_restart_state {
                result.push(step.site.violation("spring-batch-restart-state-missing", "correctness",
                    "The step is required to resume, but the resolved job configuration saves no restart state."));
            }
        }
        for field in covered(
            &self.graphql,
            &prior.graphql,
            SpringRuleFamily::Contracts,
            config,
            "ecosystem.graphql",
            missing,
        )
        .into_iter()
        .flatten()
        {
            if field.explicit_resolver_required && !field.resolver_bound {
                result.push(field.site.violation("spring-graphql-unmapped-field", "correctness",
                    "This GraphQL field requires an explicit resolver and has none in the resolved schema mapping."));
            }
        }
        for dependency in covered(
            &self.modulith,
            &prior.modulith,
            SpringRuleFamily::Architecture,
            config,
            "ecosystem.modulith",
            missing,
        )
        .into_iter()
        .flatten()
        {
            if dependency.crosses_module && !dependency.allowed {
                result.push(dependency.site.violation("spring-modulith-internal-dependency", "design",
                    "This dependency crosses a module boundary outside its declared API or allowed dependencies."));
            }
        }
        result
    }

    pub(super) fn regressions<'a>(
        &'a self,
        before: &'a Self,
        config: &SpringReviewConfig,
        missing: &mut Vec<&'static str>,
    ) -> Result<Vec<Violation<'a>>> {
        let mut result = Vec::new();
        let origins = covered(
            &self.repository_origins,
            &before.repository_origins,
            SpringRuleFamily::Dependencies,
            config,
            "ecosystem.repositoryOrigins",
            missing,
        );
        if let Some((base, head)) = before.repository_origins.as_ref().zip(origins) {
            result.extend(jvm_contracts::origin_regressions(base, head)?);
        }
        if let (true, Some(base), Some(head)) = (
            config.enables(SpringRuleFamily::Persistence),
            &before.migrations,
            &self.migrations,
        ) {
            let head = index(head.iter().map(|migration| (&migration.site, migration)))?;
            for (site, prior) in
                index(base.iter().map(|migration| (&migration.site, migration)))?.values()
            {
                if !prior.released {
                    continue;
                }
                match head.get(site.id.as_str()) {
                    Some((site, now)) if prior.checksum != now.checksum => {
                        result.push(site.violation(
                            "spring-db-migration-immutable",
                            "correctness",
                            "A released database migration changed checksum.",
                        ))
                    }
                    Some(_) => {}
                    None => {
                        let mut issue = site.violation(
                            "spring-db-migration-immutable",
                            "correctness",
                            "A released database migration was removed.",
                        );
                        issue.side = Side::Old;
                        result.push(issue);
                    }
                }
            }
        }
        if let (true, Some(base), Some(head)) = (
            config.enables(SpringRuleFamily::Contracts),
            &before.openapi,
            &self.openapi,
        ) {
            let head = index(head.iter().map(|operation| (&operation.site, operation)))?;
            for (site, prior) in
                index(base.iter().map(|operation| (&operation.site, operation)))?.values()
            {
                match head.get(site.id.as_str()) {
                    Some((site, now)) if !now.required_requests.is_subset(&prior.required_requests)
                        || !prior.known_responses.is_subset(&now.known_responses) => result.push(
                            site.violation("spring-openapi-breaking-contract", "correctness",
                                "An existing operation adds required request inputs or removes a previously declared response.")),
                    Some(_) => {}
                    None => {
                        let mut issue = site.violation("spring-openapi-breaking-contract", "correctness", "A previously declared operation was removed.");
                        issue.side = Side::Old;
                        result.push(issue);
                    }
                }
            }
        }
        Ok(result)
    }
}

fn covered<'a, T>(
    current: &'a Option<T>,
    prior: &Option<T>,
    family: SpringRuleFamily,
    config: &SpringReviewConfig,
    label: &'static str,
    missing: &mut Vec<&'static str>,
) -> Option<&'a T> {
    if !config.enables(family) {
        return None;
    }
    comparable(current, prior, label, missing)
}

fn index<'a, T>(
    items: impl Iterator<Item = (&'a Site, &'a T)>,
) -> Result<BTreeMap<&'a str, (&'a Site, &'a T)>> {
    let mut result = BTreeMap::new();
    for (site, value) in items {
        anyhow::ensure!(
            result.insert(site.id.as_str(), (site, value)).is_none(),
            "duplicate Spring evidence ID"
        );
    }
    Ok(result)
}
