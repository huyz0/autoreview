use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use autoreview_schema::{Side, SpringReviewConfig, SpringRuleFamily};
use serde::Deserialize;

use super::{Site, Violation};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Ecosystem {
    build: Option<Build>,
    reactive: Vec<ReactiveSite>,
    clients: Vec<Client>,
    queries: Vec<Query>,
    migrations: Option<Vec<Migration>>,
    kafka: Vec<KafkaListener>,
    batch: Vec<BatchStep>,
    openapi: Option<Vec<Operation>>,
    graphql: Vec<GraphqlField>,
    modulith: Vec<ModuleDependency>,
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
    pub(super) fn violations(&self, config: &SpringReviewConfig) -> Vec<Violation<'_>> {
        let mut result = Vec::new();
        if let Some(build) = self.build.as_ref().filter(|build| {
            config.enables(SpringRuleFamily::Dependencies) && !build.cloud_train.is_empty()
        }) {
            if !build.supported_boot_lines.is_empty()
                && !build.supported_boot_lines.contains(&build.boot_line)
            {
                result.push(build.site.violation("spring-cloud-boot-train-mismatch", "correctness",
                    "The resolved Spring Boot version is outside the supported Boot lines for this Spring Cloud train."));
            }
        }
        for item in selected(&self.reactive, SpringRuleFamily::Reactive, config) {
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
        for client in selected(&self.clients, SpringRuleFamily::Reactive, config) {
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
        for query in selected(&self.queries, SpringRuleFamily::Persistence, config) {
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
        for listener in selected(&self.kafka, SpringRuleFamily::Messaging, config) {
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
        for step in selected(&self.batch, SpringRuleFamily::Messaging, config) {
            if step.must_resume && !step.tracks_restart_state {
                result.push(step.site.violation("spring-batch-restart-state-missing", "correctness",
                    "The step is required to resume, but the resolved job configuration saves no restart state."));
            }
        }
        for field in selected(&self.graphql, SpringRuleFamily::Contracts, config) {
            if field.explicit_resolver_required && !field.resolver_bound {
                result.push(field.site.violation("spring-graphql-unmapped-field", "correctness",
                    "This GraphQL field requires an explicit resolver and has none in the resolved schema mapping."));
            }
        }
        for dependency in selected(&self.modulith, SpringRuleFamily::Architecture, config) {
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
    ) -> Result<Vec<Violation<'a>>> {
        let mut result = Vec::new();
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

fn selected<'a, T>(
    items: &'a [T],
    family: SpringRuleFamily,
    config: &SpringReviewConfig,
) -> &'a [T] {
    if config.enables(family) {
        items
    } else {
        &[]
    }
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
