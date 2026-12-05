use serde::Deserialize;

use super::{CONFIG, TOOL, every};
use crate::analyzers::artifact_policy::Rule;

pub(super) const PGJDBC_CURSOR: Rule = Rule {
    id: "java-pgjdbc-incompatible-settings-disable-required-cursor",
    title: "pgJDBC buffers rows outside the required cursor bound",
    category: "correctness",
    subcategory: "performance.memory",
    reference: "https://jdbc.postgresql.org/documentation/query/#getting-results-based-on-a-cursor",
    tool: TOOL,
    enabled_by: CONFIG,
};

pub(super) const STOPPED_TESTCONTAINER: Rule = Rule {
    id: "java-spring-cached-context-retains-stopped-testcontainer-endpoint",
    title: "Cached Spring test context retains a stopped container endpoint",
    category: "correctness",
    subcategory: "testing.lifecycle",
    reference: "https://docs.spring.io/spring-framework/reference/testing/testcontext-framework/ctx-management/dynamic-property-sources.html",
    tool: TOOL,
    enabled_by: CONFIG,
};

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum JvmRuntime {
    PgjdbcCursor {
        same_query_and_driver_profile: Option<bool>,
        cursor_required_by_read_contract: Option<bool>,
        effective_cursor_settings_incompatible: Option<bool>,
        configured_fetch_size: Option<u64>,
        max_initial_buffered_rows: Option<u64>,
        observed_initial_buffered_rows: Option<u64>,
    },
    StoppedTestcontainer {
        same_cached_context_used_by_later_test: Option<bool>,
        earlier_junit_managed_container_stopped: Option<bool>,
        cached_endpoint_belongs_to_stopped_container: Option<bool>,
        required_connection_to_cached_endpoint_fails: Option<bool>,
        current_container_endpoint_works: Option<bool>,
    },
}

impl JvmRuntime {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::PgjdbcCursor { .. } => &PGJDBC_CURSOR,
            Self::StoppedTestcontainer { .. } => &STOPPED_TESTCONTAINER,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::PgjdbcCursor {
                same_query_and_driver_profile,
                cursor_required_by_read_contract,
                effective_cursor_settings_incompatible,
                configured_fetch_size,
                max_initial_buffered_rows,
                observed_initial_buffered_rows,
            } => every([
                *same_query_and_driver_profile,
                *cursor_required_by_read_contract,
                *effective_cursor_settings_incompatible,
                configured_fetch_size.map(|size| size > 0),
                observed_initial_buffered_rows
                    .zip(*max_initial_buffered_rows)
                    .map(|(observed, budget)| observed > budget),
            ]),
            Self::StoppedTestcontainer {
                same_cached_context_used_by_later_test,
                earlier_junit_managed_container_stopped,
                cached_endpoint_belongs_to_stopped_container,
                required_connection_to_cached_endpoint_fails,
                current_container_endpoint_works,
            } => every([
                *same_cached_context_used_by_later_test,
                *earlier_junit_managed_container_stopped,
                *cached_endpoint_belongs_to_stopped_container,
                *required_connection_to_cached_endpoint_fails,
                *current_container_endpoint_works,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::PgjdbcCursor { .. } => {
                "The effective pgJDBC settings disable the required cursor and the first fetch buffers more rows than the read allows. Configure a compatible transaction and result-set mode for the same query."
            }
            Self::StoppedTestcontainer { .. } => {
                "The later test uses a cached Spring context whose required connection still points to the stopped container. Share the container for the context lifetime or refresh the context before the endpoint changes."
            }
        }
    }
}
