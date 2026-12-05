use serde::Deserialize;

use crate::analyzers::artifact_policy::Rule;

use super::{CONFIG, TOOL, every};

pub(super) const HIBERNATE_READ_ONLY: Rule = rule(
    "java-hibernate-read-only-entity-mutation-lost",
    "Hibernate ignores a required mutation to a read-only entity",
    "persistence.data-integrity",
    "https://docs.hibernate.org/orm/6.6/javadocs/org/hibernate/Session.html#setReadOnly(java.lang.Object,boolean)",
);
pub(super) const R2DBC_CONNECTION: Rule = rule(
    "java-r2dbc-write-escapes-reactive-transaction",
    "R2DBC write uses a connection outside its reactive transaction",
    "persistence.transaction-boundaries",
    "https://docs.spring.io/spring-framework/reference/data-access/r2dbc.html",
);
pub(super) const JOOQ_OUTER_CONTEXT: Rule = rule(
    "java-jooq-scoped-write-uses-outer-connection",
    "jOOQ transaction callback writes outside its scoped connection",
    "persistence.transaction-boundaries",
    "https://www.jooq.org/doc/latest/manual/sql-execution/transaction-management/",
);
pub(super) const EXPOSED_QUERY: Rule = rule(
    "kotlin-exposed-query-evaluated-after-transaction",
    "Exposed query is evaluated after its transaction returns",
    "persistence.transaction-boundaries",
    "https://www.jetbrains.com/help/exposed/transactions.html",
);
pub(super) const GO_SINGLE_CONNECTION: Rule = rule(
    "go-sql-transaction-starves-same-pool",
    "SQL transaction holds the only connection needed by its follow-up",
    "resource.lifecycle",
    "https://go.dev/doc/database/manage-connections",
);
pub(super) const SQLX_SINGLE_CONNECTION: Rule = rule(
    "rust-sqlx-active-stream-starves-same-pool",
    "SQLx row stream holds the only connection needed by its follow-up",
    "resource.lifecycle",
    "https://docs.rs/sqlx/latest/sqlx/struct.Pool.html",
);
pub(super) const DIESEL_CONFLICT: Rule = rule(
    "rust-diesel-optimistic-write-conflict-reported-as-success",
    "Diesel optimistic update reports success after matching no row",
    "persistence.data-integrity",
    "https://docs.rs/diesel/latest/diesel/result/trait.OptionalExtension.html",
);

const fn rule(
    id: &'static str,
    title: &'static str,
    subcategory: &'static str,
    reference: &'static str,
) -> Rule {
    Rule {
        id,
        title,
        subcategory,
        reference,
        category: "correctness",
        tool: TOOL,
        enabled_by: CONFIG,
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum Database {
    HibernateReadOnly {
        same_managed_entity: Option<bool>,
        simple_mapped_property: Option<bool>,
        effectively_read_only_at_mutation: Option<bool>,
        required_write_relies_on_dirty_check: Option<bool>,
    },
    R2dbcConnection {
        transaction_active_in_publisher: Option<bool>,
        raw_connection_is_separate: Option<bool>,
        required_write_uses_raw_connection: Option<bool>,
    },
    JooqOuterContext {
        callback_transaction_active: Option<bool>,
        outer_and_scoped_connections_differ: Option<bool>,
        required_write_uses_outer_context: Option<bool>,
    },
    ExposedQuery {
        same_lazy_query: Option<bool>,
        evaluated_after_original_transaction_ends: Option<bool>,
        compatible_transaction_active_at_evaluation: Option<bool>,
    },
    GoTransactionPool {
        same_pool: Option<bool>,
        max_connections: Option<u32>,
        transaction_holds_lease_until_followup_finishes: Option<bool>,
        read_query_requires_another_lease: Option<bool>,
    },
    SqlxStreamPool {
        same_pool: Option<bool>,
        max_connections: Option<u32>,
        stream_holds_lease_until_followup_finishes: Option<bool>,
        followup_requires_another_lease: Option<bool>,
    },
    DieselOptimisticWrite {
        optimistic_write_required: Option<bool>,
        update_returns_no_matching_row: Option<bool>,
        optional_maps_no_row_to_none: Option<bool>,
        none_is_reported_as_success: Option<bool>,
    },
}

impl Database {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::HibernateReadOnly { .. } => &HIBERNATE_READ_ONLY,
            Self::R2dbcConnection { .. } => &R2DBC_CONNECTION,
            Self::JooqOuterContext { .. } => &JOOQ_OUTER_CONTEXT,
            Self::ExposedQuery { .. } => &EXPOSED_QUERY,
            Self::GoTransactionPool { .. } => &GO_SINGLE_CONNECTION,
            Self::SqlxStreamPool { .. } => &SQLX_SINGLE_CONNECTION,
            Self::DieselOptimisticWrite { .. } => &DIESEL_CONFLICT,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::HibernateReadOnly {
                same_managed_entity,
                simple_mapped_property,
                effectively_read_only_at_mutation,
                required_write_relies_on_dirty_check,
            } => every([
                *same_managed_entity,
                *simple_mapped_property,
                *effectively_read_only_at_mutation,
                *required_write_relies_on_dirty_check,
            ]),
            Self::R2dbcConnection {
                transaction_active_in_publisher,
                raw_connection_is_separate,
                required_write_uses_raw_connection,
            } => every([
                *transaction_active_in_publisher,
                *raw_connection_is_separate,
                *required_write_uses_raw_connection,
            ]),
            Self::JooqOuterContext {
                callback_transaction_active,
                outer_and_scoped_connections_differ,
                required_write_uses_outer_context,
            } => every([
                *callback_transaction_active,
                *outer_and_scoped_connections_differ,
                *required_write_uses_outer_context,
            ]),
            Self::ExposedQuery {
                same_lazy_query,
                evaluated_after_original_transaction_ends,
                compatible_transaction_active_at_evaluation,
            } => every([
                *same_lazy_query,
                *evaluated_after_original_transaction_ends,
                compatible_transaction_active_at_evaluation.map(|active| !active),
            ]),
            Self::GoTransactionPool {
                same_pool,
                max_connections,
                transaction_holds_lease_until_followup_finishes,
                read_query_requires_another_lease,
            } => every([
                *same_pool,
                max_connections.map(|limit| limit == 1),
                *transaction_holds_lease_until_followup_finishes,
                *read_query_requires_another_lease,
            ]),
            Self::SqlxStreamPool {
                same_pool,
                max_connections,
                stream_holds_lease_until_followup_finishes,
                followup_requires_another_lease,
            } => every([
                *same_pool,
                max_connections.map(|limit| limit == 1),
                *stream_holds_lease_until_followup_finishes,
                *followup_requires_another_lease,
            ]),
            Self::DieselOptimisticWrite {
                optimistic_write_required,
                update_returns_no_matching_row,
                optional_maps_no_row_to_none,
                none_is_reported_as_success,
            } => every([
                *optimistic_write_required,
                *update_returns_no_matching_row,
                *optional_maps_no_row_to_none,
                *none_is_reported_as_success,
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::HibernateReadOnly { .. } => {
                "Hibernate skips dirty checking for this read-only managed entity. Set it writable before mutating the mapped property or persist the required change explicitly."
            }
            Self::R2dbcConnection { .. } => {
                "The raw connection is separate from the publisher's active transaction. Execute the required write on its bound connection so rollback also rolls back this write."
            }
            Self::JooqOuterContext { .. } => {
                "The outer DSLContext uses a different connection from the transaction callback. Use the scoped configuration's DSLContext for the required write."
            }
            Self::ExposedQuery { .. } => {
                "This lazy query executes after its transaction ends. Materialize the required data in the original transaction or use a compatible active transaction for evaluation."
            }
            Self::GoTransactionPool { .. } => {
                "The transaction retains the only connection in this pool while waiting for the read to acquire another one. Use the transaction for the query or provide independent capacity."
            }
            Self::SqlxStreamPool { .. } => {
                "The active row stream retains the only connection in this pool while the follow-up needs another one. Finish or release the stream before querying the pool."
            }
            Self::DieselOptimisticWrite { .. } => {
                "The conditional update matches no row, and optional() maps that outcome to None. Return a conflict or retry the write and verify success before acknowledging it."
            }
        }
    }
}
