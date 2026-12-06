use serde::Deserialize;

use super::{completion_boundary, concurrency_boundary, operation};
use crate::analyzers::artifact_policy::Rule;

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum BoundaryFact {
    Operation(operation::Operation),
    ConcurrencyBoundary(concurrency_boundary::ConcurrencyBoundary),
    CompletionBoundary(completion_boundary::CompletionBoundary),
}

impl BoundaryFact {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::Operation(fact) => fact.rule(),
            Self::ConcurrencyBoundary(fact) => fact.rule(),
            Self::CompletionBoundary(fact) => fact.rule(),
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::Operation(fact) => fact.verdict(),
            Self::ConcurrencyBoundary(fact) => fact.verdict(),
            Self::CompletionBoundary(fact) => fact.verdict(),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::Operation(fact) => fact.message(),
            Self::ConcurrencyBoundary(fact) => fact.message(),
            Self::CompletionBoundary(fact) => fact.message(),
        }
    }
}
