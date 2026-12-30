//! A document on its way into the prompt.

use crate::triage::signals::DiffFacts;

use super::MAX_ITEM_CHARS;

/// The order of the documents that are for all of the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank {
    /// Holds the main conventions of the project.
    Main,
    Other,
    /// May not concern the change at all.
    Last,
}

/// A project document that applies to the change, before it is fitted into the
/// prompt.
#[derive(Debug, Clone)]
pub(super) struct Doc {
    pub(super) label: String,
    pub(super) body: String,
    /// The changed files it is about, by their position in the diff.
    pub(super) covers: Vec<usize>,
    /// Written for a part of the code.
    pub(super) scoped: bool,
    pub(super) rank: Rank,
    /// The change did not write any of it. Text that the change may have
    /// written must not take the place of such a document.
    pub(super) before_change: bool,
    /// How many folders deep the part of the code is.
    pub(super) depth: usize,
    pub(super) limit: usize,
}

impl Doc {
    pub(super) fn general(label: impl Into<String>, body: String, facts: &DiffFacts) -> Self {
        Self {
            label: label.into(),
            body,
            covers: (0..facts.files.len()).collect(),
            scoped: false,
            rank: Rank::Other,
            before_change: true,
            depth: 0,
            limit: MAX_ITEM_CHARS,
        }
    }
}
