//! The reported file after the fix that was suggested for the finding, to test
//! a drafted rule on before there is a commit with a fix.

use std::path::Path;

use anyhow::{bail, ensure, Context};
use autoreview_core::execution::reviewer_patch::rebuild_edit;
use autoreview_langsupport::Language;
use autoreview_schema::{Finding, FixCheckKind, FixLabel, FixVerification, Location, LocationRange, Side};

use super::super::apply::{apply_patch_to_repo, ApplyOutcome};
use super::super::diff_lines::ChangedLines;
use super::super::revision::checkout_snapshot;
use super::{overlaps, source_at};

pub(super) struct SuggestedFix {
    checkout: tempfile::TempDir,
    edits: ChangedLines,
    /// The fixed file.
    pub(super) source: String,
}

impl SuggestedFix {
    /// The error says why the finding has no fix that can be used.
    pub(super) fn build(repo: &Path, commit: &str, finding: &Finding, language: Language) -> anyhow::Result<Self> {
        ensure!(finding.location.side == Side::New, "the finding is about the code before the change, and a suggested fix is for the code after it");
        let patch = finding.suggestion.as_ref().and_then(|suggestion| suggestion.patch.as_deref()).context("the finding has no suggested patch")?;
        let verification = FixVerification::of(finding);
        ensure!(verification.as_ref().is_none_or(|fix| fix.label != FixLabel::Rejected), "the suggested fix failed a check");
        let checkout = checkout_snapshot(repo, commit)?;
        let path = &finding.location.path;
        let before = source_at(checkout.path(), path, language)?;
        // A model gets line numbers wrong, and Git then edits another place.
        let patch = if verification.is_some_and(|fix| fix.passed(FixCheckKind::Applies)) {
            patch.to_owned()
        } else {
            rebuild_edit(checkout.path(), path, patch).map_err(|why| anyhow::anyhow!("the suggested fix can't be used: {why}"))?
        };
        match apply_patch_to_repo(checkout.path(), &patch)? {
            ApplyOutcome::Applied { .. } => {}
            ApplyOutcome::FailedCheck { stderr } | ApplyOutcome::ApplyFailedAfterCheckPassed { stderr } => bail!("the suggested fix doesn't apply: {stderr}"),
            ApplyOutcome::RejectedAfterParseFailure { path } => bail!("the suggested fix breaks the syntax of {path}"),
        }
        let source = source_at(checkout.path(), path, language)?;
        ensure!(source != before, "the suggested fix doesn't change {path}");
        let edits = ChangedLines::uncommitted(checkout.path())?;
        Ok(Self { checkout, edits, source })
    }

    pub(super) fn checkout(&self) -> &Path {
        self.checkout.path()
    }

    /// The first line in the fixed file where a rule still reports the problem,
    /// given its matches `before` and `after` the fix. Another place with the
    /// same problem that the fix didn't touch is fine.
    pub(super) fn remaining(&self, reported: &Location, before: &[LocationRange], after: &[LocationRange]) -> Option<u32> {
        let path = &reported.path;
        let is_elsewhere = |hit: &LocationRange| {
            let end = hit.end_line.unwrap_or(hit.start_line);
            if self.edits.touches_new(path, hit.start_line, end) {
                return false;
            }
            let (Some(start_line), Some(end)) = (self.edits.baseline_line(path, hit.start_line), self.edits.baseline_line(path, end)) else {
                return false;
            };
            let old = LocationRange { start_line, end_line: Some(end), ..Default::default() };
            !overlaps(old, reported.range) && before.iter().any(|hit| hit.start_line == start_line)
        };
        after.iter().find(|hit| !is_elsewhere(hit)).map(|hit| hit.start_line)
    }
}
