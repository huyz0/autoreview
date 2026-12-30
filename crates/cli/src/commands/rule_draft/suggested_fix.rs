//! The reported file after the fix that was suggested for the finding, to test
//! a drafted rule on before there is a commit with a fix.

use std::path::Path;
use std::process::Command;

use anyhow::{ensure, Context};
use autoreview_core::execution::reviewer_patch::rebuild_edit;
use autoreview_core::execution::workspace::elsewhere;
use autoreview_core::text_edits::unchanged_lines;
use autoreview_langsupport::Language;
use autoreview_schema::{Finding, FixCheckKind, FixLabel, FixVerification, Location, LocationRange, Side};

use super::super::revision::checkout_snapshot;
use super::{overlaps, source_at};

pub(super) struct SuggestedFix {
    checkout: tempfile::TempDir,
    /// For each of its lines, the one before the fix. Read from both ends, as
    /// it isn't clear which of two equal lines went.
    unchanged: [Vec<Option<u32>>; 2],
    /// The fixed file.
    pub(super) source: String,
}

impl SuggestedFix {
    /// The error says why the finding has no fix that can be used.
    pub(super) fn build(repo: &Path, commit: &str, finding: &Finding, language: Language) -> anyhow::Result<Self> {
        let patch = finding.suggestion.as_ref().and_then(|suggestion| suggestion.patch.as_deref()).context("the finding has no suggested patch")?;
        let verification = FixVerification::of(finding);
        ensure!(verification.as_ref().is_none_or(|fix| fix.label != FixLabel::Rejected), "the suggested fix failed a check");
        let was_applied = verification.is_some_and(|fix| fix.passed(FixCheckKind::Applies));
        Self::from_patch(repo, commit, finding, language, patch, was_applied)
    }

    /// For a patch that isn't known to apply, unless `was_applied`.
    pub(super) fn from_patch(repo: &Path, commit: &str, finding: &Finding, language: Language, patch: &str, was_applied: bool) -> anyhow::Result<Self> {
        ensure!(finding.location.side == Side::New, "the finding is about the code before the change, and a suggested fix is for the code after it");
        let checkout = checkout_snapshot(repo, commit)?;
        let path = &finding.location.path;
        let before = source_at(checkout.path(), path, language)?;
        // A model gets line numbers wrong, and Git then edits another place.
        let patch = if was_applied {
            patch.to_owned()
        } else {
            rebuild_edit(checkout.path(), path, patch).map_err(|why| anyhow::anyhow!("the suggested fix can't be used: {why}"))?
        };
        let scratch = tempfile::tempdir()?;
        let patch_file = scratch.path().join("fix.patch");
        std::fs::write(&patch_file, patch)?;
        let applied = elsewhere(Command::new("git")).current_dir(checkout.path()).args(["-c", "core.autocrlf=false", "apply"]).arg(&patch_file).output()?;
        ensure!(applied.status.success(), "the suggested fix doesn't apply: {}", String::from_utf8_lossy(&applied.stderr).trim());
        let source = source_at(checkout.path(), path, language).context("the suggested fix breaks the file")?;
        ensure!(source != before, "the suggested fix doesn't change {path}");
        Ok(Self { checkout, unchanged: [unchanged_lines(&before, &source), unchanged_from_the_end(&before, &source)], source })
    }

    pub(super) fn checkout(&self) -> &Path {
        self.checkout.path()
    }

    /// The first line in the fixed file where a rule still reports the problem,
    /// given its matches `before` and `after` the fix. Another place with the
    /// same problem that the fix didn't touch is fine.
    pub(super) fn remaining(&self, reported: &Location, before: &[LocationRange], after: &[LocationRange]) -> Option<u32> {
        let last = |range: &LocationRange| range.end_line.unwrap_or(range.start_line);
        // The lines before the fix, if it changed none of them.
        let earlier = |unchanged: &[Option<u32>], hit: &LocationRange| {
            let lines = unchanged.get(hit.start_line.checked_sub(1)? as usize..last(hit) as usize)?;
            let start = (*lines.first()?)?;
            lines.iter().zip(start..).all(|(line, expected)| *line == Some(expected)).then(|| (start, start + last(hit) - hit.start_line))
        };
        let is_elsewhere = |hit: &LocationRange| {
            self.unchanged.iter().filter_map(|unchanged| earlier(unchanged, hit)).any(|lines| before.iter().any(|old| (old.start_line, last(old)) == lines && !overlaps(*old, reported.range)))
        };
        after.iter().find(|hit| !is_elsewhere(hit)).map(|hit| hit.start_line)
    }
}

/// The fix that was suggested for `finding`, if it can be used.
pub(super) fn fix_of(repo: &Path, commit: &str, finding: &Finding, language: Language) -> anyhow::Result<SuggestedFix> {
    SuggestedFix::build(repo, commit, finding, language)
}

fn unchanged_from_the_end(before: &str, after: &str) -> Vec<Option<u32>> {
    let reversed = |text: &str| text.lines().rev().map(|line| format!("{line}\n")).collect::<String>();
    let count = before.lines().count() as u32;
    let mut lines = unchanged_lines(&reversed(before), &reversed(after));
    lines.reverse();
    lines.into_iter().map(|line| line.map(|line| count + 1 - line)).collect()
}
