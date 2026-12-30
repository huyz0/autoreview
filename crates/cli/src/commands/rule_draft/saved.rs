//! The rules that reviews suggested, as files in the repository. So they
//! outlive the reports in the cache of a machine. They have a folder of their
//! own that Git ignores, and nothing in it is used as a rule.

use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context};
use autoreview_core::rule_factory::{rule_store_directory, validate_rule_path_id};
use autoreview_schema::{Finding, ReviewReport, ReviewTarget, RuleDraft, FIX_META_KEY, RULE_DRAFT_META_KEY};
use serde::{Deserialize, Serialize};

use super::super::credentials::Credentials;
use super::super::history::find_finding_with_target;
use super::super::revision::resolve_commit;
use super::suggest::is_plain;

/// In the repository, with one folder for each rule.
pub(crate) const FOLDER: &str = ".autoreview/rules/suggested";
const RULE: &str = "rule.yaml";
const SUGGESTION: &str = "suggestion.json";
const MAX_FILE_BYTES: u64 = 1 << 20;

/// What a review knew about the rule, so that it can be tested again.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    run_id: String,
    target: ReviewTarget,
    /// With the rule and its fix in `meta`.
    finding: Finding,
}

pub(crate) struct Suggestion {
    dir: PathBuf,
    record: Record,
    /// With the text that is in the file now. The user may have edited it.
    pub(crate) draft: RuleDraft,
}

impl Suggestion {
    pub(crate) fn finding_id(&self) -> &str {
        &self.record.finding.id
    }

    /// Whether the rule isn't the one that the review saved.
    pub(crate) fn is_edited(&self) -> bool {
        RuleDraft::of(&self.record.finding).is_none_or(|saved| saved.yaml != self.draft.yaml)
    }

    /// Its folder, from the root of the repository.
    pub(crate) fn folder(&self) -> String {
        format!("{FOLDER}/{}", self.dir.file_name().unwrap_or_default().to_string_lossy())
    }
}

/// `None` if a part of the path is a link, which could lead anywhere.
fn folder(repo: &Path) -> Option<PathBuf> {
    let folder = repo.canonicalize().ok()?.join(FOLDER);
    (folder.canonicalize().ok()? == folder).then_some(folder)
}

fn read_file(path: &Path) -> anyhow::Result<String> {
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_file() && meta.len() <= MAX_FILE_BYTES, "{} is not a regular file of up to 1 MiB", path.display());
    Ok(std::fs::read_to_string(path)?)
}

fn read(dir: &Path) -> anyhow::Result<Suggestion> {
    ensure!(dir.symlink_metadata()?.is_dir(), "{} is not a folder", dir.display());
    let record: Record = serde_json::from_str(&read_file(&dir.join(SUGGESTION))?)?;
    let draft = RuleDraft::of(&record.finding).context("the suggestion has no rule")?;
    let draft = RuleDraft { yaml: read_file(&dir.join(RULE))?, ..draft };
    // It is printed, and a team can share these files.
    let finding = &record.finding;
    let texts = [&draft.rule_id, &draft.yaml, &finding.id, &finding.title, &finding.message, &finding.location.path, &record.run_id];
    ensure!(texts.into_iter().chain(&draft.fix).all(|text| is_plain(text)), "the suggestion has characters that can't be seen");
    validate_rule_path_id(&record.run_id)?;
    validate_rule_path_id(&dir.file_name().unwrap_or_default().to_string_lossy())?;
    Ok(Suggestion { dir: dir.into(), record, draft })
}

/// All that can be read, by the names of their folders.
pub(crate) fn load(repo: &Path) -> Vec<Suggestion> {
    let Some(entries) = folder(repo).and_then(|folder| std::fs::read_dir(folder).ok()) else { return Vec::new() };
    let mut dirs: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
    dirs.sort();
    dirs.iter().filter_map(|dir| read(dir).ok()).collect()
}

/// A finding from the reports on this machine, or else from the suggestions in
/// the repository.
pub(in crate::commands) fn find_reported(repo: &Path, history: &Path, id: &str, run: Option<&str>) -> anyhow::Result<Option<(Finding, ReviewTarget, String)>> {
    let reported = find_finding_with_target(history, id, run);
    if let Ok(Some(_)) = reported {
        return reported;
    }
    match load(repo).into_iter().find(|saved| saved.finding_id() == id) {
        Some(Suggestion { record, .. }) => Ok(Some((record.finding, record.target, record.run_id))),
        None => reported,
    }
}

/// Whether a new rule for `finding_id` can be saved as `rule_id`.
pub(super) fn is_free(repo: &Path, rule_id: &str, finding_id: &str) -> bool {
    let dir = repo.join(FOLDER).join(rule_id);
    dir.symlink_metadata().is_err() || read(&dir).is_ok_and(|saved| saved.finding_id() == finding_id)
}

/// Saves the rules that `report` suggests, and says so.
pub(in crate::commands) fn save_suggested(repo: &Path, report: &ReviewReport, credentials: &Credentials) {
    let suggested: Vec<_> = report.findings.iter().filter_map(|finding| Some((finding, RuleDraft::of(finding)?))).collect();
    if suggested.is_empty() {
        return;
    }
    let earlier = load(repo);
    let mut count = 0;
    for (finding, draft) in suggested {
        match save(repo, report, finding, &draft, &earlier, credentials) {
            Ok(()) => count += 1,
            Err(why) => println!("  [note] a suggested rule is only in the report, as it could not be saved in {FOLDER}: {why:#}"),
        }
    }
    if count > 0 {
        println!("  suggested rules: {count} saved in {FOLDER}, not used until you add them");
    }
}

fn save(repo: &Path, report: &ReviewReport, finding: &Finding, draft: &RuleDraft, earlier: &[Suggestion], credentials: &Credentials) -> anyhow::Result<()> {
    let known = earlier.iter().find(|saved| saved.finding_id() == finding.id);
    if let Some(saved) = known {
        // The file can be the user's by now, and in a commit.
        let commits = saved.record.target.commits.as_ref();
        if commits.is_some_and(|commits| resolve_commit(repo, &commits.head).is_ok()) {
            return Ok(());
        }
    }
    let record = record(report, finding);
    let patch = record.finding.suggestion.iter().flat_map(|suggestion| [Some(&suggestion.description), suggestion.patch.as_ref()]).flatten();
    let texts = [&finding.title, &finding.message, &finding.location.snippet].into_iter().chain(patch);
    ensure!(!texts.into_iter().any(|text| credentials.shown_in_rule(&finding.location.path, text)), "the finding shows a credential");

    let is_new = repo.join(FOLDER).symlink_metadata().is_err();
    let folder = rule_store_directory(repo, &["suggested"])?;
    if is_new {
        let ignore = "# Rules that reviews suggested. To commit them, empty this file and commit it too.\n*\n";
        write(&folder, ".gitignore", ignore)?;
    }
    let suggestion = serde_json::to_string_pretty(&record)?;
    if let Some(saved) = known {
        return write(&saved.dir, SUGGESTION, &suggestion);
    }
    ensure!(is_free(repo, &draft.rule_id, &finding.id), "another suggestion has its name");
    let dir = rule_store_directory(repo, &["suggested", &draft.rule_id])?;
    write(&dir, RULE, &draft.yaml)?;
    write(&dir, SUGGESTION, &suggestion)
}

/// Without what only matters on this machine or in the report.
fn record(report: &ReviewReport, finding: &Finding) -> Record {
    let mut finding = finding.clone();
    if let Some(meta) = &mut finding.meta {
        meta.retain(|key, _| [RULE_DRAFT_META_KEY, FIX_META_KEY].contains(&key.as_str()));
    }
    Record { run_id: report.run_id.clone(), target: ReviewTarget { repo_root: ".".into(), ..report.target.clone() }, finding }
}

/// Never through a link, and never half of it.
fn write(dir: &Path, name: &str, text: &str) -> anyhow::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(text.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file().set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    file.persist(dir.join(name)).map_err(|err| match err.error.kind() {
        ErrorKind::IsADirectory => anyhow::anyhow!("{name} is a folder"),
        _ => err.error.into(),
    })?;
    Ok(())
}
