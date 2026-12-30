//! The rules that reviews suggested, as files in the repository. So they
//! outlive the reports in the cache of a machine. They have a folder of their
//! own that Git ignores, and nothing in it is used as a rule.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context};
use autoreview_core::rule_factory::{rule_store_directory, validate_rule_path_id};
use autoreview_schema::{Finding, PatchSafety, ReviewReport, ReviewTarget, RuleDraft};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::credentials::Credentials;
use super::super::history::find_finding_with_target;
use super::super::revision::{git_bytes, resolve_commit};
use super::model::visible;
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
    /// With the text that is in the file now, which the user may have edited,
    /// and always with the fix that the rule was tested on.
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
        shown(&self.dir)
    }
}

fn shown(dir: &Path) -> String {
    format!("{FOLDER}/{}", visible(&dir.file_name().unwrap_or_default().to_string_lossy()))
}

/// `None` if a part of the path is a link, which could lead anywhere.
fn folder(repo: &Path) -> Option<PathBuf> {
    let folder = repo.canonicalize().ok()?.join(FOLDER);
    (folder.canonicalize().ok()? == folder).then_some(folder)
}

fn read_file(path: &Path) -> anyhow::Result<String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let meta = path.symlink_metadata().with_context(|| format!("it has no {name}"))?;
    ensure!(meta.is_file() && meta.len() <= MAX_FILE_BYTES, "{name} is not a regular file of up to 1 MiB");
    std::fs::read_to_string(path).with_context(|| format!("{name} can't be read"))
}

fn read(dir: &Path) -> anyhow::Result<Suggestion> {
    ensure!(dir.symlink_metadata()?.is_dir(), "it is not a folder");
    validate_rule_path_id(&dir.file_name().unwrap_or_default().to_string_lossy())?;
    let record: Value = serde_json::from_str(&read_file(&dir.join(SUGGESTION))?)?;
    let yaml = read_file(&dir.join(RULE))?;
    // They are printed, and a pull request can bring any files.
    ensure!(is_plain(&yaml) && all_texts(&record, &is_plain), "it has characters that can't be seen");
    let record: Record = serde_json::from_value(record)?;
    validate_rule_path_id(&record.run_id)?;
    let draft = RuleDraft::of(&record.finding).context("it has no rule")?;
    let patch = record.finding.suggestion.as_ref().and_then(|suggestion| suggestion.patch.clone());
    let draft = RuleDraft { yaml, fix: draft.fix.or(patch), ..draft };
    Ok(Suggestion { dir: dir.into(), record, draft })
}

/// Whether `check` holds for every text in `value`, also for the keys.
fn all_texts(value: &Value, check: &dyn Fn(&str) -> bool) -> bool {
    match value {
        Value::String(text) => check(text),
        Value::Array(items) => items.iter().all(|item| all_texts(item, check)),
        Value::Object(fields) => fields.iter().all(|(key, item)| check(key) && all_texts(item, check)),
        _ => true,
    }
}

/// By the names of their folders, and what can't be read with the reason.
pub(crate) fn load_all(repo: &Path) -> (Vec<Suggestion>, Vec<String>) {
    let entries = folder(repo).and_then(|folder| std::fs::read_dir(folder).ok());
    let mut dirs: Vec<_> = entries.into_iter().flatten().flatten().map(|entry| entry.path()).collect();
    // Such as `.gitignore`, and what an interrupted review left.
    dirs.retain(|dir| !dir.file_name().unwrap_or_default().to_string_lossy().starts_with('.'));
    dirs.sort();
    let (mut suggestions, mut unreadable) = (Vec::new(), Vec::new());
    for dir in dirs {
        match read(&dir) {
            Ok(suggestion) => suggestions.push(suggestion),
            Err(why) => unreadable.push(format!("{} is not used: {}", shown(&dir), visible(&format!("{why:#}")))),
        }
    }
    (suggestions, unreadable)
}

/// The one for a finding.
pub(crate) fn load_for(repo: &Path, finding_id: &str) -> Option<Suggestion> {
    load_all(repo).0.into_iter().find(|saved| saved.finding_id() == finding_id)
}

/// A finding from the reports on this machine, or else from the suggestions in
/// the repository. A suggestion from another run than `run` doesn't count.
pub(in crate::commands) fn find_reported(repo: &Path, history: &Path, id: &str, run: Option<&str>) -> anyhow::Result<Option<(Finding, ReviewTarget, String)>> {
    let reported = find_finding_with_target(history, id, run);
    if let Ok(Some(_)) = reported {
        return reported;
    }
    match load_for(repo, id).filter(|saved| run.is_none_or(|run| run == saved.record.run_id)) {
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
    let (earlier, _) = load_all(repo);
    let mut count = 0;
    for (finding, draft) in suggested {
        let known = earlier.iter().find(|saved| saved.finding_id() == finding.id);
        match save(repo, report, finding, draft, known, credentials) {
            Ok(()) => count += 1,
            Err(why) => println!("  [note] a suggested rule is only in the report, as it could not be saved in {FOLDER}: {why:#}"),
        }
    }
    if count > 0 {
        println!("  suggested rules: {count} saved in {FOLDER}, not used until you add them");
    }
}

fn save(repo: &Path, report: &ReviewReport, finding: &Finding, draft: RuleDraft, known: Option<&Suggestion>, credentials: &Credentials) -> anyhow::Result<()> {
    if known.is_some_and(|saved| is_current(repo, saved)) {
        return Ok(());
    }
    let rule = draft.yaml.clone();
    let rule_id = draft.rule_id.clone();
    let record = serde_json::to_value(record(report, finding, draft))?;
    ensure!(all_texts(&record, &is_plain), "it has characters that can't be seen");
    ensure!(all_texts(&record, &|text| !credentials.shown_in_rule(&finding.location.path, text)), "it shows a credential");
    let record = serde_json::to_string_pretty(&record)?;

    let folder = rule_store_directory(repo, &["suggested"])?;
    if folder.join(".gitignore").symlink_metadata().is_err() {
        write(&folder, ".gitignore", "# Rules that reviews suggested. To commit them, empty this file and commit it too.\n*\n")?;
    }
    if let Some(saved) = known {
        return write(&saved.dir, SUGGESTION, &record);
    }
    ensure!(is_free(repo, &rule_id, &finding.id), "another suggestion has its name");
    // Never half of it.
    let new = tempfile::tempdir_in(&folder)?;
    write(new.path(), RULE, &rule)?;
    write(new.path(), SUGGESTION, &record)?;
    set_mode(new.path(), 0o755)?;
    std::fs::rename(new.path(), folder.join(&rule_id))?;
    Ok(())
}

/// Whether the files are to stay as they are: the user can have edited them,
/// or a team shares them. If not, the commit in them is gone from here.
fn is_current(repo: &Path, saved: &Suggestion) -> bool {
    let commits = saved.record.target.commits.as_ref();
    let is_there = commits.is_some_and(|commits| resolve_commit(repo, &commits.head).is_ok());
    let file = saved.dir.join(SUGGESTION);
    is_there || git_bytes(repo, &["ls-files", "-z", "--", &file.to_string_lossy()]).is_ok_and(|tracked| !tracked.is_empty())
}

/// Only what it takes to show the rule and to test it again. The rest can hold
/// paths of this machine, or what a build printed.
fn record(report: &ReviewReport, finding: &Finding, draft: RuleDraft) -> Record {
    let mut finding = Finding { related_locations: None, tags: None, meta: None, ..finding.clone() };
    for text in [&mut finding.title, &mut finding.message, &mut finding.location.snippet] {
        *text = visible(text);
    }
    // With a fix of its own, the rule wasn't tested on this one.
    finding.suggestion = finding.suggestion.filter(|_| draft.fix.is_none()).map(|suggestion| autoreview_schema::Suggestion {
        description: visible(&suggestion.description),
        safety: PatchSafety::NeedsReview,
        ..suggestion
    });
    draft.attach(&mut finding);
    Record { run_id: report.run_id.clone(), target: ReviewTarget { repo_root: ".".into(), ..report.target.clone() }, finding }
}

/// Never through a link, and never half of it.
fn write(dir: &Path, name: &str, text: &str) -> anyhow::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(text.as_bytes())?;
    set_mode(file.path(), 0o644)?;
    file.persist(dir.join(name)).map_err(|err| err.error)?;
    Ok(())
}

/// Files for a moment are only for their owner.
#[cfg_attr(not(unix), allow(unused_variables))]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    Ok(())
}
