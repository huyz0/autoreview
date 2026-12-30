//! The rules that reviews suggested, as files in the repository. So they
//! outlive the reports in the cache of a machine. They have a folder of their
//! own that Git ignores, and nothing in it is used as a rule.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context};
use autoreview_core::rule_factory::{rule_store_directory, validate_rule_path_id};
use autoreview_schema::{Finding, PatchSafety, ReviewReport, ReviewTarget, RuleDraft};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::credentials::Credentials;
use super::super::history::find_finding_with_target;
use super::super::revision::{git_bytes, merge_base, resolve_commit};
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
        RuleDraft::of(&self.record.finding).is_none_or(|saved| !is_same_rule(&saved, &self.draft))
    }

    /// Whether it is what `reported` shows, or what the user made of that.
    fn is_from(&self, reported: &RuleDraft) -> bool {
        reported.source == Some(self.folder())
            || is_same_rule(reported, &self.draft)
            || RuleDraft::of(&self.record.finding).is_some_and(|saved| is_same_rule(reported, &saved))
    }

    /// Its folder, from the root of the repository.
    pub(crate) fn folder(&self) -> String {
        shown(&self.dir)
    }
}

/// Whether they differ in comments or line endings at most.
fn is_same_rule(a: &RuleDraft, b: &RuleDraft) -> bool {
    let parsed = |draft: &RuleDraft| serde_yaml::from_str::<serde_yaml::Value>(&draft.yaml).ok();
    a.yaml == b.yaml || parsed(a).is_some_and(|rule| Some(rule) == parsed(b))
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
    ensure!(is_plain(&yaml) && all_texts(&record, "", &is_harmless), "it has characters that can't be seen, or line breaks where none belong");
    let record: Record = serde_json::from_value(record)?;
    validate_rule_path_id(&record.run_id)?;
    let draft = RuleDraft::of(&record.finding).context("it has no rule")?;
    let patch = record.finding.suggestion.as_ref().and_then(|suggestion| suggestion.patch.clone());
    let draft = RuleDraft { yaml, fix: draft.fix.or(patch), source: Some(shown(dir)), ..draft };
    Ok(Suggestion { dir: dir.into(), record, draft })
}

/// Whether `check` holds for every text in `value`, given the key of its field
/// and the text. A key counts as a text without one.
fn all_texts(value: &Value, key: &str, check: &dyn Fn(&str, &str) -> bool) -> bool {
    match value {
        Value::String(text) => check(key, text),
        Value::Array(items) => items.iter().all(|item| all_texts(item, key, check)),
        Value::Object(fields) => fields.iter().all(|(key, item)| check("", key) && all_texts(item, key, check)),
        _ => true,
    }
}

/// Whether a text can be printed. A line break where none belongs could pass
/// for something that autoreview says.
fn is_harmless(key: &str, text: &str) -> bool {
    let has_lines = matches!(key, "message" | "snippet" | "description" | "patch" | "fix" | "yaml");
    is_plain(text) && (has_lines || !text.contains('\n'))
}

fn dirs_in(repo: &Path) -> Vec<PathBuf> {
    let entries = folder(repo).and_then(|folder| std::fs::read_dir(folder).ok());
    let mut dirs: Vec<_> = entries.into_iter().flatten().flatten().map(|entry| entry.path()).collect();
    // Such as `.gitignore`, and what an interrupted review left.
    dirs.retain(|dir| !dir.file_name().unwrap_or_default().to_string_lossy().starts_with('.'));
    dirs.sort();
    dirs
}

/// By the names of their folders, and what can't be read with the reason.
fn load_all(repo: &Path) -> (Vec<Suggestion>, Vec<String>) {
    let (mut suggestions, mut unreadable) = (Vec::new(), Vec::new());
    for dir in dirs_in(repo) {
        match read(&dir) {
            Ok(suggestion) => suggestions.push(suggestion),
            Err(why) => unreadable.push(format!("{} is not used: {}", shown(&dir), visible(&format!("{why:#}")))),
        }
    }
    (suggestions, unreadable)
}

/// The same, without the ones that the change from `base` to `head` brings.
/// The author of a change doesn't choose what its review suggests.
pub(crate) fn load_unchanged(repo: &Path, base: &str, head: &str) -> (Vec<Suggestion>, Vec<String>) {
    let (mut suggestions, mut unused) = load_all(repo);
    if suggestions.is_empty() {
        return (suggestions, unused);
    }
    let changed = changed_names(repo, base, head);
    suggestions.retain(|saved| {
        let name = saved.dir.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        let why = match &changed {
            Ok(changed) if !changed.contains(&name) => return true,
            Ok(_) => "the reviewed change brings or edits it".into(),
            Err(why) => format!("it is not known whether the reviewed change edits it: {why:#}"),
        };
        unused.push(format!("{} is not used: {why}", saved.folder()));
        false
    });
    (suggestions, unused)
}

/// The names of the folders that a change touches, in lower case, as some file
/// systems don't tell them apart.
fn changed_names(repo: &Path, base: &str, head: &str) -> anyhow::Result<BTreeSet<String>> {
    let start = merge_base(repo, base, head)?;
    let paths = git_bytes(repo, &["diff", "--relative", "--name-only", "--no-renames", "--no-ext-diff", "-z", &start, head, "--", &format!(":(icase){FOLDER}")])?;
    let depth = FOLDER.split('/').count();
    Ok(String::from_utf8_lossy(&paths).split('\0').filter_map(|path| path.split('/').nth(depth)).map(str::to_lowercase).collect())
}

/// The one for a finding, for which the report has the rule `reported`. An
/// error if there is one that can't be used, as the user may have edited it, or
/// if it is another rule than the one that the user read in the report.
pub(crate) fn load_for(repo: &Path, finding_id: &str, reported: Option<&RuleDraft>) -> anyhow::Result<Option<Suggestion>> {
    let (suggestions, _) = load_all(repo);
    let mut found: Vec<_> = suggestions.into_iter().filter(|saved| saved.finding_id() == finding_id).collect();
    let folders: Vec<_> = found.iter().map(|saved| saved.folder()).collect();
    ensure!(found.len() < 2, "more than one folder has a rule for this finding, delete all but one: {}", folders.join(", "));
    if let (Some(saved), Some(reported)) = (found.first(), reported) {
        let folder = saved.folder();
        ensure!(saved.is_from(reported), "{folder} has another rule for this finding than the report. Delete that folder, or use its rule with --proposal {folder}/{RULE}");
    }
    if found.is_empty() {
        for dir in dirs_in(repo) {
            let is_for_it = || read_file(&dir.join(SUGGESTION)).is_ok_and(|record| record.contains(finding_id));
            if let (Err(why), true) = (read(&dir), is_for_it()) {
                anyhow::bail!("{} can't be used: {}", shown(&dir), visible(&format!("{why:#}")));
            }
        }
    }
    Ok(found.pop())
}

/// A finding from the reports on this machine, or else from the suggestions in
/// the repository. A later review that tested a suggestion again has another
/// `run` than the one in the file, so that is no reason to refuse it.
pub(in crate::commands) fn find_reported(repo: &Path, history: &Path, id: &str, run: Option<&str>) -> anyhow::Result<Option<(Finding, ReviewTarget, String)>> {
    if let Some(run) = run {
        validate_rule_path_id(run)?;
    }
    let reported = find_finding_with_target(history, id, run);
    let is_known = run.is_some() && reported.is_ok();
    if is_known || matches!(reported, Ok(Some(_))) {
        return reported;
    }
    let Some(Suggestion { mut record, draft, dir }) = load_for(repo, id, None)? else {
        return reported.with_context(|| format!("the report of the run {} can't be read, and no rule in {FOLDER} is for this finding", run.unwrap_or_default()));
    };
    if let Some(run) = run.filter(|run| *run != record.run_id) {
        println!("There is no report of the run {run} here. This is the suggestion in {}, from the run {}.", shown(&dir), record.run_id);
    }
    draft.attach(&mut record.finding);
    Ok(Some((record.finding, record.target, record.run_id)))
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
    if let Some(saved) = known {
        ensure!(is_same_rule(&saved.draft, &draft), "{} has another rule for this finding", saved.folder());
        if is_current(repo, saved) {
            return Ok(());
        }
    }
    let rule = draft.yaml.clone();
    let rule_id = draft.rule_id.clone();
    let record = serde_json::to_value(record(report, finding, draft))?;
    ensure!(all_texts(&record, "", &is_harmless), "it has characters that can't be seen");
    ensure!(all_texts(&record, "", &|_, text| !credentials.shown_in_rule(&finding.location.path, text)), "it shows a credential");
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
    let file = format!("{}/{SUGGESTION}", saved.folder());
    is_there || git_bytes(repo, &["ls-files", "-z", "--", &file]).is_ok_and(|tracked| !tracked.is_empty())
}

/// Only what it takes to show the rule and to test it again. The rest can hold
/// paths of this machine, or what a build printed.
fn record(report: &ReviewReport, finding: &Finding, draft: RuleDraft) -> Record {
    let draft = RuleDraft { source: None, ..draft };
    let mut finding = Finding { related_locations: None, tags: None, meta: None, ..finding.clone() };
    for text in [&mut finding.title, &mut finding.message, &mut finding.location.snippet] {
        *text = visible(text);
    }
    finding.title = finding.title.replace('\n', " ");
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
