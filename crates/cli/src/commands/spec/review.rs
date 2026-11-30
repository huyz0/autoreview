use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use anyhow::Context;
use autoreview_schema::{ArchitectureConfig, ArchitectureFile};
use serde::Serialize;

use super::super::revision::resolve_commit;
use super::evidence::{self, EvidenceReport, BINDINGS};

const SPEC: &str = ".autoreview/spec.md";
const PLAN: &str = ".autoreview/plan.md";
const POLICY: &str = ".autoreview/architecture.yaml";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Issue {
    code: &'static str,
    path: &'static str,
    line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
    message: String,
}

#[derive(Serialize)]
struct Report<'a> {
    base: Option<&'a str>,
    passed: bool,
    issues: Vec<Issue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<EvidenceReport<'a>>,
}

#[derive(Clone, Copy)]
struct Item<'a> {
    line: usize,
    text: &'a str,
}

#[derive(Default)]
struct Sections<'a> {
    title: bool,
    criteria: Vec<Item<'a>>,
    removed: Vec<Item<'a>>,
    tasks: Vec<Item<'a>>,
    dependencies: Vec<Item<'a>>,
}

pub(crate) fn has_only_declared_removals(spec: &str) -> bool {
    let spec = sections(spec);
    spec.title
        && spec.criteria.is_empty()
        && !spec.removed.is_empty()
        && spec
            .removed
            .iter()
            .all(|item| criterion(item.text).is_some())
}

pub fn run_spec_review(
    repo: &Path,
    base: Option<&str>,
    head: Option<&str>,
    ci_results: Option<&Path>,
    json: bool,
) -> anyhow::Result<()> {
    let spec = std::fs::read_to_string(repo.join(SPEC)).with_context(|| format!("read {SPEC}"))?;
    let plan = std::fs::read_to_string(repo.join(PLAN)).with_context(|| format!("read {PLAN}"))?;
    let spec = sections(&spec);
    let plan = sections(&plan);
    let base = base
        .map(|reference| resolve_commit(repo, reference))
        .transpose()?;
    let baseline = base
        .as_deref()
        .map(|commit| committed_file(repo, commit, SPEC))
        .transpose()?
        .flatten();
    let architecture = if plan.dependencies.is_empty() {
        None
    } else {
        load_policy(repo, base.as_deref())?
    };

    let mut issues = Vec::new();
    if !spec.title {
        issue(
            &mut issues,
            "missing-title",
            SPEC,
            1,
            "Give the spec a top-level Markdown title.",
        );
    }
    let criteria = collect_criteria(&spec.criteria, "criterion", &mut issues);
    let removed = collect_criteria(&spec.removed, "removal", &mut issues);
    if spec.criteria.is_empty() && removed.is_empty() {
        issue(
            &mut issues,
            "missing-criteria",
            SPEC,
            1,
            "Add acceptance criteria or declare removals.",
        );
    }
    for (id, item) in &removed {
        if criteria.contains_key(id) {
            issue(
                &mut issues,
                "active-and-removed",
                SPEC,
                item.line,
                format!("[{id}] is also active."),
            );
        }
    }
    if let Some(commit) = base.as_deref() {
        compare_baseline(
            &sections(baseline.as_deref().unwrap_or_default()),
            commit,
            &criteria,
            &removed,
            &mut issues,
        );
    } else if let Some(item) = removed.values().next() {
        issue(
            &mut issues,
            "missing-baseline",
            SPEC,
            item.line,
            "Pass --base to verify declared removals.",
        );
    }
    check_tasks(&plan.tasks, &criteria, &mut issues);
    check_dependencies(&plan.dependencies, architecture.as_ref(), &mut issues);

    let bindings = evidence::load_bindings(repo)?;
    let use_evidence = bindings.is_some() || head.is_some() || ci_results.is_some();
    let bindings = bindings.unwrap_or_default();
    for binding in &bindings {
        if !criteria.contains_key(binding.criterion.as_str()) {
            issue(
                &mut issues,
                "unknown-evidence-criterion",
                BINDINGS,
                1,
                format!(
                    "[{}] does not name an active criterion in {SPEC}.",
                    binding.criterion
                ),
            );
        }
    }
    let evidence = use_evidence
        .then(|| {
            evidence::evaluate(
                repo,
                base.as_deref(),
                head.unwrap_or("HEAD"),
                ci_results,
                criteria.values().filter_map(|item| criterion(item.text)),
                &bindings,
            )
        })
        .transpose()?;

    let report = Report {
        base: base.as_deref(),
        passed: issues.is_empty() && evidence.as_ref().is_none_or(EvidenceReport::passed),
        issues,
        evidence,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        if report.passed {
            println!("Spec and plan review passed.");
        }
        for issue in &report.issues {
            let revision = issue
                .revision
                .as_deref()
                .map_or(String::new(), |commit| format!(" ({commit})"));
            println!(
                "{}:{}{revision} [{}] {}",
                issue.path, issue.line, issue.code, issue.message
            );
        }
        if let Some(evidence) = &report.evidence {
            evidence.print();
        }
    }
    anyhow::ensure!(
        report.issues.is_empty(),
        "spec and plan review found {} issue(s)",
        report.issues.len()
    );
    anyhow::ensure!(
        report.passed,
        "spec evidence did not satisfy every acceptance criterion"
    );
    Ok(())
}

fn load_policy(repo: &Path, base: Option<&str>) -> anyhow::Result<Option<ArchitectureConfig>> {
    if let Some(commit) = base {
        if let Some(contents) = committed_file(repo, commit, POLICY)? {
            let file: ArchitectureFile = serde_yaml::from_str(&contents)
                .with_context(|| format!("read {POLICY} at {commit}"))?;
            return Ok(Some(file.architecture));
        }
    }
    autoreview_core::load_architecture_config(&repo.join(POLICY))
        .with_context(|| format!("read {POLICY}"))
}

fn committed_file(repo: &Path, commit: &str, path: &str) -> anyhow::Result<Option<String>> {
    let entry = git(repo, &["ls-tree", "--full-tree", commit, "--", path])?;
    if entry.is_empty() {
        return Ok(None);
    }
    anyhow::ensure!(
        entry.starts_with("100644 blob ") || entry.starts_with("100755 blob "),
        "{path} at {commit} must be a regular file"
    );
    git(repo, &["show", &format!("{commit}:{path}")]).map(Some)
}

fn git(repo: &Path, args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("git").args(args).current_dir(repo).output()?;
    anyhow::ensure!(
        output.status.success(),
        "git {} failed: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn sections(markdown: &str) -> Sections<'_> {
    let mut sections = Sections::default();
    let mut current = "";
    let mut fence: Option<(char, usize)> = None;
    let mut comment = false;
    for (index, raw) in markdown.lines().enumerate() {
        if comment {
            comment = !raw.contains("-->");
            continue;
        }
        let line = raw.trim_start_matches(' ');
        if raw.len() - line.len() > 3 || line.starts_with('\t') {
            continue;
        }
        let line = line.trim_end();
        if fence.is_none() && line.starts_with("<!--") {
            comment = !line.contains("-->");
            continue;
        }
        if let Some(marker) = line
            .chars()
            .next()
            .filter(|marker| matches!(marker, '`' | '~'))
        {
            let count = line.chars().take_while(|ch| *ch == marker).count();
            if let Some((opener, width)) = fence {
                if opener == marker && count >= width && line[count..].trim().is_empty() {
                    fence = None;
                }
                continue;
            } else if count >= 3 {
                fence = Some((marker, count));
                continue;
            }
        }
        if fence.is_some() {
            continue;
        }
        if let Some(heading) = line.strip_prefix("## ") {
            current = heading.trim_end_matches('#').trim_end();
        } else if let Some(title) = line.strip_prefix("# ") {
            sections.title |= !title.trim_matches('#').trim().is_empty();
            current = "";
        } else if line.starts_with("###") {
            current = "";
        } else if let Some(text) = bullet(line) {
            let target = if current.eq_ignore_ascii_case("Acceptance Criteria") {
                &mut sections.criteria
            } else if current.eq_ignore_ascii_case("Removed Criteria") {
                &mut sections.removed
            } else if current.eq_ignore_ascii_case("Tasks") {
                &mut sections.tasks
            } else if current.eq_ignore_ascii_case("Dependencies") {
                &mut sections.dependencies
            } else {
                continue;
            };
            target.push(Item {
                line: index + 1,
                text,
            });
        }
    }
    sections
}

fn bullet(line: &str) -> Option<&str> {
    let text = line
        .strip_prefix("- ")
        .or_else(|| line.strip_prefix("* "))?;
    Some(
        ["[ ] ", "[x] ", "[X] "]
            .into_iter()
            .find_map(|prefix| text.strip_prefix(prefix))
            .unwrap_or(text)
            .trim(),
    )
}

fn criterion(text: &str) -> Option<(&str, &str)> {
    let (id, description) = text.strip_prefix('[')?.split_once(']')?;
    let digits = id.strip_prefix("AC-")?;
    let description = description.trim();
    (!digits.is_empty()
        && !digits.starts_with('0')
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && !description.is_empty())
    .then_some((id, description))
}

fn collect_criteria<'a>(
    items: &[Item<'a>],
    kind: &str,
    issues: &mut Vec<Issue>,
) -> BTreeMap<&'a str, Item<'a>> {
    let mut by_id = BTreeMap::new();
    for item in items {
        let Some((id, _)) = criterion(item.text) else {
            issue(
                issues,
                "invalid-criterion",
                SPEC,
                item.line,
                format!(
                    "Start each {kind} with an ID such as [AC-1], followed by its description."
                ),
            );
            continue;
        };
        match by_id.entry(id) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(*item);
            }
            std::collections::btree_map::Entry::Occupied(entry) => issue(
                issues,
                "duplicate-criterion",
                SPEC,
                item.line,
                format!("[{id}] already appears at line {}.", entry.get().line),
            ),
        }
    }
    by_id
}

fn compare_baseline(
    base: &Sections<'_>,
    commit: &str,
    criteria: &BTreeMap<&str, Item<'_>>,
    removed: &BTreeMap<&str, Item<'_>>,
    issues: &mut Vec<Issue>,
) {
    let mut base_ids = BTreeSet::new();
    let retired: BTreeSet<_> = base
        .removed
        .iter()
        .filter_map(|item| criterion(item.text).map(|(id, _)| id))
        .collect();
    let mut remaining_descriptions = BTreeMap::<&str, usize>::new();
    for (_, description) in criteria.values().filter_map(|item| criterion(item.text)) {
        *remaining_descriptions.entry(description).or_default() += 1;
    }
    for item in &base.criteria {
        if let Some((id, description)) = criterion(item.text) {
            if let Some(count) = remaining_descriptions.get_mut(description) {
                *count = count.saturating_sub(1);
            }
            if !base_ids.insert(id) {
                baseline_issue(
                    issues,
                    "duplicate-baseline-criterion",
                    item,
                    commit,
                    format!("Baseline repeats [{id}]."),
                );
            } else if !criteria.contains_key(id) && !removed.contains_key(id) {
                baseline_issue(
                    issues,
                    "dropped-criterion",
                    item,
                    commit,
                    format!(
                        "[{id}] disappeared. Preserve it or declare a removal and explain why."
                    ),
                );
            }
        }
    }
    for item in base
        .criteria
        .iter()
        .filter(|item| criterion(item.text).is_none())
    {
        if let Some(count) = remaining_descriptions
            .get_mut(item.text)
            .filter(|count| **count > 0)
        {
            *count -= 1;
        } else {
            baseline_issue(issues, "unmapped-baseline-criterion", item, commit, "Assign an ID to this baseline criterion with its original wording before changing or removing it.");
        }
    }
    for (id, item) in removed {
        if !base_ids.contains(id) && !retired.contains(id) {
            issue(
                issues,
                "unknown-removal",
                SPEC,
                item.line,
                format!("[{id}] is absent from the baseline's active criteria."),
            );
        }
    }
}

fn check_tasks(tasks: &[Item<'_>], criteria: &BTreeMap<&str, Item<'_>>, issues: &mut Vec<Issue>) {
    let mut covered = BTreeSet::new();
    for task in tasks {
        let refs: BTreeSet<_> = task
            .text
            .match_indices("[AC-")
            .filter_map(|(index, _)| task.text[index + 1..].split_once(']').map(|(id, _)| id))
            .collect();
        if refs.is_empty() {
            issue(
                issues,
                "task-without-criterion",
                PLAN,
                task.line,
                "Reference an acceptance criterion such as [AC-1].",
            );
        }
        for id in refs {
            if criteria.contains_key(id) {
                covered.insert(id);
            } else {
                issue(
                    issues,
                    "unknown-criterion",
                    PLAN,
                    task.line,
                    format!("[{id}] does not name an active criterion in {SPEC}."),
                );
            }
        }
    }
    for (id, item) in criteria {
        if !covered.contains(id) {
            issue(
                issues,
                "criterion-without-task",
                SPEC,
                item.line,
                format!("[{id}] has no task in {PLAN}."),
            );
        }
    }
}

fn check_dependencies(
    dependencies: &[Item<'_>],
    policy: Option<&ArchitectureConfig>,
    issues: &mut Vec<Issue>,
) {
    for edge in dependencies {
        let Some((from, to)) = edge
            .text
            .split_once("->")
            .map(|(from, to)| (from.trim(), to.trim()))
            .filter(|(from, to)| !from.is_empty() && !to.is_empty() && !to.contains("->"))
        else {
            issue(
                issues,
                "invalid-dependency",
                PLAN,
                edge.line,
                "Declare one dependency per bullet as 'source-layer -> target-layer'.",
            );
            continue;
        };
        let Some(policy) = policy else {
            issue(
                issues,
                "missing-architecture-policy",
                PLAN,
                edge.line,
                format!("Declare the dependency's layers in {POLICY}."),
            );
            continue;
        };
        let unknown = [from, to]
            .into_iter()
            .find(|name| !policy.layers.iter().any(|layer| layer.name == *name));
        if let Some(name) = unknown {
            issue(
                issues,
                "unknown-layer",
                PLAN,
                edge.line,
                format!("Layer '{name}' is absent from {POLICY}."),
            );
        } else if policy
            .rules
            .iter()
            .any(|rule| rule.forbid.from == from && rule.forbid.to.iter().any(|layer| layer == to))
        {
            issue(
                issues,
                "forbidden-dependency",
                PLAN,
                edge.line,
                format!("{POLICY} forbids the dependency '{from} -> {to}'."),
            );
        }
    }
}

fn issue(
    issues: &mut Vec<Issue>,
    code: &'static str,
    path: &'static str,
    line: usize,
    message: impl Into<String>,
) {
    issues.push(Issue {
        code,
        path,
        line,
        revision: None,
        message: message.into(),
    });
}

fn baseline_issue(
    issues: &mut Vec<Issue>,
    code: &'static str,
    item: &Item<'_>,
    commit: &str,
    message: impl Into<String>,
) {
    issues.push(Issue {
        code,
        path: SPEC,
        line: item.line,
        revision: Some(commit.into()),
        message: message.into(),
    });
}
