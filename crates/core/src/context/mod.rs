use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;
use globset::Glob;

use autoreview_schema::ContextProviderConfig;

use crate::triage::signals::DiffFacts;

#[derive(Debug, Clone, PartialEq)]
pub struct ContextItem {
    pub label: String,
    pub content: String,
}

/// Per-item and total caps on how much context gets pushed into a
/// specialist's prompt up front — this is a token-cost control, not a
/// correctness one, so it's deliberately simple (char count as a proxy).
const MAX_ITEM_CHARS: usize = 4_000;
const MAX_TOTAL_CHARS: usize = 12_000;
const MAX_EXTERNAL_CHARS: usize = 8_000;
const TRUNCATED: &str = "\n... [truncated]";

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        truncated_prefix(s, max_chars)
    }
}

fn truncated_prefix(s: &str, max_chars: usize) -> String {
    let text = s.chars().take(max_chars.saturating_sub(TRUNCATED.len())).collect::<String>();
    if max_chars >= TRUNCATED.len() {
        format!("{text}{TRUNCATED}")
    } else {
        text
    }
}

/// Zero-setup defaults: auto-discovered without any `.autoreview/config.yaml`
/// at all, per the plan ("docs (zero setup): auto-discover CLAUDE.md,
/// CONTRIBUTING.md, docs/adr/**, style guides + .autoreview/context/**").
fn default_providers() -> Vec<ContextProviderConfig> {
    vec![
        ContextProviderConfig::Docs {
            paths: vec![
                "CLAUDE.md".to_string(),
                "CONTRIBUTING.md".to_string(),
                "docs/adr/**".to_string(),
                ".autoreview/context/**".to_string(),
            ],
        },
        ContextProviderConfig::GitHistory,
    ]
}

/// Front matter a context document can start with to limit it to some files:
///
/// ```text
/// ---
/// paths: ["src/payments/**", "**/*.sql"]
/// ---
/// ```
///
/// A document with `paths` is given to specialists only when the change
/// touches a matching file. This is how a team writes review rules that
/// apply to one part of the codebase, the way OpenCodeReview binds its
/// review checklists to path globs, without spending prompt budget on rules
/// that cannot apply to the change.
#[derive(Debug, serde::Deserialize)]
struct DocScope {
    #[serde(default)]
    paths: Vec<String>,
}

/// Whether a document applies to the change, and its text without any
/// front matter.
#[derive(Debug, PartialEq)]
enum ScopedDoc {
    /// No `paths`: the document always applies.
    Unscoped(String),
    /// `paths` matched a changed file.
    Matched { content: String, paths: Vec<String> },
    /// `paths` matched no changed file.
    Skipped,
}

/// Splits a leading `---` front matter block from `contents`.
fn split_front_matter(contents: &str) -> Option<(&str, &str)> {
    let rest = contents
        .strip_prefix("---\n")
        .or_else(|| contents.strip_prefix("---\r\n"))?;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end() == "---" {
            return Some((&rest[..offset], &rest[offset + line.len()..]));
        }
        offset += line.len();
    }
    None
}

fn scope_doc(contents: &str, changed_paths: &[&str]) -> ScopedDoc {
    let Some((header, body)) = split_front_matter(contents) else {
        return ScopedDoc::Unscoped(contents.to_string());
    };
    let Ok(scope) = serde_yaml::from_str::<DocScope>(header) else {
        return ScopedDoc::Unscoped(contents.to_string());
    };
    if scope.paths.is_empty() {
        return ScopedDoc::Unscoped(body.trim_start().to_string());
    }
    let mut builder = globset::GlobSetBuilder::new();
    for pattern in &scope.paths {
        if let Ok(glob) = Glob::new(pattern) {
            builder.add(glob);
        }
    }
    let Ok(matcher) = builder.build() else {
        return ScopedDoc::Skipped;
    };
    if changed_paths.iter().any(|path| matcher.is_match(path)) {
        ScopedDoc::Matched {
            content: body.trim_start().to_string(),
            paths: scope.paths,
        }
    } else {
        ScopedDoc::Skipped
    }
}

/// Builds the context item for one document, or `None` when its `paths`
/// match nothing in the change. Scoped documents are labelled with their
/// paths so the specialist knows which files they govern.
fn doc_item(label: String, contents: &str, changed_paths: &[&str]) -> Option<(bool, ContextItem)> {
    match scope_doc(contents, changed_paths) {
        ScopedDoc::Unscoped(content) => Some((false, ContextItem {
            label,
            content: truncate(&content, MAX_ITEM_CHARS),
        })),
        ScopedDoc::Matched { content, paths } => Some((true, ContextItem {
            label: format!("{label} (review rules for files matching {})", paths.join(", ")),
            content: truncate(&content, MAX_ITEM_CHARS),
        })),
        ScopedDoc::Skipped => None,
    }
}

/// Reads the documents `glob_patterns` select. Documents scoped to the
/// changed files come first, so the total budget never drops them in favour
/// of general documents.
fn collect_docs(repo_root: &Path, glob_patterns: &[String], changed_paths: &[&str]) -> Vec<ContextItem> {
    let mut scoped = Vec::new();
    let mut general = Vec::new();
    let mut push = |entry: Option<(bool, ContextItem)>| match entry {
        Some((true, item)) => scoped.push(item),
        Some((false, item)) => general.push(item),
        None => {}
    };
    let Ok(canonical_repo_root) = repo_root.canonicalize() else {
        return Vec::new();
    };
    for pattern in glob_patterns {
        // Plain filenames (no glob metacharacters) are checked directly so a
        // bare "CLAUDE.md" doesn't need glob-walking the whole tree.
        if !pattern.contains(['*', '?', '[']) {
            let path = repo_root.join(pattern);
            // `pattern` comes from repo-local config (`.autoreview/config.yaml`),
            // which — in a code-review tool that processes untrusted PRs — can
            // itself be attacker-controlled diff content. Without this check a
            // `../../etc/passwd`-style path would read files outside the repo
            // straight into an LLM prompt.
            let Ok(canonical) = path.canonicalize() else {
                continue;
            };
            if !canonical.starts_with(&canonical_repo_root) {
                continue;
            }
            if let Ok(contents) = std::fs::read_to_string(&canonical) {
                push(doc_item(pattern.clone(), &contents, changed_paths));
            }
            continue;
        }

        let Ok(glob) = Glob::new(pattern) else {
            continue;
        };
        let matcher = glob.compile_matcher();
        for entry in walk_files(repo_root) {
            let Ok(relative) = entry.strip_prefix(repo_root) else {
                continue;
            };
            let relative_str = relative.to_string_lossy().replace('\\', "/");
            if matcher.is_match(&relative_str) {
                if let Ok(contents) = std::fs::read_to_string(&entry) {
                    push(doc_item(relative_str, &contents, changed_paths));
                }
            }
        }
    }
    scoped.extend(general);
    scoped
}

/// A small, dependency-free recursive file walk — this module only needs to
/// glob-match a handful of doc-shaped directories, not general-purpose
/// gitignore-aware traversal (that's the analyzers' concern, via the tools
/// they shell out to).
fn walk_files(dir: &Path) -> Vec<std::path::PathBuf> {
    const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", "vendor"];
    let mut results = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return results;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if SKIP_DIRS.contains(&name) {
                    continue;
                }
            }
            results.extend(walk_files(&path));
        } else {
            results.push(path);
        }
    }
    results
}

fn collect_git_history(repo_root: &Path, facts: &DiffFacts) -> Vec<ContextItem> {
    if facts.files.is_empty() {
        return vec![];
    }
    let mut args = vec![
        "log".to_string(),
        "--oneline".to_string(),
        "-n".to_string(),
        "8".to_string(),
        "--".to_string(),
    ];
    args.extend(facts.files.iter().map(|f| f.path.clone()));
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    let output = Command::new("git")
        .args(&arg_refs)
        .current_dir(repo_root)
        .output();
    match output {
        Ok(output) if output.status.success() => {
            let log = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if log.is_empty() {
                vec![]
            } else {
                vec![ContextItem {
                    label: "recent commit history touching these files".to_string(),
                    content: truncate(&log, MAX_ITEM_CHARS),
                }]
            }
        }
        _ => vec![],
    }
}

/// Runs the configured (or, absent any config, the zero-setup default)
/// context providers and returns items capped to a total budget — the
/// M1 rollout only implements `docs` and `git-history`; `command`/`mcp`
/// providers are recognized in config (M2/M3) but silently skipped here
/// rather than erroring, since specifying one today is a forward-compatible
/// no-op, not a mistake.
pub fn collect_context(
    repo_root: &Path,
    facts: &DiffFacts,
    configured: &[ContextProviderConfig],
) -> Vec<ContextItem> {
    let providers: Vec<ContextProviderConfig> = if configured.is_empty() {
        default_providers()
    } else {
        configured.to_vec()
    };

    let changed_paths: Vec<&str> = facts.files.iter().map(|file| file.path.as_str()).collect();
    let mut items = Vec::new();
    for provider in &providers {
        match provider {
            ContextProviderConfig::Docs { paths } => {
                items.extend(collect_docs(repo_root, paths, &changed_paths))
            }
            ContextProviderConfig::GitHistory => {
                items.extend(collect_git_history(repo_root, facts))
            }
            ContextProviderConfig::Command { .. } | ContextProviderConfig::Mcp { .. } => {
                // Not implemented until M2 (command) / M3 (mcp) per the plan's rollout.
            }
        }
    }

    budget_context(items)
}

/// Load caller-selected evidence separately from the Git checkout. A directory
/// holds a curated set of briefs; an index or nested archive is for discovery.
pub fn collect_external_context(directory: Option<&Path>, files: &[PathBuf]) -> anyhow::Result<Vec<ContextItem>> {
    let mut paths = files.to_vec();
    if let Some(directory) = directory {
        let mut entries = Vec::new();
        for entry in directory.read_dir().with_context(|| format!("read context directory {}", directory.display()))? {
            let entry = entry.with_context(|| format!("list context directory {}", directory.display()))?;
            let path = entry.path();
            if entry.file_type()?.is_file() && entry.file_name() != "index.md"
                && matches!(path.extension().and_then(|ext| ext.to_str()), Some("md" | "txt"))
            {
                entries.push(path);
            }
        }
        entries.sort();
        paths.extend(entries);
    }

    let mut items = Vec::new();
    let mut remaining = MAX_EXTERNAL_CHARS;
    let mut seen = HashSet::new();
    for path in paths {
        if remaining < TRUNCATED.len() + 1 {
            break;
        }
        let item = read_external_context(&path, remaining.min(MAX_ITEM_CHARS), &mut seen)
            .with_context(|| format!("read context file {}", path.display()))?;
        if let Some(item) = item.filter(|item| !item.content.is_empty()) {
            remaining -= item.content.chars().count();
            items.push(item);
        }
    }
    Ok(items)
}

fn read_external_context(path: &Path, limit: usize, seen: &mut HashSet<PathBuf>) -> anyhow::Result<Option<ContextItem>> {
    anyhow::ensure!(path.symlink_metadata()?.is_file(), "expected a regular file");
    if !seen.insert(path.canonicalize()?) {
        return Ok(None);
    }
    // A UTF-8 character occupies up to four bytes. One extra byte tells
    // truncate whether there is more material even for all four-byte input.
    let byte_limit = limit * 4 + 1;
    let mut bytes = Vec::new();
    File::open(path)?.take(byte_limit as u64).read_to_end(&mut bytes)?;
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(error) if bytes.len() == byte_limit && error.error_len().is_none() => {
            std::str::from_utf8(&bytes[..error.valid_up_to()])?
        }
        Err(error) => return Err(error.into()),
    };
    let content = if bytes.len() == byte_limit {
        truncated_prefix(text.trim(), limit)
    } else {
        truncate(text.trim(), limit)
    };
    let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy();
    Ok(Some(ContextItem {
        label: format!("External evidence / {}", name.escape_debug()),
        content,
    }))
}

pub fn merge_context(external: &[ContextItem], project: Vec<ContextItem>) -> Vec<ContextItem> {
    budget_context(external.iter().cloned().chain(project))
}

fn budget_context(items: impl IntoIterator<Item = ContextItem>) -> Vec<ContextItem> {
    let mut total = 0usize;
    let mut budgeted = Vec::new();
    for item in items {
        let len = item.content.chars().count();
        if total + len > MAX_TOTAL_CHARS {
            break;
        }
        total += len;
        budgeted.push(item);
    }
    budgeted
}

/// Renders context items as a prompt-ready block, or an explicit "(none)"
/// marker — matching how Stage-1 findings are presented to specialists, so
/// the compiled prompt never has a silently-empty section.
pub fn render_context_block(items: &[ContextItem]) -> String {
    if items.is_empty() {
        return "(no additional project context found)".to_string();
    }
    items
        .iter()
        .map(|item| format!("### {}\n{}", item.label, item.content))
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::triage::signals::FileChange;

    fn make_facts(files: Vec<FileChange>) -> DiffFacts {
        DiffFacts {
            repo_root: "/repo".into(),
            base_ref: "main~1".into(),
            head_ref: "main".into(),
            files,
            languages: Default::default(),
            sensitive_path_hit: false,
            sensitive_paths: vec![],
            dependency_change: false,
            ci_or_infra_change: false,
            tests_touched: false,
            source_touched_without_tests: false,
            added_branch_keywords: 0,
        }
    }

    #[test]
    fn external_context_prioritizes_explicit_files_and_sorted_briefs() {
        let dir = tempfile::tempdir().unwrap();
        let briefs = dir.path().join("briefs");
        std::fs::create_dir(&briefs).unwrap();
        let selected = dir.path().join("selected.md");
        std::fs::write(&selected, "⚙".repeat(MAX_ITEM_CHARS + 10)).unwrap();
        std::fs::write(briefs.join("02-history.md"), "past decisions").unwrap();
        std::fs::write(briefs.join("01-current.txt"), "🦀".repeat(MAX_ITEM_CHARS + 10)).unwrap();
        std::fs::write(briefs.join("index.md"), "source list").unwrap();
        std::fs::write(briefs.join("other.json"), "unselected metadata").unwrap();
        std::fs::create_dir(briefs.join("archive")).unwrap();
        std::fs::write(briefs.join("archive/old.md"), "older discussion").unwrap();

        let items = collect_external_context(Some(&briefs), &[selected]).unwrap();
        assert_eq!(items.len(), 2);
        assert!(items[0].label.ends_with("selected.md"));
        assert!(items[1].label.ends_with("01-current.txt"));
        for item in &items {
            assert_eq!(item.content.chars().count(), MAX_ITEM_CHARS);
            assert!(item.content.ends_with(TRUNCATED));
        }

        let combined = merge_context(&items, vec![ContextItem {
            label: "project guidance".into(),
            content: "x".repeat(MAX_ITEM_CHARS),
        }]);
        assert_eq!(combined.len(), 3);
        assert_eq!(combined.last().unwrap().label, "project guidance");
        assert_eq!(combined.iter().map(|item| item.content.chars().count()).sum::<usize>(), MAX_TOTAL_CHARS);

        std::fs::remove_file(briefs.join("01-current.txt")).unwrap();
        let explicit = briefs.join("02-history.md");
        let items = collect_external_context(Some(&briefs), &[explicit]).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].content, "past decisions");
    }

    #[test]
    fn external_context_reports_invalid_explicit_sources() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.md");
        std::fs::write(&bad, [255]).unwrap();
        let error = collect_external_context(None, &[bad]).unwrap_err();
        assert!(error.to_string().contains("bad.md"));
        assert!(collect_external_context(Some(&dir.path().join("missing")), &[]).is_err());
    }

    fn changed(paths: &[&str]) -> DiffFacts {
        make_facts(
            paths
                .iter()
                .map(|path| FileChange {
                    path: path.to_string(),
                    old_path: None,
                    additions: 1,
                    deletions: 0,
                })
                .collect(),
        )
    }

    #[test]
    fn scoped_context_is_included_only_when_the_change_touches_its_paths() {
        let dir = tempfile::tempdir().unwrap();
        let context = dir.path().join(".autoreview/context");
        std::fs::create_dir_all(&context).unwrap();
        std::fs::write(
            context.join("payments.md"),
            "---\npaths:\n  - \"src/payments/**\"\n---\nAmounts are integer cents; never use floats.\n",
        )
        .unwrap();
        std::fs::write(context.join("general.md"), "Prefer small functions.").unwrap();

        let items = collect_context(dir.path(), &changed(&["src/payments/refund.go"]), &[]);
        let payments = items
            .iter()
            .find(|item| item.content.contains("integer cents"))
            .expect("scoped rules apply to a matching change");
        assert_eq!(
            payments.label,
            ".autoreview/context/payments.md (review rules for files matching src/payments/**)"
        );
        assert!(!payments.content.contains("paths:"));
        assert!(items.iter().any(|item| item.content.contains("small functions")));

        let items = collect_context(dir.path(), &changed(&["src/users/list.go"]), &[]);
        assert!(!items.iter().any(|item| item.content.contains("integer cents")));
        assert!(items.iter().any(|item| item.content.contains("small functions")));
    }

    #[test]
    fn scoped_context_comes_before_general_documents() {
        let dir = tempfile::tempdir().unwrap();
        let context = dir.path().join(".autoreview/context");
        std::fs::create_dir_all(&context).unwrap();
        std::fs::write(dir.path().join("CLAUDE.md"), "x".repeat(MAX_ITEM_CHARS)).unwrap();
        std::fs::write(context.join("a.md"), "y".repeat(MAX_ITEM_CHARS)).unwrap();
        std::fs::write(context.join("b.md"), "z".repeat(MAX_ITEM_CHARS)).unwrap();
        std::fs::write(context.join("sql.md"), "---\npaths: [\"**/*.sql\"]\n---\nUse migrations.").unwrap();

        let items = collect_context(dir.path(), &changed(&["db/001.sql"]), &[]);
        assert_eq!(items[0].content, "Use migrations.");
    }

    #[test]
    fn front_matter_without_paths_or_unparseable_is_not_a_scope() {
        assert_eq!(
            scope_doc("---\ntitle: notes\n---\nbody", &[]),
            ScopedDoc::Unscoped("body".into())
        );
        let unparseable = "---\npaths: [unterminated\n---\nbody";
        assert_eq!(scope_doc(unparseable, &[]), ScopedDoc::Unscoped(unparseable.into()));
        assert_eq!(scope_doc("plain", &[]), ScopedDoc::Unscoped("plain".into()));
        assert_eq!(scope_doc("---\npaths: [\"a/**\"]\n---\nbody", &["b/c"]), ScopedDoc::Skipped);
    }

    #[test]
    fn discovers_claude_md_by_exact_filename() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("CLAUDE.md"),
            "Project conventions: use constructor injection.",
        )
        .unwrap();
        let facts = make_facts(vec![]);
        let items = collect_context(dir.path(), &facts, &[]);
        assert!(items
            .iter()
            .any(|i| i.label == "CLAUDE.md" && i.content.contains("constructor injection")));
    }

    #[test]
    fn discovers_docs_adr_via_glob() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs/adr")).unwrap();
        std::fs::write(
            dir.path().join("docs/adr/0001-use-postgres.md"),
            "We chose Postgres because...",
        )
        .unwrap();
        let facts = make_facts(vec![]);
        let items = collect_context(dir.path(), &facts, &[]);
        assert!(items.iter().any(|i| i.content.contains("Postgres")));
    }

    #[test]
    fn skips_directories_that_should_never_be_walked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules/some-pkg/docs/adr")).unwrap();
        std::fs::write(
            dir.path().join("node_modules/some-pkg/docs/adr/x.md"),
            "should not be found",
        )
        .unwrap();
        let facts = make_facts(vec![]);
        let items = collect_context(
            dir.path(),
            &facts,
            &[ContextProviderConfig::Docs {
                paths: vec!["**/adr/**".to_string()],
            }],
        );
        assert!(
            items.is_empty(),
            "should not have descended into node_modules"
        );
    }

    #[test]
    fn returns_no_items_when_nothing_matches_and_no_files_changed() {
        let dir = tempfile::tempdir().unwrap();
        let facts = make_facts(vec![]);
        let items = collect_context(dir.path(), &facts, &[]);
        assert!(items.is_empty());
        assert_eq!(
            render_context_block(&items),
            "(no additional project context found)"
        );
    }

    #[test]
    fn command_and_mcp_providers_are_recognized_but_not_yet_implemented() {
        let dir = tempfile::tempdir().unwrap();
        let facts = make_facts(vec![]);
        let providers = vec![
            ContextProviderConfig::Command {
                run: "./scripts/similar-code.sh".to_string(),
                input: "changed-files".to_string(),
            },
            ContextProviderConfig::Mcp {
                server: "jira".to_string(),
                use_for: vec![],
            },
        ];
        let items = collect_context(dir.path(), &facts, &providers);
        assert!(
            items.is_empty(),
            "command/mcp providers should be a no-op in M1, not an error"
        );
    }

    #[test]
    fn caps_total_context_size() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("CLAUDE.md"),
            "a".repeat(MAX_TOTAL_CHARS + 5_000),
        )
        .unwrap();
        let facts = make_facts(vec![]);
        let items = collect_context(dir.path(), &facts, &[]);
        let total: usize = items.iter().map(|i| i.content.chars().count()).sum();
        assert!(total <= MAX_TOTAL_CHARS);
    }
}
