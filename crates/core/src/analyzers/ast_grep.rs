mod callback_coverage;
mod catalog;
mod go_shutdown;
mod go_rows;

use catalog::{
    default_category, default_kind, parse_rule_meta, rule_categories, rule_metadata, walk_disk_dir,
};
pub use catalog::{
    find_rule_definition, list_builtin_rules, semantic_rule_ids, RuleCatalogEntry, RuleDefinition,
    RuleMeta, RuleMetadataBlock,
};
pub(crate) use catalog::{metadata_to_meta_map, walk_rule_contents};

use std::collections::{HashMap, HashSet};
use std::path::Path;

use include_dir::{include_dir, Dir};

use autoreview_langsupport::Language;
use autoreview_schema::{
    AgentFinding, AnalysisCoverageIssue, FindingSource, FindingSourceKind, Location, LocationRange,
    Severity, Side, Suggestion,
};

use super::rule_pack::{run_ast_grep_scan, run_ast_grep_scan_up_to, write_rule_file, write_scoped_rule_file};
use crate::rule_packs::{ResolvedRulePack, MANIFEST_FILE_NAME};
use crate::text_edits::{patch_for_edits, tool_suggestion, TextEdit};

/// One source of rule files to scan: the compiled-in builtin pack, or a
/// registered external pack resolved to a real directory on disk. Every
/// rule-discovery function below (`rule_categories`/`semantic_rule_ids`/
/// `rule_metadata`/`extract_pattern_rules`) walks a `&[RuleRoot]` instead
/// of the embedded tree alone — this is the actual integration point that
/// makes a registered pack's rules run exactly like builtin ones, no
/// separate execution path.
pub(crate) enum RuleRoot<'a> {
    Embedded(&'a Dir<'a>),
    Disk { id: &'a str, path: &'a Path },
}

/// Builds the full root list for a run: the embedded builtin pack first,
/// then one `Disk` root per registered, resolved pack.
pub(crate) fn rule_roots(registered_packs: &[ResolvedRulePack]) -> Vec<RuleRoot<'_>> {
    let mut roots = vec![RuleRoot::Embedded(&BUILTIN_RULES)];
    roots.extend(registered_packs.iter().map(|p| RuleRoot::Disk {
        id: &p.id,
        path: p.local_path.as_path(),
    }));
    roots
}

/// Maps a rule pack's top-level `rules-builtin/<language>/` directory name
/// to the `Language` value(s) present in it — derived from the directory
/// layout itself, not from parsing each YAML's `language:` field, since the
/// layout already encodes it for free. One directory (`typescript`) covers
/// two grammars (`.ts` and `.tsx`), so it maps to both.
const RULE_DIR_LANGUAGES: &[(&str, &[Language])] = &[
    ("go", &[Language::Go]),
    ("java", &[Language::Java]),
    ("kotlin", &[Language::Kotlin]),
    ("scala", &[Language::Scala]),
    ("javascript", &[Language::JavaScript]),
    ("rust", &[Language::Rust]),
    ("python", &[Language::Python]),
    ("ruby", &[Language::Ruby]),
    ("php", &[Language::Php]),
    ("csharp", &[Language::CSharp]),
    ("c", &[Language::C]),
    ("elixir", &[Language::Elixir]),
    ("solidity", &[Language::Solidity]),
    ("typescript", &[Language::TypeScript, Language::Tsx]),
];

/// Builtin ast-grep rules, embedded at compile time for the same reason the
/// builtin skills are: a single binary shouldn't need a side-car data
/// directory installed next to it to have any deterministic coverage at all.
pub(crate) static BUILTIN_RULES: Dir = include_dir!("$OUT_DIR/compiled-rules");

pub(crate) fn is_relevant_source_file(path: &str) -> bool {
    autoreview_langsupport::language_for_path(Path::new(path))
        .is_some_and(|language| language != Language::Apex)
}

pub(super) fn pattern_language_applies(
    declared: Option<&str>,
    languages_present: &HashSet<Language>,
) -> bool {
    declared
        .and_then(Language::from_rule_name)
        .is_none_or(|language| {
            languages_present
                .iter()
                .any(|actual| actual.matches_rule_language(language))
        })
}

pub(crate) fn map_severity(sg_severity: &str) -> Severity {
    match sg_severity {
        "error" => Severity::High,
        "warning" => Severity::Medium,
        "info" => Severity::Low,
        "hint" => Severity::Info,
        _ => Severity::Medium,
    }
}

pub(crate) fn title_from_rule_id(rule_id: &str) -> String {
    rule_id
        .split(['-', '_'])
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Runs the ast-grep rule pack — the embedded builtin rules plus any
/// registered, resolved rule packs — against the given changed files and
/// normalizes matches into analyzer findings. Returns an empty list (not an
/// error) if none of the changed files match a language we ship rules for,
/// or if the `ast-grep` binary isn't on PATH — Stage 1 is meant to degrade
/// gracefully, not block the rest of the review.
pub fn run_ast_grep(
    repo_root: &Path,
    changed_files: &[String],
    registered_packs: &[ResolvedRulePack],
) -> anyhow::Result<Vec<AgentFinding>> {
    Ok(run_ast_grep_with_coverage(repo_root, changed_files, registered_packs)?.findings)
}

pub struct PatternReviewResult {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run_ast_grep_with_coverage(
    repo_root: &Path,
    changed_files: &[String],
    registered_packs: &[ResolvedRulePack],
) -> anyhow::Result<PatternReviewResult> {
    run_ast_grep_scoped(repo_root, changed_files, registered_packs, &HashMap::new())
}

pub fn run_ast_grep_scoped(
    repo_root: &Path,
    changed_files: &[String],
    registered_packs: &[ResolvedRulePack],
    pack_exclusions: &HashMap<String, Vec<String>>,
) -> anyhow::Result<PatternReviewResult> {
    // A deleted file's path still shows up in `git diff --numstat` — ast-grep
    // tolerates a missing path (skips it with a stderr warning, still scans
    // the rest), but filtering up front avoids the noise and the wasted work.
    let relevant: Vec<&str> = changed_files
        .iter()
        .map(String::as_str)
        .filter(|p| is_relevant_source_file(p) && repo_root.join(p).is_file())
        .collect();
    if relevant.is_empty() {
        return Ok(PatternReviewResult {
            findings: vec![],
            coverage: vec![],
        });
    }

    // Extract builtin rules for the languages present in the diff.
    // Registered packs can use their own directory layout.
    let languages_present = autoreview_langsupport::languages_present(relevant.iter().copied());

    let temp_dir = tempfile::tempdir()?;
    let rules_dir = temp_dir.path().join("rules");
    std::fs::create_dir_all(&rules_dir)?;
    let roots = rule_roots(registered_packs);
    let written = extract_pattern_rules(&roots, &rules_dir, &languages_present, pack_exclusions)?;
    if written == 0 {
        return Ok(PatternReviewResult {
            findings: vec![],
            coverage: vec![],
        });
    }

    let matches = match run_ast_grep_scan(temp_dir.path(), repo_root, &relevant)? {
        Some(matches) => matches,
        None => {
            return Ok(PatternReviewResult {
                findings: vec![],
                coverage: vec![AnalysisCoverageIssue {
                    analyzer: "ast-grep".into(),
                    reason: "tool_unavailable".into(),
                    scope: "analyzer".into(),
                    path: None,
                    line: None,
                    rule: None,
                    detail: "ast-grep is unavailable. Pattern rules were skipped.".into(),
                }],
            })
        }
    };

    let categories = rule_categories(&roots);
    let metadata = rule_metadata(&roots);
    let pack_provenance = pack_rule_provenance(registered_packs);
    let mut trust_callbacks = super::framework_checks::TrustCallbacks::new(repo_root);
    let mut findings: Vec<_> = matches
        .iter()
        .filter_map(|m| {
            let mut finding = match_to_finding(m, &categories, &metadata, &pack_provenance)?;
            finding.suggestion = rule_fix(repo_root, m, &finding.location.path);
            if finding.source.rule_id.as_deref() == Some("java-tls-verification-disabled")
                && !pack_provenance.contains_key("java-tls-verification-disabled")
                && m.pointer("/metaVariables/single/TRUST_CALLBACK").is_some()
            {
                let start = m.pointer("/range/byteOffset/start")?.as_u64()?;
                let end = m.pointer("/range/byteOffset/end")?.as_u64()?;
                finding.related_locations = Some(trust_callbacks.evidence(
                    &finding.location.path,
                    usize::try_from(start).ok()?..usize::try_from(end).ok()?,
                )?);
            }
            Some(finding)
        })
        .collect();
    go_shutdown::filter(repo_root, &mut findings);
    go_rows::filter(repo_root, &mut findings);
    let coverage = callback_coverage::annotate(repo_root, &mut findings);
    Ok(PatternReviewResult { findings, coverage })
}

/// The path, first and last line of places, and whether some are missing.
pub type RulePlaces = (Vec<(String, u32, u32)>, bool);

/// The first and last line of every place in `paths` that the pattern rule
/// `rule` hits, without any other rule. `None` if ast-grep isn't installed.
/// The second value is true if there are more places than `max`, or too many
/// for the memory. Then some are missing.
pub fn find_pattern_rule_lines(repo_root: &Path, paths: &[String], rule: &str, max: usize) -> anyhow::Result<Option<RulePlaces>> {
    // A link would count the places in its file twice.
    let is_file = |path: &str| repo_root.join(path).symlink_metadata().is_ok_and(|file| file.is_file());
    let present: Vec<&str> = paths.iter().map(String::as_str).filter(|path| is_relevant_source_file(path) && is_file(path)).collect();
    let temp_dir = tempfile::tempdir()?;
    super::rule_pack::write_rule_file(&temp_dir.path().join("rules/rule.yml"), rule)?;
    let Some((matches, is_cut)) = run_ast_grep_scan_up_to(max, temp_dir.path(), repo_root, &present)? else {
        return Ok(None);
    };
    let place = |hit: &serde_json::Value| {
        let number = |end: &str, part: &str| hit.pointer(&format!("/range/{end}/{part}"))?.as_u64().and_then(|number| u32::try_from(number).ok());
        let (start, end) = (number("start", "line")?, number("end", "line")?);
        // One that ends with a newline ends at the start of the next line.
        let end = if number("end", "column")? == 0 { end.saturating_sub(1).max(start) } else { end };
        Some((hit.get("file")?.as_str()?.to_owned(), start + 1, end + 1))
    };
    Ok(Some((matches.iter().filter_map(place).collect(), is_cut)))
}

/// Maps each registered pack's own declared rule ids back to the pack's
/// id — stamped into `AgentFinding.meta["rulePackId"]` so a pack-sourced
/// finding is identifiable in a report. Worth doing precisely because
/// packs run "full trust immediately" (no shadow-mode staging gate that
/// would otherwise visually set them apart from builtin findings). Shared
/// across all three execution backends (`taint_rules.rs`/`complexity.rs`
/// also call this) since a rule id is unique across `kind`s regardless of
/// which backend executes it.
pub(crate) fn pack_rule_provenance(
    registered_packs: &[ResolvedRulePack],
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pack in registered_packs {
        walk_disk_dir(&pack.local_path, &mut |contents| {
            if let Some(meta) = parse_rule_meta(contents) {
                map.insert(meta.id, pack.id.clone());
            }
        });
    }
    map
}

/// Copies every `kind: pattern` (or `kind`-absent) rule file across `roots`
/// into `dest`. ast-grep's CLI errors if any file under its `ruleDirs`
/// lacks a valid `rule:` key, so a `kind: taint`/`kind: threshold` file
/// (which has no `rule:` block at all — its body is
/// `sources:`/`sinks:`/`metric:`/`threshold:` instead) must never reach the
/// subprocess. This is what makes "one rules directory [per root], three
/// execution backends" possible: every rule lives in the same source tree
/// (`rules-builtin/<lang>/<category>/<id>.yml`, or a pack's own layout),
/// but only the pattern-kind ones are ever visible to `ast-grep scan`.
/// Returns the number of files actually written, across all roots.
fn extract_pattern_rules(
    roots: &[RuleRoot],
    dest: &Path,
    languages_present: &HashSet<Language>,
    pack_exclusions: &HashMap<String, Vec<String>>,
) -> anyhow::Result<usize> {
    let mut written = 0usize;
    for root in roots {
        written += match root {
            RuleRoot::Embedded(dir) => {
                extract_pattern_rules_embedded(dir, dest, languages_present)?
            }
            RuleRoot::Disk { id, path } => {
                extract_pattern_rules_disk(
                    id, path, dest, languages_present,
                    pack_exclusions.get(*id).map_or(&[], Vec::as_slice),
                )?
            }
        };
    }
    Ok(written)
}

/// Only for a language subdirectory that has at least one representative
/// in `languages_present` — the rule-group apply condition, gating whole
/// language subtrees before any per-file work happens. Specific to the
/// embedded builtin tree's own `<language>/<category>/<id>.yml` directory
/// convention.
fn extract_pattern_rules_embedded(
    dir: &Dir,
    dest: &Path,
    languages_present: &HashSet<Language>,
) -> anyhow::Result<usize> {
    let mut written = 0usize;
    for file in dir.files() {
        let is_yaml = file
            .path()
            .extension()
            .is_some_and(|ext| ext == "yml" || ext == "yaml");
        if !is_yaml {
            continue;
        }
        let Some(contents) = file.contents_utf8() else {
            continue;
        };
        let kind = parse_rule_meta(contents)
            .map(|m| m.kind)
            .unwrap_or_else(default_kind);
        if kind != "pattern" {
            continue;
        }
        write_rule_file(&dest.join(file.path()), contents)?;
        written += 1;
    }
    for subdir in dir.dirs() {
        if let Some(dir_name) = subdir.path().file_name().and_then(|n| n.to_str()) {
            if let Some((_, langs)) = RULE_DIR_LANGUAGES
                .iter()
                .find(|(name, _)| *name == dir_name)
            {
                if !langs.iter().any(|l| languages_present.contains(l)) {
                    continue;
                }
            }
        }
        written += extract_pattern_rules_embedded(subdir, dest, languages_present)?;
    }
    Ok(written)
}

/// Gate disk rules by their declared language, since packs can use any
/// directory layout. Write under `dest/packs/<pack_id>/<relative path>` so
/// two packs (or a pack and the builtin tree) can never collide on the
/// same relative filename inside the shared tempdir.
fn extract_pattern_rules_disk(
    pack_id: &str,
    pack_root: &Path,
    dest: &Path,
    languages_present: &HashSet<Language>,
    excluded_paths: &[String],
) -> anyhow::Result<usize> {
    let mut written = 0usize;
    extract_pattern_rules_disk_inner(
        pack_root,
        pack_root,
        pack_id,
        dest,
        languages_present,
        excluded_paths,
        &mut written,
    )?;
    Ok(written)
}

fn extract_pattern_rules_disk_inner(
    current: &Path,
    pack_root: &Path,
    pack_id: &str,
    dest: &Path,
    languages_present: &HashSet<Language>,
    excluded_paths: &[String],
    written: &mut usize,
) -> anyhow::Result<()> {
    let Ok(entries) = std::fs::read_dir(current) else {
        return Ok(());
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.is_dir() {
            extract_pattern_rules_disk_inner(
                &path,
                pack_root,
                pack_id,
                dest,
                languages_present,
                excluded_paths,
                written,
            )?;
            continue;
        }
        let is_yaml = path
            .extension()
            .is_some_and(|ext| ext == "yml" || ext == "yaml");
        if !is_yaml || path.file_name().and_then(|n| n.to_str()) == Some(MANIFEST_FILE_NAME) {
            continue;
        }
        let Ok(contents) = std::fs::read_to_string(&path) else {
            continue;
        };
        if parse_rule_meta(&contents).is_some_and(|meta| {
            meta.kind != "pattern"
                || !pattern_language_applies(meta.language.as_deref(), languages_present)
        }) {
            continue;
        }
        let relative = path.strip_prefix(pack_root).unwrap_or(&path);
        write_scoped_rule_file(
            &dest.join("packs").join(pack_id).join(relative),
            &contents,
            excluded_paths,
        )?;
        *written += 1;
    }
    Ok(())
}

/// Turns a rule's `fix:` (ast-grep's `replacement` and `replacementOffsets`)
/// into a patch. The rule decides the text; nothing here checks that it is right.
fn rule_fix(repo_root: &Path, m: &serde_json::Value, path: &str) -> Option<Suggestion> {
    let text = m.get("replacement")?.as_str()?.to_string();
    let start = m.pointer("/replacementOffsets/start")?.as_u64()?;
    let end = m.pointer("/replacementOffsets/end")?.as_u64()?;
    let edit = TextEdit {
        start: usize::try_from(start).ok()?,
        end: usize::try_from(end).ok()?,
        text,
    };
    let patch = patch_for_edits(repo_root, path, &[edit])?;
    Some(tool_suggestion("Apply the rule's fix.", patch))
}

fn match_to_finding(
    m: &serde_json::Value,
    categories: &HashMap<String, String>,
    metadata: &HashMap<String, RuleMetadataBlock>,
    pack_provenance: &HashMap<String, String>,
) -> Option<AgentFinding> {
    let rule_id = m.get("ruleId")?.as_str()?.to_string();
    let file = m.get("file")?.as_str()?.to_string();
    let message = m
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("(no message provided by rule)")
        .to_string();
    let severity = map_severity(
        m.get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("warning"),
    );
    let snippet = m
        .get("lines")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let category = categories
        .get(&rule_id)
        .cloned()
        .unwrap_or_else(default_category);
    let mut meta = metadata.get(&rule_id).and_then(metadata_to_meta_map);
    if let Some(pack_id) = pack_provenance.get(&rule_id) {
        meta.get_or_insert_with(HashMap::new).insert(
            "rulePackId".to_string(),
            serde_json::Value::String(pack_id.clone()),
        );
    }

    let range = m.get("range")?;
    // ast-grep reports 0-indexed line/column; our schema is 1-indexed to
    // match how editors and `git diff` line numbers read.
    let start_line = range.get("start")?.get("line")?.as_u64()? as u32 + 1;
    let start_col = range
        .get("start")?
        .get("column")
        .and_then(|v| v.as_u64())
        .map(|c| c as u32 + 1);
    let end_line = range.get("end")?.get("line")?.as_u64()? as u32 + 1;
    let end_col = range
        .get("end")?
        .get("column")
        .and_then(|v| v.as_u64())
        .map(|c| c as u32 + 1);

    Some(AgentFinding {
        source: FindingSource {
            kind: FindingSourceKind::Analyzer,
            tool: "ast-grep".to_string(),
            rule_id: Some(rule_id.clone()),
            aspect: None,
            backend: None,
        },
        category,
        severity,
        confidence: 1.0,
        title: title_from_rule_id(&rule_id),
        message,
        location: Location {
            path: file,
            range: LocationRange {
                start_line,
                start_col,
                end_line: Some(end_line),
                end_col,
            },
            snippet,
            side: Side::New,
        },
        related_locations: None,
        suggestion: None,
        tags: None,
        meta,
        suggested_patch: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as StdCommand;

    fn ast_grep_available() -> bool {
        StdCommand::new("ast-grep")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn write_repo(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, contents) in files {
            let path = dir.path().join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, contents).unwrap();
        }
        dir
    }

    #[test]
    fn registered_pattern_extraction_respects_declared_languages() {
        let pack = write_repo(&[
            ("security/java.yml", "id: java-check\nlanguage: Java\n"),
            ("security/web.yml", "id: web-check\nlanguage: TypeScript\n"),
            ("nested/c.yml", "id: c-check\nlanguage: C\n"),
            ("legacy.yml", "id: legacy-check\n"),
        ]);
        let destination = tempfile::tempdir().unwrap();
        let languages = HashSet::from([Language::C, Language::Tsx]);
        let count = extract_pattern_rules_disk("team", pack.path(), destination.path(), &languages, &[])
            .unwrap();
        assert_eq!(count, 3);
        let extracted = destination.path().join("packs/team");
        assert!(extracted.join("nested/c.yml").is_file());
        assert!(extracted.join("security/web.yml").is_file());
        assert!(extracted.join("legacy.yml").is_file());
        assert!(!extracted.join("security/java.yml").exists());
    }

    #[test]
    fn returns_empty_without_invoking_when_no_relevant_files() {
        // This must short-circuit before spawning ast-grep at all, so it's a
        // meaningful test even in environments without the binary installed.
        let result = run_ast_grep(
            Path::new("/nonexistent"),
            &["README.md".to_string(), "package.json".to_string()],
            &[],
        )
        .unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn returns_empty_when_ast_grep_binary_is_missing() {
        // We can't easily unset PATH here without affecting other tests in
        // this process, but ENOENT handling is exercised for real whenever
        // this suite runs in an environment without ast-grep installed.
        if ast_grep_available() {
            return;
        }
        let dir = write_repo(&[("main.go", "package main\nfunc main() {}\n")]);
        let result = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn filters_out_a_deleted_file_and_still_finds_bugs_in_the_rest() {
        // A deleted file's path still shows up in `git diff --numstat`; make
        // sure a nonexistent path doesn't stop real files from being scanned.
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\nfunc main() {\n\tif true == true {\n\t}\n}\n",
        )]);
        let findings = run_ast_grep(
            dir.path(),
            &["main.go".to_string(), "deleted.go".to_string()],
            &[],
        )
        .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("go-no-self-comparison")
        );
    }

    #[test]
    fn finds_a_real_self_comparison_bug_in_go() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\nfunc main() {\n\tif true == true {\n\t}\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();

        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(
            finding.source.rule_id.as_deref(),
            Some("go-no-self-comparison")
        );
        assert_eq!(finding.source.tool, "ast-grep");
        assert_eq!(finding.confidence, 1.0);
        assert_eq!(finding.category, "correctness");
        assert_eq!(finding.location.path, "main.go");
        assert_eq!(finding.location.range.start_line, 4); // 1-indexed: line 4 is "if true == true {"
    }

    #[test]
    fn checked_error_rule_does_not_exempt_arbitrary_wait_methods() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let source = r#"package example
import "context"
type worker interface { Wait(context.Context) error }
func run(ctx context.Context, w worker) error {
    select { case <-ctx.Done(): return nil; default: }
    if err := w.Wait(ctx); err != nil { return nil }
    return nil
}
"#;
        let dir = write_repo(&[("main.go", source)]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        let matches: Vec<_> = findings
            .iter()
            .filter(|f| f.source.rule_id.as_deref() == Some("go-checked-error-returned-nil"))
            .collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].location.range.start_line, 6);
    }

    #[test]
    fn extract_pattern_rules_for_go_only_copies_no_other_language_subtree() {
        let dest = tempfile::tempdir().unwrap();
        let languages_present: HashSet<Language> = [Language::Go].into_iter().collect();
        let written = extract_pattern_rules(
            &[RuleRoot::Embedded(&BUILTIN_RULES)],
            dest.path(),
            &languages_present,
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            written > 0,
            "expected at least one Go pattern rule to be written"
        );
        for other in ["java", "kotlin", "typescript", "javascript"] {
            assert!(
                !dest.path().join(other).exists(),
                "expected no {other} subtree to be copied for a Go-only diff"
            );
        }
        assert!(
            dest.path().join("go").exists(),
            "expected the go subtree to be copied"
        );
    }

    #[test]
    fn extract_pattern_rules_for_no_languages_writes_nothing() {
        let dest = tempfile::tempdir().unwrap();
        let written = extract_pattern_rules(
            &[RuleRoot::Embedded(&BUILTIN_RULES)],
            dest.path(),
            &HashSet::new(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(written, 0);
    }

    #[test]
    fn a_rule_fix_becomes_a_patch() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "Rate.java",
            "import java.math.BigDecimal;\n\nclass Rate {\n    BigDecimal rate = new BigDecimal(1_000.25);\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["Rate.java".to_string()], &[]).unwrap();
        let finding = findings
            .iter()
            .find(|f| f.source.rule_id.as_deref() == Some("java-bigdecimal-from-decimal-literal"))
            .expect("the BigDecimal rule fires");
        let patch = finding.suggestion.as_ref().and_then(|s| s.patch.as_deref()).unwrap();
        assert!(patch.contains("-    BigDecimal rate = new BigDecimal(1_000.25);\n"), "{patch}");
        assert!(patch.contains("+    BigDecimal rate = new BigDecimal(\"1000.25\");\n"), "{patch}");
    }

    #[test]
    fn finds_a_gob_decode_of_untrusted_input_in_go() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\nimport \"encoding/gob\"\n\nfunc handle(body []byte) {\n\tvar v MyType\n\tgob.NewDecoder(body).Decode(&v)\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("go-insecure-deserialization")
        );
        assert_eq!(findings[0].category, "security");
    }

    #[test]
    fn finds_unreachable_code_after_a_return_in_go() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\nfunc f(x int) int {\n\treturn x\n\tprintln(\"unreachable\")\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("go-unreachable-code")
        );
    }

    #[test]
    fn does_not_flag_go_code_after_a_return_inside_an_if_block() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\nfunc f(x int) int {\n\tif x > 0 {\n\t\treturn x\n\t}\n\treturn 0\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() != Some("go-unreachable-code")));
    }

    #[test]
    fn finds_a_named_empty_interface_in_go() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[("main.go", "package main\n\ntype Marker interface {\n}\n")]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("go-empty-interface")
        );
        assert_eq!(findings[0].category, "design");
    }

    #[test]
    fn does_not_flag_a_go_interface_with_methods() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\ntype Reader interface {\n\tRead(p []byte) (int, error)\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() != Some("go-empty-interface")));
    }

    #[test]
    fn finds_a_go_test_with_no_assertions() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[("main_test.go", "package main\n\nimport \"testing\"\n\nfunc TestNothing(t *testing.T) {\n\tx := doSomething()\n\t_ = x\n}\n")]);
        let findings = run_ast_grep(dir.path(), &["main_test.go".to_string()], &[]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("go-test-without-assertions")
        );
    }

    #[test]
    fn does_not_flag_a_go_test_with_a_real_assertion() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main_test.go",
            "package main\n\nimport \"testing\"\n\nfunc TestGood(t *testing.T) {\n\tif got := doSomething(); got != 5 {\n\t\tt.Errorf(\"got %d\", got)\n\t}\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main_test.go".to_string()], &[]).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() != Some("go-test-without-assertions")));
    }

    #[test]
    fn does_not_flag_a_non_test_function_named_test_something() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\nfunc TestingHelperNotATest() int {\n\treturn 1\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() != Some("go-test-without-assertions")));
    }

    #[test]
    fn finds_unreachable_code_after_a_throw_in_java() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[("Foo.java", "public class Foo {\n    void g() {\n        throw new RuntimeException(\"boom\");\n        System.out.println(\"dead\");\n    }\n}\n")]);
        let findings = run_ast_grep(dir.path(), &["Foo.java".to_string()], &[]).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.source.rule_id.as_deref() == Some("java-unreachable-code")),
            "got: {findings:#?}"
        );
    }

    #[test]
    fn does_not_flag_java_code_after_a_return_inside_an_if_block() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[("Foo.java", "public class Foo {\n    int k(int x) {\n        if (x > 0) {\n            return x;\n        }\n        return 0;\n    }\n}\n")]);
        let findings = run_ast_grep(dir.path(), &["Foo.java".to_string()], &[]).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() != Some("java-unreachable-code")));
    }

    #[test]
    fn java_string_identity_rule_checks_both_operands_and_excludes_null() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let source = r#"class Foo {
    void compare(String status) {
        boolean normal = status == "ready";
        boolean flipped = "ready" == status;
        boolean flippedNe = (("ready")) != status;
        boolean leftNull = (null) == "ready";
        boolean rightNull = "ready" != ((null));
        boolean nonLiteral = compute("ready") == status;
        boolean contents = "ready".equals(status);
    }
    String compute(String value) { return value; }
}"#;
        let dir = write_repo(&[("Foo.java", source)]);
        let findings = run_ast_grep(dir.path(), &["Foo.java".into()], &[]).unwrap();
        let lines: Vec<_> = findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some("java-string-equality-with-eq")
            })
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(lines, [3, 4, 5]);
    }

    #[test]
    fn finds_unreachable_code_after_exitprocess_in_kotlin() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[("Foo.kt", "class Foo {\n    fun h(x: Int) {\n        exitProcess(1)\n        println(\"dead2\")\n    }\n}\n")]);
        let findings = run_ast_grep(dir.path(), &["Foo.kt".to_string()], &[]).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.source.rule_id.as_deref() == Some("kotlin-unreachable-code")),
            "got: {findings:#?}"
        );
    }

    #[test]
    fn does_not_flag_kotlin_code_after_a_return_inside_an_if_block() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[("Foo.kt", "class Foo {\n    fun k(x: Int): Int {\n        if (x > 0) {\n            return x\n        }\n        return 0\n    }\n}\n")]);
        let findings = run_ast_grep(dir.path(), &["Foo.kt".to_string()], &[]).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() != Some("kotlin-unreachable-code")));
    }

    #[test]
    fn finds_a_java_test_with_no_assertions() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "FooTest.java",
            "import org.junit.Test;\n\npublic class FooTest {\n    @Test\n    public void testNothing() {\n        int x = doSomething();\n    }\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["FooTest.java".to_string()], &[]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("java-test-without-assertions")
        );
    }

    #[test]
    fn does_not_flag_a_java_test_with_a_real_assertion() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "FooTest.java",
            "import org.junit.Test;\nimport static org.junit.Assert.assertEquals;\n\npublic class FooTest {\n    @Test\n    public void testGood() {\n        assertEquals(5, doSomething());\n    }\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["FooTest.java".to_string()], &[]).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() != Some("java-test-without-assertions")));
    }

    #[test]
    fn finds_a_kotlin_test_with_no_assertions() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "FooTest.kt",
            "import org.junit.Test\n\nclass FooTest {\n    @Test\n    fun testNothing() {\n        val x = doSomething()\n    }\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["FooTest.kt".to_string()], &[]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("kotlin-test-without-assertions")
        );
    }

    #[test]
    fn does_not_flag_a_kotlin_test_with_a_real_assertion() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "FooTest.kt",
            "import org.junit.Test\nimport org.junit.Assert.assertEquals\n\nclass FooTest {\n    @Test\n    fun testGood() {\n        assertEquals(5, doSomething())\n    }\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["FooTest.kt".to_string()], &[]).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() != Some("kotlin-test-without-assertions")));
    }

    #[test]
    fn recognises_kotest_assertions_and_keeps_reporting_unchecked_tests() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let fixtures = [
            (
                "InfixTest.kt",
                "import org.junit.jupiter.api.Test\nimport io.kotest.matchers.shouldBe\n\n@Test\nfun validatesValue() { actual() shouldBe 42 }\n",
            ),
            (
                "CollectionTest.kt",
                r#"import org.junit.jupiter.api.Test
import io.kotest.matchers.collections.*

@Test
fun validatesOrder() {
    actual() shouldContainExactlyInAnyOrder listOf(1, 2)
}
"#,
            ),
            (
                "DotTest.kt",
                "import org.junit.jupiter.api.Test\nimport io.kotest.matchers.collections.shouldHaveSize\n\n@Test\nfun validatesSize() { actual().shouldHaveSize(1) }\n",
            ),
            (
                "ThrowableTest.kt",
                r#"import org.junit.jupiter.api.Test
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldNotThrowAny

@Test
fun validatesFailure() {
    shouldThrow<IllegalArgumentException> { actual() }
}

@Test
fun validatesSuccess() {
    shouldNotThrowAny { actual() }
}
"#,
            ),
            (
                "GroupedTest.kt",
                r#"import org.junit.jupiter.api.Test
import io.kotest.assertions.assertSoftly
import io.kotest.matchers.shouldBe

@Test
fun validatesGroup() {
    assertSoftly {
        actual() shouldBe 42
    }
}
"#,
            ),
            (
                "UnusedImportTest.kt",
                "import org.junit.jupiter.api.Test\nimport io.kotest.matchers.shouldBe\n\n@Test\nfun noAssertion() { actual() }\n",
            ),
            (
                "EmptyGroupTest.kt",
                "import org.junit.jupiter.api.Test\nimport io.kotest.assertions.assertSoftly\nimport io.kotest.matchers.shouldBe\n\n@Test\nfun noAssertion() { assertSoftly { actual() } }\n",
            ),
            (
                "LookalikeTest.kt",
                "import org.junit.jupiter.api.Test\n\ninfix fun Int.shouldBe(other: Int) = Unit\n\n@Test\nfun noAssertion() { 1 shouldBe 42 }\n",
            ),
            (
                "UnrelatedImportTest.kt",
                r#"import org.junit.jupiter.api.Test
import io.kotest.matchers.collections.shouldHaveSize

infix fun Int.shouldBe(other: Int) = Unit

@Test
fun noAssertion() { 1 shouldBe 42 }
"#,
            ),
            (
                "OperandTest.kt",
                "import org.junit.jupiter.api.Test\nimport io.kotest.matchers.shouldBe\n\n@Test\nfun noAssertion() { val shouldBe = 1; shouldBe plus 2 }\n",
            ),
        ];
        let dir = write_repo(&fixtures);
        let paths = fixtures
            .iter()
            .map(|(path, _)| path.to_string())
            .collect::<Vec<_>>();
        let findings = run_ast_grep(dir.path(), &paths, &[]).unwrap();
        let mut paths = findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some("kotlin-test-without-assertions")
            })
            .map(|finding| finding.location.path.as_str())
            .collect::<Vec<_>>();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "EmptyGroupTest.kt",
                "LookalikeTest.kt",
                "OperandTest.kt",
                "UnrelatedImportTest.kt",
                "UnusedImportTest.kt"
            ]
        );
    }

    #[test]
    fn finds_a_real_empty_error_check_in_go() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\nfunc doIt() error { return nil }\n\nfunc main() {\n\tif err := doIt(); err != nil {\n\t}\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("go-empty-error-check")
        );
    }

    #[test]
    fn does_not_flag_properly_handled_errors() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "main.go",
            "package main\n\nimport \"fmt\"\n\nfunc doIt() error { return nil }\n\nfunc main() {\n\tif err := doIt(); err != nil {\n\t\tfmt.Println(err)\n\t}\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn finds_a_real_bug_in_java() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "Sample.java",
            "public class Sample {\n    void run() {\n        try {\n            doThing();\n        } catch (Exception e) {\n        }\n    }\n    void doThing() {}\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["Sample.java".to_string()], &[]).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.source.rule_id.as_deref() == Some("java-empty-catch-block")),
            "got: {findings:#?}"
        );
    }

    #[test]
    fn finds_a_real_bug_in_kotlin() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[(
            "Sample.kt",
            "fun main() {\n    val s: String? = null\n    println(s!!.length)\n}\n",
        )]);
        let findings = run_ast_grep(dir.path(), &["Sample.kt".to_string()], &[]).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].source.rule_id.as_deref(),
            Some("kotlin-avoid-not-null-assertion")
        );
    }

    #[test]
    fn title_from_rule_id_is_human_readable() {
        assert_eq!(
            title_from_rule_id("go-no-self-comparison"),
            "Go No Self Comparison"
        );
    }

    #[test]
    fn rule_categories_reads_the_declared_category_for_every_builtin_rule() {
        let categories = rule_categories(&[RuleRoot::Embedded(&BUILTIN_RULES)]);
        assert_eq!(
            categories.get("go-no-self-comparison").map(String::as_str),
            Some("correctness")
        );
        assert_eq!(
            categories
                .get("kotlin-avoid-not-null-assertion")
                .map(String::as_str),
            Some("correctness")
        );
        assert_eq!(
            categories
                .get("go-hardcoded-credential")
                .map(String::as_str),
            Some("security")
        );
        assert!(categories.len() >= 33, "expected at least the 6 correctness + 27 security builtin rules to declare a category, got {}: {categories:?}", categories.len());
    }

    #[test]
    fn parse_rule_meta_defaults_kind_to_pattern_when_absent() {
        let meta = parse_rule_meta("id: some-rule\ncategory: correctness\n").unwrap();
        assert_eq!(meta.kind, "pattern");
    }

    #[test]
    fn parse_rule_meta_reads_an_explicit_kind() {
        let meta = parse_rule_meta("id: some-taint-rule\nkind: taint\n").unwrap();
        assert_eq!(meta.kind, "taint");
    }

    #[test]
    fn parse_rule_meta_reads_a_metadata_block() {
        let meta =
            parse_rule_meta("id: some-rule\nmetadata:\n  cwe: [\"CWE-79\"]\n  confidence: HIGH\n")
                .unwrap();
        let metadata = meta.metadata.expect("metadata block should parse");
        assert_eq!(metadata.cwe, vec!["CWE-79".to_string()]);
        assert_eq!(metadata.confidence.as_deref(), Some("HIGH"));
    }

    #[test]
    fn rule_metadata_only_contains_rules_that_declare_a_metadata_block() {
        let metadata = rule_metadata(&[RuleRoot::Embedded(&BUILTIN_RULES)]);
        let tls = metadata
            .get("go-tls-verification-disabled")
            .expect("Go TLS pattern should declare metadata");
        assert_eq!(tls.cwe, vec!["CWE-295".to_string()]);
        assert!(
            !metadata.contains_key("go-no-self-comparison"),
            "a rule with no metadata: block must not appear"
        );
    }

    #[test]
    fn metadata_flows_through_into_a_real_finding_via_the_meta_field() {
        if !ast_grep_available() {
            eprintln!("skipping: ast-grep not on PATH");
            return;
        }
        let dir = write_repo(&[("main.go", "package main\n\nimport \"crypto/tls\"\n\nfunc f() {\n\t_ = &tls.Config{InsecureSkipVerify: true}\n}\n")]);
        let findings = run_ast_grep(dir.path(), &["main.go".to_string()], &[]).unwrap();
        let finding = findings
            .iter()
            .find(|f| f.source.rule_id.as_deref() == Some("go-tls-verification-disabled"))
            .expect("Go TLS pattern should fire");
        let meta = finding
            .meta
            .as_ref()
            .expect("Go TLS pattern declares a metadata block");
        assert_eq!(
            meta.get("cwe")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str()),
            Some("CWE-295")
        );
    }

    #[test]
    fn semantic_rule_ids_reads_rules_declaring_semantic_true() {
        let ids = semantic_rule_ids(&[]);
        assert!(ids.contains("go-nested-loop-linear-search"));
        assert!(ids.contains("java-object-instantiation-in-loop"));
        assert!(ids.contains("go-unclosed-http-response-body"));
        assert!(ids.contains("go-checked-error-returned-nil"));
        assert!(
            !ids.contains("go-no-self-comparison"),
            "a plain rule with no semantic: true field must not be included"
        );
    }

    #[test]
    fn find_rule_definition_returns_a_builtin_rules_raw_yaml() {
        let def = find_rule_definition("go-no-self-comparison", &[])
            .expect("go-no-self-comparison is a builtin rule");
        assert_eq!(def.id, "go-no-self-comparison");
        assert_eq!(def.source_label, "builtin");
        assert_eq!(def.kind, "pattern");
        assert!(!def.semantic);
        assert!(
            def.yaml.contains("pattern: $A == $A"),
            "should return the rule's own raw YAML text, got:\n{}",
            def.yaml
        );
    }

    #[test]
    fn find_rule_definition_returns_none_for_an_unknown_id() {
        assert!(find_rule_definition("no-such-rule-id", &[]).is_none());
    }

    #[test]
    fn find_rule_definition_finds_a_registered_packs_rule_and_labels_it_by_pack_id() {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("acme-pack");
        std::fs::create_dir_all(&pack_dir).unwrap();
        std::fs::write(
            pack_dir.join("rulepack.yaml"),
            "id: acme-pack\nversion: \"1.0.0\"\n",
        )
        .unwrap();
        std::fs::write(pack_dir.join("custom-rule.yml"), "id: acme-custom-rule\nlanguage: Go\ncategory: design\nseverity: warning\nmessage: acme's own rule\nrule:\n  pattern: foo($X)\n").unwrap();
        let packs = vec![crate::rule_packs::ResolvedRulePack {
            id: "acme-pack".to_string(),
            local_path: pack_dir,
            trust: autoreview_schema::RulePackTrust::Full,
        }];

        let def =
            find_rule_definition("acme-custom-rule", &packs).expect("should find the pack's rule");
        assert_eq!(def.source_label, "acme-pack");
        assert_eq!(def.category, "design");
        assert!(def.yaml.contains("acme's own rule"));
    }

    #[test]
    fn a_rule_with_no_declared_category_falls_back_to_correctness() {
        let categories: HashMap<String, String> = HashMap::new();
        let metadata: HashMap<String, RuleMetadataBlock> = HashMap::new();
        let m = serde_json::json!({
            "ruleId": "some-undeclared-rule",
            "file": "a.go",
            "message": "m",
            "severity": "warning",
            "lines": "x",
            "range": {"start": {"line": 0, "column": 0}, "end": {"line": 0, "column": 1}}
        });
        let finding = match_to_finding(&m, &categories, &metadata, &HashMap::new()).unwrap();
        assert_eq!(finding.category, "correctness");
    }

    #[test]
    fn a_pack_sourced_rule_gets_its_pack_id_stamped_into_meta() {
        let categories: HashMap<String, String> = HashMap::new();
        let metadata: HashMap<String, RuleMetadataBlock> = HashMap::new();
        let pack_provenance: HashMap<String, String> =
            [("acme-no-println".to_string(), "acme-security".to_string())]
                .into_iter()
                .collect();
        let m = serde_json::json!({
            "ruleId": "acme-no-println",
            "file": "a.go",
            "message": "m",
            "severity": "warning",
            "lines": "x",
            "range": {"start": {"line": 0, "column": 0}, "end": {"line": 0, "column": 1}}
        });
        let finding = match_to_finding(&m, &categories, &metadata, &pack_provenance).unwrap();
        let meta = finding
            .meta
            .expect("expected meta to be populated with rulePackId");
        assert_eq!(
            meta.get("rulePackId").and_then(|v| v.as_str()),
            Some("acme-security")
        );
    }

    #[test]
    fn a_builtin_rule_gets_no_rule_pack_id_in_meta() {
        let categories: HashMap<String, String> = HashMap::new();
        let metadata: HashMap<String, RuleMetadataBlock> = HashMap::new();
        let pack_provenance: HashMap<String, String> =
            [("some-other-pack-rule".to_string(), "some-pack".to_string())]
                .into_iter()
                .collect();
        let m = serde_json::json!({
            "ruleId": "go-no-self-comparison",
            "file": "a.go",
            "message": "m",
            "severity": "warning",
            "lines": "x",
            "range": {"start": {"line": 0, "column": 0}, "end": {"line": 0, "column": 1}}
        });
        let finding = match_to_finding(&m, &categories, &metadata, &pack_provenance).unwrap();
        assert!(finding.meta.is_none());
    }
}
