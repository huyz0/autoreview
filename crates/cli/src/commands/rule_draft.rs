mod model;
mod reach;
pub(crate) mod saved;
mod suggest;
mod suggested_fix;

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use anyhow::{ensure, Context};
use autoreview_core::rule_factory::{rule_store_directory, validate_rule_path_id};
use autoreview_core::ResolvedRulePack;
use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{
    AgentFinding, Finding, Location, LocationRange, ReviewTarget, RuleDraft, RulePackManifest, RulePackTrust, Side,
};
use serde_yaml::Value;

use super::backend::{backend_available, build_backend};
use super::fix::take_saved_fix;
use super::history::history_dir_for;
use super::replay::rule::Tool;
use super::revision::{checkout_snapshot, resolve_commit};
use super::rules::{resolved_packs_for_mining, standard_model_for, validate_rule_file};
use model::{readable, Author, Inexpressible, Proposal};
pub(crate) use suggest::{can_test_rules, rule_language, Suggester, TestedRule};
use suggested_fix::SuggestedFix;

const MAX_PROPOSAL_BYTES: usize = 32_768;
const MAX_CONTEXT_CHARS: usize = 8_000;

pub(crate) fn run(
    repo: &Path,
    finding_id: &str,
    fixed: Option<&str>,
    proposal: Option<&Path>,
    run: Option<&str>,
    invariant: Option<&str>,
) -> anyhow::Result<()> {
    ensure!(
        finding_id
            .strip_prefix("f-")
            .is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())),
        "expected a finding ID such as f-0123456789abcdef"
    );
    let history = history_dir_for(repo);
    let (mut finding, target, run_id) = saved::find_reported(repo, &history, finding_id, run)?
        .with_context(|| format!("no surfaced finding '{finding_id}' in retained reports, and no rule in {} for it", saved::FOLDER))?;
    if let (None, Err(err)) = (fixed, take_saved_fix(&history.join("runs").join(&run_id), &mut finding)) {
        println!("The fix that was saved for this finding is not used: {err:#}");
    }
    let invariant_record = invariant.map(|id| super::invariants::saved::saved_candidate(repo, id)).transpose()?;
    let bad_commit = resolve_commit(repo, finding_commit(&finding.location, &target)?).context("the commit that was reviewed isn't in this clone, fetch it first")?;
    let bad = checkout_snapshot(repo, &bad_commit)?;
    let fixed = fixed
        .map(|reference| resolve_commit(repo, reference))
        .transpose()?;
    let clean = fixed
        .as_deref()
        .map(|commit| checkout_snapshot(repo, commit))
        .transpose()?;
    let path = &finding.location.path;
    if let Some(record) = &invariant_record {
        ensure!(record.conditions.applies_to(path)?, "reported path '{path}' is outside the invariant's scope");
    }
    let language = rule_language(path).context("rules can't be written for the language of this file")?;
    let bad_source = source_at(bad.path(), path, language)?;
    let clean_source = clean
        .as_ref()
        .map(|dir| source_at(dir.path(), path, language))
        .transpose()?;
    let (suggested, mut why_none) = if fixed.is_some() { (None, None) } else {
        match SuggestedFix::build(repo, &bad_commit, &finding, language) {
            Ok(suggested) => (Some(suggested), None),
            Err(why) => (None, Some(why)),
        }
    };
    let case = Case {
        repo,
        commit: &bad_commit,
        finding: &finding,
        language,
        root: bad.path(),
        clean: clean.as_ref().map(|dir| dir.path()),
        suggested,
    };
    // One that the review tested, so that it needs no model again.
    // The one in the repository is the same, or the user edited it.
    let is_given = proposal.is_some() || invariant.is_some();
    let in_repo = if is_given { None } else { saved::load_for(repo, finding_id, RuleDraft::of(&finding).as_ref())? };
    let folder = in_repo.as_ref().map(|saved| saved.folder());
    let edited = in_repo.as_ref().filter(|saved| saved.is_edited()).map(|saved| saved.folder());
    let saved = in_repo.map(|saved| saved.draft).or(RuleDraft::of(&finding)).filter(|_| !is_given);
    let saved = match saved.map(|saved| case.recheck(&saved)) {
        // A new one isn't what someone wants who works on this one.
        Some(Err(why)) if edited.is_some() => return Err(why.context(format!("the edited rule in {} does not pass", edited.unwrap_or_default()))),
        Some(Err(why)) => {
            println!("The rule that the review drafted no longer passes: {why:#}. Asking for a new one.");
            None
        }
        Some(Ok(checked)) => {
            folder.iter().for_each(|folder| println!("Took the {}rule from {folder}.", if edited.is_some() { "edited " } else { "" }));
            Some(checked)
        }
        None => None,
    };
    let (draft, tested_on) = match (proposal, saved) {
        (Some(path), _) => {
            let yaml = std::fs::read_to_string(path).with_context(|| format!("read proposal {}", path.display()))?;
            case.check(&Proposal { yaml, fix: None })?
        }
        (None, Some(checked)) => checked,
        (None, None) => {
            let config = autoreview_core::load_config(&repo.join(".autoreview/config.yaml"))?;
            let kind = config.agents.backend;
            ensure!(backend_available(kind, &config), "no configured agent backend is available. Run autoreview doctor or pass --proposal");
            let fixed_code = clean_source.as_deref().or(case.suggested.as_ref().map(|fix| fix.source.as_str()));
            let mut evidence = prompt_evidence(&finding, language, &bad_source, fixed_code);
            if let Some(record) = &invariant_record {
                evidence["invariant"] = serde_json::json!({"id": invariant, "rule": record.rule, "conditions": record.conditions});
            }
            let backend = build_backend(kind, &config);
            let author = Author { backend: backend.as_ref(), model: standard_model_for(kind, &config), deadline: None, is_wanted: true, writes_fix: case.needs_fix() };
            // A rule that is only untested on fixed code, as the model's fix
            // can't be used, is better than none for someone who asked for it.
            let mut untested = None;
            let packs = resolved_packs_for_mining(repo);
            let check = |proposal: &Proposal| {
                let checked = case.check(proposal)?;
                ensure_new(&checked.0.id, repo, &packs)?;
                Ok(checked)
            };
            let written = author.write(&evidence, &mut |proposal| {
                untested = None;
                check(proposal).inspect_err(|why: &anyhow::Error| {
                    if why.is::<UnusableFix>() {
                        let without = Proposal { yaml: proposal.yaml.clone(), fix: None };
                        let why = why.chain().skip(1).map(ToString::to_string).collect::<Vec<_>>().join(": ");
                        untested = check(&without).ok().map(|checked| (checked, readable(anyhow::anyhow!(why))));
                    }
                })
            });
            match (written.0, untested) {
                (Ok(checked), _) => checked,
                (Err(err), Some((checked, why))) if !err.is::<Inexpressible>() => {
                    why_none = Some(why);
                    checked
                }
                (Err(why), _) => return Err(why),
            }
        }
    };
    let label = format!("draft-{finding_id}");
    let evidence = serde_json::json!({
        "findingId": finding_id,
        "runId": run_id,
        "invariantId": invariant,
        "ruleId": draft.id,
        "ruleKind": draft.kind,
        "validation": match (&fixed, &tested_on) {
            (Some(_), _) => "positive-and-negative",
            (None, TestedOn::Nothing) => "positive-only",
            (None, _) => "positive-and-suggested-fix",
        },
        "suggestedFix": match &tested_on {
            TestedOn::OwnFix(patch) => Some(patch),
            _ => None,
        },
        "reportedCommit": bad_commit,
        "fixedCommit": fixed,
        "location": {"path": path, "range": finding.location.range},
    });
    let output = save_pack(repo, &label, &draft, finding_id, &evidence)?;
    println!(
        "Drafted {} rule '{}' from {}:{}.",
        draft.kind, draft.id, path, finding.location.range.start_line
    );
    if let Some(fixed) = fixed {
        println!("Verified the reported lines and checked the fixed file at {fixed}.");
    } else if tested_on != TestedOn::Nothing {
        println!("Verified the reported lines. With the suggested fix, the rule no longer reports them. That fix is a suggestion: pass --fixed <commit> to check a real one.");
        if let TestedOn::OwnFix(_) = tested_on {
            println!("The model wrote that fix together with the rule. It is in evidence.json.");
        }
    } else {
        if let Some(why) = why_none {
            println!("No fixed code to test the rule on: {why:#}. Pass --fixed <commit> once the finding is fixed.");
        }
        println!("Verified the reported lines. Fixed-file evidence was not supplied.");
    }
    println!("{}", reach::describe(&draft, language, &finding.location, bad.path()));
    println!("Unregistered draft pack: {}", output.display());
    println!("Stage it with `autoreview rules packs add --shadow \"{}\"` after reviewing the evidence.", output.strip_prefix(repo.canonicalize()?).unwrap_or(&output).display());
    Ok(())
}

fn finding_commit<'a>(location: &Location, target: &'a ReviewTarget) -> anyhow::Result<&'a str> {
    let commits = target
        .commits
        .as_ref()
        .context("the report does not record exact Git commits")?;
    Ok(match location.side {
        Side::Old => &commits.base,
        Side::New => &commits.head,
    })
}

fn source_at(root: &Path, path: &str, language: Language) -> anyhow::Result<String> {
    let requested = root.join(path);
    ensure!(
        !path.is_empty()
            && Path::new(path)
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "invalid source path in report"
    );
    ensure!(
        requested
            .symlink_metadata()
            .is_ok_and(|meta| meta.is_file())
            && requested.canonicalize()?.starts_with(root.canonicalize()?),
        "'{path}' is not a regular source file in the snapshot"
    );
    let source = std::fs::read_to_string(&requested)?;
    ensure!(
        parser_for(language)
            .and_then(|mut parser| parser.parse(&source, None))
            .is_some_and(|tree| !tree.root_node().has_error()),
        "could not parse '{path}' in the snapshot"
    );
    Ok(source)
}

fn evidence_excerpt(source: &str, start_line: u32) -> String {
    let skip = start_line.saturating_sub(1).saturating_sub(30) as usize;
    let excerpt = source
        .lines()
        .skip(skip)
        .take(70)
        .collect::<Vec<_>>()
        .join("\n");
    excerpt.chars().take(MAX_CONTEXT_CHARS).collect()
}

fn prompt_evidence(
    finding: &Finding,
    language: Language,
    bad: &str,
    clean: Option<&str>,
) -> serde_json::Value {
    let line = finding.location.range.start_line;
    serde_json::json!({
        "title": finding.title.chars().take(500).collect::<String>(),
        "message": finding.message.chars().take(2500).collect::<String>(),
        "category": finding.category,
        "language": format!("{language:?}"),
        "path": finding.location.path,
        "reportedLine": line,
        "excerptStartLine": line.saturating_sub(30).max(1),
        "reportedCode": evidence_excerpt(bad, line),
        "fixedCode": clean.map(|source| evidence_excerpt(source, line)),
    })
}

/// A finding, and what a rule for it is tested on.
struct Case<'a> {
    repo: &'a Path,
    commit: &'a str,
    finding: &'a Finding,
    language: Language,
    /// A checkout of `commit`.
    root: &'a Path,
    /// A checkout of a commit that fixed the finding.
    clean: Option<&'a Path>,
    suggested: Option<SuggestedFix>,
}

/// The patch that came with a rule can't be applied. Says nothing about the rule.
#[derive(Debug)]
struct UnusableFix;

impl std::fmt::Display for UnusableFix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no test on fixed code")
    }
}

/// The fixed code that a rule passed on.
#[derive(Debug, PartialEq)]
enum TestedOn {
    Nothing,
    Commit,
    SuggestedFix,
    /// The patch that came with the rule.
    OwnFix(String),
}

impl Case<'_> {
    /// Whether a fix has to come with the rule. For code that is gone, there
    /// is nothing to apply it to.
    fn needs_fix(&self) -> bool {
        self.clean.is_none() && self.suggested.is_none() && self.finding.location.side == Side::New
    }

    /// Tests a rule again that passed before. A model that reports the finding
    /// again can suggest no fix or a worse one, and then the earlier one counts.
    fn recheck(&self, saved: &RuleDraft) -> anyhow::Result<(Draft, TestedOn)> {
        let proposal = Proposal { yaml: saved.yaml.clone(), fix: saved.fix.clone() };
        let checked = self.check(&proposal);
        if checked.is_ok() || self.clean.is_some() || self.suggested.is_none() || saved.fix.is_none() {
            return checked;
        }
        Case { suggested: None, ..*self }.check(&proposal)
    }

    fn check(&self, proposal: &Proposal) -> anyhow::Result<(Draft, TestedOn)> {
        let draft = prepare(&proposal.yaml, self.finding, self.language)?;
        let staging = tempfile::tempdir()?;
        let pack = write_pack(staging.path(), "rule-draft", &draft, &self.finding.id)?;
        let own;
        let (fixed, tested_on) = match (self.clean, &self.suggested, &proposal.fix) {
            (Some(clean), ..) => (FixedCode::Commit(clean), TestedOn::Commit),
            (None, Some(fix), _) => (FixedCode::Suggested(fix), TestedOn::SuggestedFix),
            (None, None, Some(patch)) if self.needs_fix() => {
                own = SuggestedFix::from_patch(self.repo, self.commit, self.finding, self.language, patch, false).context(UnusableFix)?;
                (FixedCode::Suggested(&own), TestedOn::OwnFix(patch.clone()))
            }
            (None, None, _) => (FixedCode::None, TestedOn::Nothing),
        };
        verify(&draft, &pack, &self.finding.location, self.root, fixed)?;
        Ok((draft, tested_on))
    }
}

/// A new rule can't be added if one of the registered packs or of this
/// repository has its ID.
fn ensure_new(id: &str, repo: &Path, packs: &[ResolvedRulePack]) -> anyhow::Result<()> {
    if let Some(rule) = autoreview_core::find_rule_definition(id, packs) {
        anyhow::bail!("the rule pack '{}' already has a rule '{id}'", rule.source_label);
    }
    let is_known = autoreview_core::discover_shadow_rule_files(repo).iter().any(|file| file.path.file_stem().is_some_and(|stem| stem == id));
    ensure!(!is_known, "this repository already has a rule '{id}'");
    Ok(())
}

struct Draft {
    yaml: String,
    id: String,
    kind: String,
    emitted_id: String,
}

fn string_field<'a>(rule: &'a Value, name: &str) -> anyhow::Result<&'a str> {
    rule.get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .with_context(|| format!("rule requires a nonempty '{name}'"))
}

fn prepare(yaml: &str, finding: &Finding, language: Language) -> anyhow::Result<Draft> {
    ensure!(
        yaml.len() <= MAX_PROPOSAL_BYTES,
        "rule proposal exceeds {MAX_PROPOSAL_BYTES} bytes"
    );
    let (id, kind) = validate_rule_file(yaml)?;
    validate_rule_path_id(&id)?;
    ensure!(
        autoreview_core::find_rule_definition(&id, &[]).is_none()
            && autoreview_core::rust_review_rule(&id).is_none(),
        "rule '{id}' is already built in"
    );
    let rule: Value = serde_yaml::from_str(yaml)?;
    let expected_language =
        if language == Language::Tsx && matches!(kind.as_str(), "taint" | "call-sequence") {
            Language::TypeScript
        } else {
            language
        };
    ensure!(
        string_field(&rule, "language")? == format!("{expected_language:?}"),
        "proposal language does not match the finding, it has to be {expected_language:?}"
    );
    ensure!(
        string_field(&rule, "category")? == finding.category,
        "proposal category does not match the finding, it has to be {}", finding.category
    );
    ensure!(
        matches!(
            string_field(&rule, "severity")?,
            "error" | "warning" | "info" | "hint"
        ),
        "invalid proposal severity"
    );
    string_field(&rule, "message")?;
    ensure!(
        rule.get("fix").is_none(),
        "rule drafts may detect issues only; remove the fix field"
    );
    for field in ["files", "ignores"] {
        ensure!(rule.get(field).is_none(), "a rule draft must hold for every file; remove the {field} field");
    }
    let emitted_id = if kind == "threshold" {
        // Any fix that makes the code shorter would seem to prove it.
        ensure!(finding.category == "design", "a threshold only fits a finding about design");
        string_field(&rule, "metric")?.to_owned()
    } else {
        id.clone()
    };
    Ok(Draft {
        yaml: serde_yaml::to_string(&rule)?,
        id,
        kind,
        emitted_id,
    })
}

fn write_pack(
    dir: &Path,
    label: &str,
    draft: &Draft,
    finding_id: &str,
) -> anyhow::Result<ResolvedRulePack> {
    let manifest = RulePackManifest {
        id: label.to_owned(),
        version: "0.1.0".into(),
        description: format!("Drafted from {finding_id}"),
    };
    std::fs::write(dir.join("rulepack.yaml"), serde_yaml::to_string(&manifest)?)?;
    std::fs::write(dir.join("rule.yaml"), &draft.yaml)?;
    Ok(ResolvedRulePack {
        id: label.to_owned(),
        local_path: dir.to_owned(),
        trust: RulePackTrust::Full,
    })
}

fn save_pack(
    repo: &Path,
    label: &str,
    draft: &Draft,
    finding_id: &str,
    evidence: &serde_json::Value,
) -> anyhow::Result<PathBuf> {
    let parent = rule_store_directory(repo, &["drafts"])?;
    let dir = tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(parent)?;
    let pack_label = dir
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid draft directory")?;
    write_pack(dir.path(), pack_label, draft, finding_id)?;
    std::fs::write(
        dir.path().join("evidence.json"),
        serde_json::to_vec_pretty(evidence)?,
    )?;
    Ok(dir.keep())
}

fn scan(
    draft: &Draft,
    pack: &ResolvedRulePack,
    root: &Path,
    path: &str,
) -> anyhow::Result<Vec<AgentFinding>> {
    let paths = [path.to_string()];
    let packs = std::slice::from_ref(pack);
    let tool = match draft.kind.as_str() {
        "pattern" => Tool::AstGrep,
        "threshold" => Tool::AutoreviewComplexity,
        _ => Tool::AutoreviewDataflow,
    };
    let ids = BTreeSet::from([draft.id.clone(), draft.emitted_id.clone()]);
    let findings = tool.scan_with_packs(root, &paths, &ids, packs)?;
    Ok(findings
        .into_iter()
        .filter(|item| {
            item.location.path == path
                && item.source.rule_id.as_deref() == Some(draft.emitted_id.as_str())
                && item
                    .meta
                    .as_ref()
                    .and_then(|meta| meta.get("rulePackId"))
                    .and_then(|value| value.as_str())
                    == Some(pack.id.as_str())
        })
        .map(|mut item| {
            // A match that ends with a newline ends at the start of the next line.
            let range = &mut item.location.range;
            if range.end_col == Some(1) {
                range.end_line = range.end_line.map(|end| (end - 1).max(range.start_line));
                range.end_col = None;
            }
            item
        })
        .collect())
}

fn verify(
    draft: &Draft,
    pack: &ResolvedRulePack,
    location: &Location,
    bad: &Path,
    fixed: FixedCode<'_>,
) -> anyhow::Result<()> {
    let found = scan(draft, pack, bad, &location.path).context("reported revision could not be verified")?;
    let target = location.range;
    if !found.iter().any(|finding| overlaps(finding.location.range, target)) {
        let lines: Vec<_> = found.iter().take(5).map(|finding| finding.location.range.start_line.to_string()).collect();
        let instead = if lines.is_empty() { "it matches nothing in the file".into() } else { format!("it matches line {}", lines.join(", ")) };
        anyhow::bail!("the draft did not reproduce the reported lines {} to {}: {instead}", target.start_line, target.end_line.unwrap_or(target.start_line));
    }
    match fixed {
        FixedCode::None => {}
        FixedCode::Commit(clean) => ensure!(
            scan(draft, pack, clean, &location.path).context("fixed revision could not be verified")?.is_empty(),
            "the draft still matches the supplied fixed file"
        ),
        FixedCode::Suggested(fix) => {
            let ranges = |findings: Vec<AgentFinding>| findings.iter().map(|finding| finding.location.range).collect::<Vec<_>>();
            let left = ranges(scan(draft, pack, fix.checkout(), &location.path).context("the suggested fix could not be verified")?);
            if let Some(line) = fix.remaining(location, &ranges(found), &left) {
                anyhow::bail!("the draft still matches line {line} of the file after the suggested fix");
            }
        }
    }
    Ok(())
}

fn overlaps(a: LocationRange, b: LocationRange) -> bool {
    a.start_line <= b.end_line.unwrap_or(b.start_line) && b.start_line <= a.end_line.unwrap_or(a.start_line)
}

/// What a rule must not report.
enum FixedCode<'a> {
    None,
    /// The reported file there.
    Commit(&'a Path),
    /// The reported place. The problem may also be elsewhere in the file.
    Suggested(&'a SuggestedFix),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(path: &str, line: u32, category: &str) -> Finding {
        serde_json::from_value(serde_json::json!({
            "id": "f-0123456789abcdef",
            "fingerprints": {"primary": "x"},
            "source": {"kind": "agent", "tool": "reviewer"},
            "category": category, "severity": "medium", "confidence": 0.9,
            "title": "Inspect this finding", "message": "Check the evidence.",
            "location": {"path": path, "range": {"startLine": line}, "side": "new", "snippet": ""}
        }))
        .unwrap()
    }

    #[test]
    fn replays_native_dsl_kinds_with_candidate_provenance() {
        let cases = [
            (
                "sample.rs", Language::Rust, "design", 1,
                "fn work() {\n    let _status = true;\n    let _done = false;\n}\n",
                "fn work() {}\n",
                "kind: threshold\nmetric: long-method\nthreshold: 2\n",
            ),
            (
                "flow.go", Language::Go, "security", 10,
                "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\nfunc f() {\n\tv := os.Getenv(\"WORKER_INPUT\")\n\tfmt.Println(v)\n}\n",
                "package main\n\nimport \"fmt\"\n\nfunc f() {\n\tfmt.Println(\"fixed\")\n}\n",
                "kind: taint\nsources: [{call: Getenv}]\nsinks: [{call: Println}]\n",
            ),
            (
                "Gate.java", Language::Java, "correctness", 4,
                "class Gate {\nvoid test() {\nopen();\nreturn;\n}\nvoid open() {}\nvoid close() {}\n}\n",
                "class Gate {\nvoid test() {\nopen();\nclose();\nreturn;\n}\nvoid open() {}\nvoid close() {}\n}\n",
                "kind: call-sequence\nafter: [{call: open}]\nunless: [{call: close}]\ncheckBeforeReturn: true\n",
            ),
        ];
        for (path, language, category, line, bad, clean, body) in cases {
            let location = finding(path, line, category);
            let yaml = format!("id: test-generalized-rule\nlanguage: {language:?}\ncategory: {category}\nseverity: warning\nmessage: Draft\n{body}");
            let draft = prepare(&yaml, &location, language).unwrap();
            let root = tempfile::tempdir().unwrap();
            let fixed = tempfile::tempdir().unwrap();
            let pack = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join(path), bad).unwrap();
            std::fs::write(fixed.path().join(path), clean).unwrap();
            let pack = write_pack(pack.path(), "test-pack", &draft, &location.id).unwrap();
            verify(
                &draft,
                &pack,
                &location.location,
                root.path(),
                FixedCode::Commit(fixed.path()),
            )
            .unwrap_or_else(|err| {
                let matches = scan(&draft, &pack, root.path(), path).unwrap();
                panic!(
                    "{} draft failed verification: {err:#}, matches: {matches:#?}",
                    draft.kind
                );
            });
        }
    }

    #[test]
    fn a_suggested_fix_shows_what_a_rule_must_leave_alone() {
        if !std::process::Command::new("ast-grep").arg("--version").output().is_ok_and(|output| output.status.success()) {
            return;
        }
        // The same mistake stands in `a` (line 4), which the finding is about, and in `b`.
        let source = "package p\n\nfunc a(s []int) int {\n\treturn s[len(s)]\n}\n\nfunc b(s []int) int {\n\treturn s[len(s)]\n}\n";
        let repo = autoreview_test_support::init_repo(&[("p.go", source), ("p_test.go", source), ("q.go", "package p\n\nfunc c(s []int) int {\n\treturn s[len(s)]\n}\n")]);
        let commit = resolve_commit(repo.path(), "HEAD").unwrap();
        let fix = |new: &str| format!("--- a/p.go\n+++ b/p.go\n@@ -90,3 +90,3 @@\n func a(s []int) int {{\n-\treturn s[len(s)]\n{new} }}\n");
        let too_broad = "rule: {pattern: \"$A[$$$]\"}\n";
        let right = "rule: {pattern: \"$A[len($A)]\"}\n";
        // Matches here end with the newline.
        let includes = autoreview_test_support::init_repo(&[("p.c", "#include <bad.h>\n#include <bad.h>\n#include <x.h>\n#include <bad2.h>\n")]);
        let head = resolve_commit(includes.path(), "HEAD").unwrap();
        for (line, patch, elsewhere) in [
            (1, "@@ -1,3 +1,3 @@\n-#include <bad.h>\n+#include <good.h>\n #include <bad.h>\n #include <x.h>\n", "p.c:2\n  p.c:4"),
            (2, "@@ -1,3 +1,3 @@\n #include <bad.h>\n-#include <bad.h>\n+#include <good.h>\n #include <x.h>\n", "p.c:1\n  p.c:4"),
            // Whichever of two equal lines goes, the other one stays.
            (1, "@@ -1,3 +1,2 @@\n-#include <bad.h>\n #include <bad.h>\n #include <x.h>\n", "p.c:2\n  p.c:4"),
            (2, "@@ -1,3 +1,2 @@\n #include <bad.h>\n-#include <bad.h>\n #include <x.h>\n", "p.c:1\n  p.c:4"),
        ] {
            let mut finding = finding("p.c", line, "correctness");
            finding.suggestion = Some(serde_json::from_value(serde_json::json!({"description": "d", "patch": format!("--- a/p.c\n+++ b/p.c\n{patch}"), "safety": "needs-review"})).unwrap());
            let fix = SuggestedFix::build(includes.path(), &head, &finding, Language::C).unwrap();
            let draft = prepare("id: bad-include\nlanguage: C\ncategory: correctness\nseverity: warning\nmessage: m\nrule: {kind: preproc_include, regex: bad}\n", &finding, Language::C).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let pack = write_pack(dir.path(), "test-pack", &draft, &finding.id).unwrap();
            verify(&draft, &pack, &finding.location, includes.path(), FixedCode::Suggested(&fix)).unwrap_or_else(|err| panic!("{patch}: {err:#}"));
            let reach = reach::describe(&draft, Language::C, &finding.location, includes.path());
            assert!(reach.ends_with(elsewhere), "{reach}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("q.go", repo.path().join("link.go")).unwrap();
            repo.commit(&[("other.txt", "")], "link");
        }
        for (patch, body, expected) in [
            // The place in `b` is no reason to refuse the rule.
            (fix("+\treturn s[len(s)-1]\n"), right, Ok(())),
            // Longer and shorter fixes move the rest of the file.
            (fix("+\tif len(s) == 0 {\n+\t\treturn 0\n+\t}\n+\treturn s[len(s)-1]\n"), right, Ok(())),
            (fix("+\treturn s[len(s)-1]\n"), too_broad, Err("still matches line 4 ")),
            (fix("+\tn := 0\n+\treturn s[len(s)-1+n]\n"), too_broad, Err("still matches line 5 ")),
            // The reported line stays, and the rule doesn't see what fixes it.
            ("--- a/p.go\n+++ b/p.go\n@@ -3,2 +3,3 @@\n func a(s []int) int {\n+\ts = append(s, 0)[:len(s)]\n \treturn s[len(s)]\n".into(), right, Err("still matches line 5 ")),
            // The fix brings the mistake to another line.
            (fix("+\tt := s\n+\t_ = t[len(t)]\n+\treturn 0\n"), right, Err("still matches line 5 ")),
            ("--- a/p.go\n+++ b/p.go\n@@ -3 +2,0 @@\n-\treturn s[len(s)]\n".into(), right, Err("2 times")),
            (fix("+\treturn s[len(s)-1\n"), right, Err("breaks the file")),
            ("--- a/q.go\n+++ b/q.go\n@@ -1 +1 @@\n-package p\n+package q\n".into(), right, Err("not only p.go")),
        ] {
            let mut finding = finding("p.go", 4, "correctness");
            finding.suggestion = Some(serde_json::from_value(serde_json::json!({"description": "d", "patch": patch, "safety": "needs-review"})).unwrap());
            let yaml = format!("id: index-is-length\nlanguage: Go\ncategory: correctness\nseverity: warning\nmessage: m\n{body}");
            let result = SuggestedFix::build(repo.path(), &commit, &finding, Language::Go).and_then(|fix| {
                let draft = prepare(&yaml, &finding, Language::Go)?;
                let dir = tempfile::tempdir()?;
                let pack = write_pack(dir.path(), "test-pack", &draft, &finding.id)?;
                verify(&draft, &pack, &finding.location, repo.path(), FixedCode::Suggested(&fix))?;
                let reach = reach::describe(&draft, Language::Go, &finding.location, repo.path());
                assert!(reach.contains("4 other place(s)") && reach.contains("  p.go:8\n  p_test.go:4\n") && reach.ends_with("q.go:4"), "{reach}");
                Ok(())
            });
            match expected {
                Ok(()) => result.unwrap_or_else(|err| panic!("{patch}: {err:#}")),
                Err(why) => {
                    let err = format!("{:#}", result.expect_err(&patch));
                    assert!(err.contains(why), "{patch}: {err}");
                }
            }
        }
    }

    #[test]
    fn only_a_place_that_the_fix_left_alone_may_still_match() {
        let python = "import os\n\ndef a():\n    x = 1\n    y = 2\n    return x\n\ndef b():\n    return 0\n";
        let repo = autoreview_test_support::init_repo(&[("a.py", python), ("crlf.py", &python.replace('\n', "\r\n"))]);
        let commit = resolve_commit(repo.path(), "HEAD").unwrap();
        let range = |start_line, end| LocationRange { start_line, end_line: Some(end), ..Default::default() };
        let b = range(8, 9);
        for (line, patch, after, expected) in [
            // The function that lost its last or first line is still the reported one.
            (6, " def a():\n     x = 1\n     y = 2\n-    return x\n", vec![range(3, 5), range(7, 8)], Some(3)),
            (6, " def a():\n     x = 1\n     y = 2\n-    return x\n", vec![range(7, 8)], None),
            (4, " def a():\n-    x = 1\n+    x = 3\n     y = 2\n", vec![range(3, 6), b], Some(3)),
            (1, "-import os\n+import re\n+import sys\n \n def a():\n", vec![range(4, 7), range(9, 10)], None),
            (1, "-import os\n \n def a():\n", vec![range(2, 5), range(7, 8)], None),
            // The same lines, but more or less of them than before.
            (1, "-import os\n+import re\n \n def a():\n", vec![range(8, 8)], Some(8)),
            (1, "-import os\n+import re\n \n def a():\n", vec![range(8, 99)], Some(8)),
        ] {
            for (path, ending) in [("a.py", "\n"), ("crlf.py", "\r\n")] {
                let mut finding = finding(path, line, "correctness");
                let patch = format!("--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n{}", patch.replace('\n', ending));
                finding.suggestion = Some(serde_json::from_value(serde_json::json!({"description": "d", "patch": patch, "safety": "needs-review"})).unwrap());
                let fix = SuggestedFix::build(repo.path(), &commit, &finding, Language::Python).unwrap();
                assert_eq!(fix.remaining(&finding.location, &[range(3, 6), b], &after), expected, "{patch}");
            }
        }
    }

    #[test]
    fn a_suggested_fix_that_shows_nothing_is_not_used() {
        let repo = autoreview_test_support::init_repo(&[("a.go", "package a\n")]);
        let commit = resolve_commit(repo.path(), "HEAD").unwrap();
        let patch = "--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-package a\n+package b\n";
        let why = |change: serde_json::Value| {
            let mut value = serde_json::to_value(finding("a.go", 1, "correctness")).unwrap();
            value["suggestion"] = serde_json::json!({"description": "d", "patch": patch, "safety": "needs-review"});
            for (key, field) in change.as_object().unwrap() {
                value[key] = field.clone();
            }
            let finding: Finding = serde_json::from_value(value).unwrap();
            SuggestedFix::build(repo.path(), &commit, &finding, Language::Go).err().map(|err| format!("{err:#}")).unwrap_or_default()
        };
        assert_eq!(why(serde_json::json!({})), "");
        assert!(why(serde_json::json!({"suggestion": null})).contains("no suggested patch"));
        assert!(why(serde_json::json!({"meta": {"fixVerification": {"label": "rejected", "checks": []}}})).contains("failed a check"));
        let old = serde_json::json!({"path": "a.go", "range": {"startLine": 1}, "snippet": "", "side": "old"});
        assert!(why(serde_json::json!({"location": old})).contains("before the change"));
    }

    #[test]
    fn a_draft_can_not_be_tied_to_files_or_to_a_size() {
        let rule = |extra: &str| format!("id: sample-rule\nlanguage: Go\ncategory: correctness\nseverity: warning\nmessage: m\n{extra}");
        let error = |yaml: &str, category: &str| prepare(yaml, &finding("a.go", 1, category), Language::Go).err().map(|err| format!("{err:#}")).unwrap_or_default();
        let pattern = "rule: {pattern: f()}\n";
        assert_eq!(error(&rule(pattern), "correctness"), "");
        assert!(error(&rule(&format!("{pattern}files: [\"a/**\"]\n")), "correctness").contains("remove the files field"));
        assert!(error(&rule(&format!("{pattern}ignores: [\"b/**\"]\n")), "correctness").contains("remove the ignores field"));
        let size = rule("kind: threshold\nmetric: long-method\nthreshold: 2\n");
        assert!(error(&size, "correctness").contains("only fits a finding about design"));
        assert_eq!(error(&size.replace("category: correctness", "category: design"), "design"), "");
    }
}
