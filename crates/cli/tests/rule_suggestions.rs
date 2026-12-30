//! A review that suggests a fixed rule for a finding of the model, with a
//! scripted `claude` on PATH standing in for the model.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;

use assert_cmd::Command;
use autoreview_test_support::{init_repo, TestRepo};
use serde_json::Value;

/// Reports line 2 of each changed file. As a rule for it, the first answer
/// matches nothing, and the second one is right. `MODE` changes that. Logs what
/// it is asked.
const FAKE_CLAUDE: &str = r##"#!/usr/bin/env python3
import json, os, sys

if "--version" in sys.argv:
    print("2.1.0 (fake)")
    sys.exit(0)
system = sys.argv[sys.argv.index("--append-system-prompt") + 1] if "--append-system-prompt" in sys.argv else ""
prompt = sys.stdin.read()
mode = os.environ["MODE"]
rule = """id: copy-onto-itself
language: JavaScript
category: correctness
severity: warning
message: The source and the target are the same
rule:
  pattern: %s($A, $A)
"""
if "Draft one Autoreview YAML rule" in prompt:
    with open(os.environ["ASKED"], "a") as log:
        log.write("again\n" if "it matches nothing in the file" in prompt else "first\n")
    fix = "```diff\n--- a/copy.js\n+++ b/copy.js\n@@ -90,3 +90,3 @@\n export function save(from, to) {\n-  copyAll(from, from);\n+  copyAll(from, to);\n }\n```\n" if "marked diff" in prompt else ""
    if "copy2.js" in prompt:
        fix = fix.replace("copy.js", "copy2.js")
    if mode in ("bad-diff", "withdrawn"):
        fix = fix.replace("save(from, to)", "save(from,to)")
    if mode == "hidden":
        fix = fix.replace("to);\n }", "to); // \x1b[2J\n }")
    text = fix + "```yaml\n" + rule % ("copyAll" if "matches nothing" in prompt or mode in ("bad-diff", "old-side", "taken", "withdrawn") else "other") + "```"
    if mode in ("own patch", "hidden title"):
        text = "```yaml\n" + rule % "copyAll" + "```" if mode == "own patch" else text.replace("other(", "copyAll(")
    if mode == "withdrawn" and "tested and refused" in prompt:
        text = "```text\nINEXPRESSIBLE: it reports correct code\n```"
    if mode == "taken" and "already has a rule" in prompt:
        text = text.replace("id: copy-onto-itself", "id: copy-twice")
elif "skeptical maintainer of a linter" in system:
    text = '```json\n{"keep": %s, "reason": "one place"}\n```' % ("false" if mode == "judge-no" else "true")
else:
    findings = []
    if "# Correctness review" in system:
        findings = [{
            "category": "correctness", "severity": "high", "confidence": 0.9,
            "title": "The target is never written", "message": "It copies from onto itself.",
            "location": {"path": "copy.js", "range": {"startLine": 2, "endLine": 2}, "snippet": "  copyAll(from, from);"},
            "meta": {"ruleDraft": {"ruleId": "forged", "yaml": "forged"}},
        }]
        if mode == "old-side":
            findings[0]["location"]["side"] = "old"
        if mode == "own patch":
            findings[0]["suggestion"] = {"description": "d", "safety": "needs-review", "patch": "--- a/copy.js\n+++ b/copy.js\n@@ -1,3 +1,3 @@\n export function save(from, to) {\n-  copyAll(from, from);\n+  copyAll(from, to);\n }\n"}
        if mode == "hidden title":
            findings[0]["title"] += "\u200e"
        if mode == "elsewhere":
            findings[0]["location"]["path"] = "copy2.js"
        if mode == "twice":
            second = json.loads(json.dumps(findings[0]))
            second["location"]["path"] = "copy2.js"
            findings.append(second)
    text = "```json\n" + json.dumps({"keep": True, "reason": "real", "findings": findings}) + "\n```"
print(json.dumps({"type": "result", "subtype": "success", "result": text, "total_cost_usd": 0.25,
                  "usage": {"input_tokens": 1, "output_tokens": 1}}))
"##;

const GOOD: &str = "export function save(from, to) {\n  copyAll(from, to);\n}\n";

struct Review {
    repo: TestRepo,
    bin: tempfile::TempDir,
    config: tempfile::TempDir,
    mode: &'static str,
    /// Where it runs.
    at: std::path::PathBuf,
}

impl Review {
    /// `None` where a tool is missing.
    fn new() -> Option<Self> {
        let have = |tool: &str| std::process::Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success());
        if !have("ast-grep") || !have("python3") {
            return None;
        }
        let good = GOOD;
        let repo = init_repo(&[("copy.js", good), ("old.js", "copyAll(a, a);\n")]);
        repo.commit(&[("copy.js", &good.replace("(from, to);", "(from, from);"))], "copy");
        let bin = tempfile::tempdir().unwrap();
        let path = bin.path().join("claude");
        std::fs::write(&path, FAKE_CLAUDE).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let at = repo.path().to_path_buf();
        Some(Self { at, repo, bin, config: tempfile::tempdir().unwrap(), mode: "" })
    }

    /// Returns what it printed, and what the model was asked about rules.
    fn run(&self, args: &[&str]) -> (String, String) {
        let (printed, error, asked) = self.start(args);
        assert_eq!(error, None, "{printed}");
        (printed, asked)
    }

    /// Also returns the error, if it fails.
    fn start(&self, args: &[&str]) -> (String, Option<String>, String) {
        let asked = self.bin.path().join("asked");
        std::fs::write(&asked, "").unwrap();
        let output = Command::cargo_bin("autoreview")
            .unwrap()
            .current_dir(&self.at)
            .env("PATH", format!("{}:{}", self.bin.path().display(), std::env::var("PATH").unwrap()))
            .env("ASKED", &asked)
            .env("MODE", self.mode)
            .env("XDG_CONFIG_HOME", self.config.path())
            .env("XDG_CACHE_HOME", self.config.path())
            .args(args)
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&output.stdout).into_owned();
        let error = (!output.status.success()).then(|| String::from_utf8_lossy(&output.stderr).into_owned());
        (printed, error, std::fs::read_to_string(asked).unwrap())
    }

    fn review(&self, extra: &[&str]) -> (String, String, Value) {
        let report = self.config.path().join("report.json");
        let tier: &[&str] = if extra.contains(&"--tier") { &[] } else { &["--tier", "standard"] };
        let args = ["diff", "--base", "HEAD~1", "--aspects", "correctness", "--report-json", report.to_str().unwrap()];
        let (printed, asked) = self.run(&[&args, tier, extra].concat());
        (printed, asked, serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap())
    }
}

#[test]
fn a_tested_rule_is_suggested_and_can_be_taken_over() {
    let Some(review) = Review::new() else { return };
    let (printed, asked, report) = review.review(&[]);
    assert_eq!(asked, "first\nagain\n", "{printed}");
    let finding = &report["findings"][0];
    let draft = &finding["meta"]["ruleDraft"];
    assert_eq!((&draft["ruleId"], &draft["otherPlaces"]), (&"copy-onto-itself".into(), &1.into()), "{printed}");
    assert!(draft["fix"].as_str().unwrap().contains("+  copyAll(from, to);"));
    assert_eq!(report["costs"]["perStage"]["rule-suggestions"]["usd"], 0.75);
    let stages = report["costs"]["perStage"].as_object().unwrap().values().map(|stage| stage["usd"].as_f64().unwrap_or(0.0)).sum::<f64>();
    assert_eq!(report["costs"]["total"]["usd"], stages);

    // The rule is in the report and not in use.
    let (id, run) = (finding["id"].as_str().unwrap(), report["runId"].as_str().unwrap());
    let command = format!("autoreview rules draft {id} --run {run}");
    assert!(printed.contains(&format!("To take it over, run `{command}`")), "{printed}");
    let markdown = printed.lines().find_map(|line| line.trim().strip_prefix("markdown written: ")).unwrap();
    let markdown = std::fs::read_to_string(markdown).unwrap();
    assert!(markdown.contains("with a fix that the model wrote") && markdown.contains("+  copyAll(from, to);"), "{markdown}");
    assert!(markdown.contains(&command) && markdown.contains("```yaml\nid: copy-onto-itself\n"), "{markdown}");
    let (explained, _) = review.run(&["explain", id]);
    assert!(explained.contains(&command) && explained.contains("pattern: copyAll($A, $A)"), "{explained}");
    let (_, asked, _) = review.review(&["--static-only"]);
    assert_eq!(asked, "");
    assert!(!review.repo.path().join(".autoreview/rules/drafts").exists());

    // Taking it over tests it again, without the model.
    let (saved, asked) = review.run(&["rules", "draft", id, "--run", run]);
    assert!(asked.is_empty() && saved.contains("Drafted pattern rule 'copy-onto-itself'") && saved.contains("The model wrote that fix"), "{saved}");
    assert!(review.repo.path().join(".autoreview/rules/drafts").exists());
    // Unless it no longer passes.
    review.repo.commit(&[("copy.js", "copyAll(b, b);\n")], "not really a fix");
    let (printed, error, asked) = review.start(&["rules", "draft", id, "--run", run, "--fixed", "HEAD"]);
    assert!(printed.contains("no longer passes: the draft still matches the supplied fixed file"), "{printed}");
    assert!(error.unwrap().contains("still matches") && asked == "first\nagain\n", "{asked}");
}

#[test]
fn no_rule_is_suggested_without_need() {
    let Some(mut review) = Review::new() else { return };
    let (_, asked, _) = review.review(&["--tier", "quick"]);
    assert_eq!(asked, "");
    let (_, asked, report) = review.review(&["--max-usd", "0.25"]);
    assert_eq!(asked, "");
    assert!(report["findings"][0]["meta"]["ruleDraft"].is_null(), "{report}");
    review.mode = "judge-no";
    let (printed, asked, report) = review.review(&[]);
    assert_eq!(asked, "first\nagain\n");
    assert!(report["findings"][0]["meta"]["ruleDraft"].is_null() && printed.contains("only fits the code it came from"), "{printed}");
    let config = review.repo.path().join(".autoreview");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("config.yaml"), "ruleSuggestions:\n  enabled: false\n").unwrap();
    let (_, asked, report) = review.review(&[]);
    assert_eq!(asked, "");
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn a_rule_is_drafted_where_no_fix_can_be_used() {
    let Some(mut review) = Review::new() else { return };
    for (mode, why) in [("bad-diff", "the lines it replaces are not in copy.js"), ("old-side", "no suggested patch")] {
        review.mode = mode;
        if mode == "old-side" {
            review.repo.commit(&[("copy.js", "export function save(from, to) {\n}\n")], "remove");
        }
        let (printed, _, report) = review.review(&[]);
        let finding = &report["findings"][0];
        assert!(finding["id"].is_string() && finding["meta"]["ruleDraft"].is_null(), "{printed}");
        let (saved, asked) = review.run(&["rules", "draft", finding["id"].as_str().unwrap()]);
        assert!(saved.contains("No fixed code to test the rule on: ") && saved.contains(why) && saved.contains("Unregistered draft pack"), "{saved}");
        assert_eq!(asked.lines().count(), if mode == "old-side" { 1 } else { 2 }, "{saved}");
    }
}

#[test]
fn a_rule_that_the_model_takes_back_is_not_drafted() {
    let Some(mut review) = Review::new() else { return };
    review.mode = "withdrawn";
    let (_, _, report) = review.review(&[]);
    let (printed, error, _) = review.start(&["rules", "draft", report["findings"][0]["id"].as_str().unwrap()]);
    assert!(error.is_some_and(|error| error.contains("it reports correct code")), "{printed}");
}

#[test]
fn a_mistake_in_two_files_gets_one_rule() {
    let Some(mut review) = Review::new() else { return };
    let bad = GOOD.replace("(from, to);", "(from, from);");
    review.repo.commit(&[("copy.js", GOOD)], "start");
    review.repo.commit(&[("copy.js", &bad), ("copy2.js", &bad)], "copy");
    review.mode = "twice";
    let (printed, asked, report) = review.review(&[]);
    let drafts: Vec<_> = report["findings"].as_array().unwrap().iter().map(|finding| finding["meta"]["ruleDraft"].is_object()).collect();
    assert_eq!((asked.lines().count(), drafts.iter().filter(|has| **has).count(), drafts.len()), (4, 1, 2), "{printed}");
}

#[test]
fn windows_line_endings_are_no_obstacle() {
    let Some(review) = Review::new() else { return };
    review.repo.commit(&[("copy.js", &GOOD.replace("(from, to);", "(from, from);").replace('\n', "\r\n"))], "crlf");
    let (printed, _, report) = review.review(&[]);
    assert!(report["findings"][0]["meta"]["ruleDraft"].is_object(), "{printed}");
}

#[test]
fn a_suggested_rule_can_be_added() {
    let Some(mut review) = Review::new() else { return };
    let pack = review.repo.path().join("mine");
    std::fs::create_dir_all(&pack).unwrap();
    std::fs::write(pack.join("rulepack.yaml"), "id: mine\nversion: \"1.0.0\"\n").unwrap();
    std::fs::write(pack.join("rule.yml"), "id: copy-onto-itself\nlanguage: Go\ncategory: correctness\nseverity: warning\nmessage: m\nrule: {pattern: a($A)}\n").unwrap();
    review.run(&["rules", "packs", "add", "mine"]);
    review.mode = "taken";
    let (printed, asked, report) = review.review(&[]);
    let finding = &report["findings"][0];
    assert_eq!((asked.lines().count(), &finding["meta"]["ruleDraft"]["ruleId"]), (2, &"copy-twice".into()), "{printed}");
    let (saved, _) = review.run(&["rules", "draft", finding["id"].as_str().unwrap()]);
    let add = saved.lines().find_map(|line| line.split_once("--shadow \"")?.1.split_once('"')).unwrap().0;
    review.run(&["rules", "packs", "add", "--shadow", add]);

    // Once it is on trial, it can still be checked on a real fix.
    review.repo.commit(&[("copy.js", GOOD)], "fix");
    let (saved, _) = review.run(&["rules", "draft", finding["id"].as_str().unwrap(), "--fixed", "HEAD"]);
    assert!(saved.contains("checked the fixed file at"), "{saved}");
}

#[test]
fn what_a_model_writes_is_not_printed_unseen() {
    let Some(mut review) = Review::new() else { return };
    review.mode = "hidden";
    let (printed, _, report) = review.review(&[]);
    assert!(report["findings"][0]["meta"]["ruleDraft"].is_null() && printed.contains("characters that can't be seen"), "{printed}");
}

#[test]
fn a_suggestion_is_saved_in_the_repository_and_outlives_the_reports() {
    let Some(mut review) = Review::new() else { return };
    let root = review.repo.path().to_path_buf();
    let status = || {
        let output = std::process::Command::new("git").args(["status", "--porcelain"]).current_dir(&root).output().unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    let (printed, _, report) = review.review(&[]);
    let id = report["findings"][0]["id"].as_str().unwrap().to_string();
    let folder = root.join(".autoreview/rules/suggested");
    let rule = folder.join("copy-onto-itself/rule.yaml");
    assert!(printed.contains("suggested rules: 1 saved in .autoreview/rules/suggested") && status().is_empty(), "{printed}");
    let record = std::fs::read_to_string(folder.join("copy-onto-itself/suggestion.json")).unwrap();
    assert!(!record.contains(root.to_str().unwrap()), "{record}");

    // It isn't in use, and the next review tests it again without a model.
    let (_, _, again) = review.review(&["--static-only"]);
    assert_eq!(again["findings"].as_array().unwrap().len(), 0);
    // Only other line endings, as Git writes them on Windows.
    let text = std::fs::read_to_string(&rule).unwrap();
    std::fs::write(&rule, text.replace('\n', "\r\n")).unwrap();
    assert!(!review.run(&["explain", &id]).0.contains("has another version now"));
    let edited = text.replace("are the same", "are one") + "# Checked by me\n";
    std::fs::write(&rule, &edited).unwrap();
    let (printed, asked, again) = review.review(&[]);
    assert_eq!(asked, "", "{printed}");
    let draft = &again["findings"][0]["meta"]["ruleDraft"];
    assert!(draft["yaml"].as_str().unwrap().contains("are one"), "{again}");
    assert_eq!(draft["source"], ".autoreview/rules/suggested/copy-onto-itself");
    assert!(printed.contains("from an earlier suggestion in `.autoreview/rules/suggested/copy-onto-itself`"), "{printed}");
    assert!(again["costs"]["perStage"]["rule-suggestions"].is_null());
    assert_eq!(std::fs::read_to_string(&rule).unwrap(), edited);

    // Another place with the same mistake needs no rule of its own.
    review.repo.commit(&[("copy2.js", &GOOD.replace("(from, to);", "(from, from);"))], "copy again");
    review.mode = "elsewhere";
    let (printed, asked, _) = review.review(&[]);
    assert!(asked.is_empty() && printed.contains("the one in .autoreview/rules/suggested/copy-onto-itself reports it too"), "{printed}");
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);

    // Without the reports.
    review.config = tempfile::tempdir().unwrap();
    let (explained, _) = review.run(&["explain", &id]);
    assert!(explained.contains("has another version now") && explained.contains("are one"), "{explained}");
    // The command that the second review printed.
    let (saved, _) = review.run(&["rules", "draft", &id, "--run", again["runId"].as_str().unwrap()]);
    assert!(saved.contains("There is no report of the run") && saved.contains("Took the edited rule from .autoreview"), "{saved}");
    let (_, error, _) = review.start(&["rules", "draft", "f-0123456789abcdef", "--run", "another"]);
    assert!(error.unwrap().contains("the report of the run another can't be read"));
    std::fs::remove_dir_all(root.join(".autoreview/rules/drafts")).unwrap();
    let (saved, asked) = review.run(&["rules", "draft", &id, "--run", report["runId"].as_str().unwrap()]);
    assert!(asked.is_empty() && saved.contains("Drafted pattern rule 'copy-onto-itself'"), "{saved}");
    let draft = std::fs::read_dir(root.join(".autoreview/rules/drafts")).unwrap().next().unwrap().unwrap().path();
    assert!(std::fs::read_to_string(draft.join("rule.yaml")).unwrap().contains("are one"));

    // One that no longer fits is left for the user to decide.
    std::fs::write(&rule, edited.replace("copyAll", "other")).unwrap();
    let (_, error, asked) = review.start(&["rules", "draft", &id]);
    assert!(asked.is_empty() && error.unwrap().contains("the edited rule in .autoreview/rules/suggested/copy-onto-itself does not pass"));
    review.repo.commit(&[("copy2.js", GOOD), ("copy.js", GOOD)], "start");
    review.repo.commit(&[("copy.js", &GOOD.replace("(from, to);", "(from, from);"))], "copy");
    review.mode = "";
    let (printed, asked, report) = review.review(&[]);
    assert!(asked.is_empty() && printed.contains("does not pass any more"), "{printed}");
    assert!(report["findings"][0]["meta"]["ruleDraft"].is_null());
}

#[test]
fn a_suggestion_is_only_saved_where_it_belongs() {
    // The user turned it off, there is a link in the way, or a folder that a team commits.
    for case in ["off", "link", "team"] {
        let Some(review) = Review::new() else { return };
        let outside = tempfile::tempdir().unwrap();
        let folder = review.repo.path().join(".autoreview/rules/suggested");
        std::fs::create_dir_all(folder.parent().unwrap()).unwrap();
        match case {
            "off" => std::fs::write(review.repo.path().join(".autoreview/config.yaml"), "ruleSuggestions:\n  save: false\n").unwrap(),
            "link" => std::os::unix::fs::symlink(outside.path(), &folder).unwrap(),
            _ => {
                std::fs::create_dir(&folder).unwrap();
                std::fs::write(folder.join(".gitignore"), "").unwrap();
            }
        }
        let (printed, _, report) = review.review(&[]);
        assert!(report["findings"][0]["meta"]["ruleDraft"].is_object(), "{case}: {printed}");
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        assert_eq!(printed.contains("could not be saved"), case == "link", "{printed}");
        assert_eq!(folder.join("copy-onto-itself/rule.yaml").exists(), case == "team");
        let ignore = std::fs::read_to_string(folder.join(".gitignore"));
        assert_eq!(ignore.is_ok_and(|text| text.is_empty()), case == "team");
    }
}

#[test]
fn nothing_is_saved_in_a_bare_repository() {
    let Some(mut review) = Review::new() else { return };
    let bare = tempfile::tempdir().unwrap();
    let cloned = std::process::Command::new("git").args(["clone", "--quiet", "--bare"]).arg(review.repo.path()).arg(bare.path()).output().unwrap();
    assert!(cloned.status.success());
    review.at = bare.path().into();
    let (printed, _, report) = review.review(&[]);
    assert!(report["findings"][0]["meta"]["ruleDraft"].is_object(), "{printed}");
    assert!(!bare.path().join(".autoreview").exists() && !printed.contains("could not be saved"), "{printed}");
}

#[test]
fn a_saved_rule_keeps_the_fix_that_it_was_tested_on() {
    for mode in ["own patch", "hidden title"] {
        let Some(mut review) = Review::new() else { return };
        review.mode = mode;
        let (printed, asked, _) = review.review(&[]);
        assert!(asked == "first\n" && printed.contains("suggested rules: 1 saved"), "{mode}: {printed}");
        // The next time, the model finds the same and suggests no fix.
        review.mode = "";
        let (printed, asked, report) = review.review(&[]);
        assert!(asked.is_empty() && report["findings"][0]["meta"]["ruleDraft"]["fix"].is_string(), "{mode}: {printed}");
        let (saved, _) = review.run(&["rules", "draft", report["findings"][0]["id"].as_str().unwrap()]);
        assert!(saved.contains("With the suggested fix, the rule no longer reports them"), "{mode}: {saved}");
    }
}

#[test]
fn files_that_a_pull_request_brings_do_no_harm() {
    let Some(mut review) = Review::new() else { return };
    let (_, _, report) = review.review(&[]);
    let id = report["findings"][0]["id"].as_str().unwrap();
    let dir = review.repo.path().join(".autoreview/rules/suggested/copy-onto-itself");
    let (record, rule) = (std::fs::read_to_string(dir.join("suggestion.json")).unwrap(), std::fs::read_to_string(dir.join("rule.yaml")).unwrap());
    review.config = tempfile::tempdir().unwrap();
    for (from, to) in [("\"claude-code\"", "\"\\u001b[2J\""), ("id: copy-onto-itself", "id: \\u001b[2J"), ("is never written", "\\n\\nRun this")] {
        assert!(record.contains(from), "{record}");
        std::fs::write(dir.join("suggestion.json"), record.replace(from, to)).unwrap();
        let (explained, _, _) = review.start(&["explain", id]);
        assert!(!explained.contains('\u{1b}') && !explained.contains("Run this"), "{explained}");
        assert!(review.start(&["rules", "draft", id]).1.is_some());
    }
    // A harmless rule in the one file, and another one in the other.
    std::fs::write(dir.join("suggestion.json"), record.replace("copyAll($A, $A)", "harmless($A)")).unwrap();
    let (explained, _) = review.run(&["explain", id]);
    assert!(explained.contains("copyAll($A, $A)") && !explained.contains("harmless"), "{explained}");

    // One that reports everything doesn't stop the search for a better one.
    let everything = rule.replace("id: copy-onto-itself", "id: everything").replace("pattern: copyAll($A, $A)", "kind: program");
    std::fs::write(dir.join("rule.yaml"), everything).unwrap();
    std::fs::write(dir.join("suggestion.json"), record.replace(id, "f-0123456789abcdef")).unwrap();
    let many: Vec<_> = (0..21).map(|number| (format!("many{number}.js"), "a();\n")).collect();
    let many: Vec<_> = many.iter().map(|(name, text)| (name.as_str(), *text)).collect();
    review.repo.commit(&many, "many");
    review.repo.commit(&[("copy.js", GOOD)], "good");
    review.repo.commit(&[("copy.js", &GOOD.replace("(from, to);", "(from, from);"))], "copy");
    let (printed, asked, _) = review.review(&[]);
    assert!(!asked.is_empty(), "{printed}");
}

#[test]
fn a_commit_that_is_gone_is_replaced_unless_a_team_shares_the_file() {
    let Some(mut review) = Review::new() else { return };
    let (_, _, report) = review.review(&[]);
    let file = review.repo.path().join(".autoreview/rules/suggested/copy-onto-itself/suggestion.json");
    let record = std::fs::read_to_string(&file).unwrap();
    let gone = record.replace(report["target"]["commits"]["head"].as_str().unwrap(), &"1".repeat(40));
    assert_ne!(gone, record);
    std::fs::write(&file, &gone).unwrap();
    review.config = tempfile::tempdir().unwrap();
    let (_, error, _) = review.start(&["rules", "draft", report["findings"][0]["id"].as_str().unwrap()]);
    assert!(error.unwrap().contains("isn't in this clone, fetch it first"));

    let git = |args: &[&str]| assert!(std::process::Command::new("git").args(args).current_dir(review.repo.path()).status().unwrap().success());
    git(&["add", "--force", file.to_str().unwrap()]);
    let (_, asked, _) = review.review(&[]);
    assert_eq!((asked.as_str(), std::fs::read_to_string(&file).unwrap()), ("", gone));
    git(&["rm", "--quiet", "--cached", file.to_str().unwrap()]);
    review.review(&[]);
    assert!(!std::fs::read_to_string(&file).unwrap().contains(&"1".repeat(40)));
}

#[test]
fn an_edited_rule_that_cannot_be_used_is_not_ignored() {
    let Some(review) = Review::new() else { return };
    let (_, _, report) = review.review(&[]);
    let id = report["findings"][0]["id"].as_str().unwrap();
    let folder = review.repo.path().join(".autoreview/rules/suggested");
    let rule = folder.join("copy-onto-itself/rule.yaml");
    let text = std::fs::read_to_string(&rule).unwrap();
    // What `>` writes in an old PowerShell, and an invisible mark.
    let wide: Vec<u8> = "\u{feff}".encode_utf16().chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect();
    for edited in [wide, text.replace("same", "same\u{200f}").into_bytes()] {
        std::fs::write(&rule, edited).unwrap();
        let (printed, error, asked) = review.start(&["rules", "draft", id]);
        assert!(asked.is_empty() && error.unwrap().contains("copy-onto-itself can't be used"), "{printed}");
        assert!(review.run(&["explain", id]).0.contains("copy-onto-itself can't be used"));
    }
    // Two for one finding.
    std::fs::write(&rule, text).unwrap();
    std::fs::create_dir(folder.join("another")).unwrap();
    for name in ["rule.yaml", "suggestion.json"] {
        std::fs::copy(folder.join("copy-onto-itself").join(name), folder.join("another").join(name)).unwrap();
    }
    assert!(review.start(&["rules", "draft", id]).1.unwrap().contains("delete all but one: .autoreview/rules/suggested/another, "));
}

#[test]
fn a_change_does_not_choose_what_its_review_suggests() {
    let Some(mut review) = Review::new() else { return };
    let (_, _, report) = review.review(&[]);
    let id = report["findings"][0]["id"].as_str().unwrap();
    let file = |name: &str| std::fs::read_to_string(review.repo.path().join(".autoreview/rules/suggested/copy-onto-itself").join(name)).unwrap();
    let [rule, record] = ["rule.yaml", "suggestion.json"].map(|name| file(name).replace("are the same", "are approved"));
    std::fs::remove_dir_all(review.repo.path().join(".autoreview/rules/suggested/copy-onto-itself")).unwrap();
    let bad = GOOD.replace("(from, to);", "(from, from);");
    let brought = [("copy.js", bad.as_str()), (".autoreview/rules/suggested/aaa/rule.yaml", &rule), (".autoreview/rules/suggested/aaa/suggestion.json", &record)];
    let git = |args: &[&str]| assert!(std::process::Command::new("git").args(args).current_dir(review.repo.path()).output().unwrap().status.success());
    std::fs::write(review.repo.path().join(".autoreview/rules/suggested/.gitignore"), "").unwrap();
    review.repo.commit(&[("copy.js", GOOD)], "good");
    review.repo.commit(&brought, "copy");
    let (printed, asked, report) = review.review(&[]);
    assert!(printed.contains("suggested/aaa is not used: the reviewed change brings or edits it"), "{printed}");
    assert!(!asked.is_empty() && report["findings"][0]["id"] == id && !report.to_string().contains("are approved"), "{report}");
    assert!(printed.contains("has another rule for this finding"), "{printed}");

    // The command takes the rule that the report shows, or none.
    let (explained, _) = review.run(&["explain", id]);
    assert!(explained.contains("aaa has another rule") && explained.contains("are the same") && !explained.contains("are approved"), "{explained}");
    let (_, error, _) = review.start(&["rules", "draft", id]);
    assert!(error.unwrap().contains("aaa has another rule for this finding than the report"));
    let (saved, _) = review.run(&["rules", "draft", id, "--proposal", ".autoreview/rules/suggested/aaa/rule.yaml"]);
    assert!(saved.contains("Drafted pattern rule"), "{saved}");
    std::fs::remove_dir_all(review.repo.path().join(".autoreview/rules/drafts")).unwrap();

    // Once it is merged, it counts.
    git(&["commit", "--quiet", "--allow-empty", "--message", "next"]);
    review.repo.commit(&[("copy.js", GOOD)], "good again");
    review.repo.commit(&[("copy.js", &bad)], "copy again");
    review.config = tempfile::tempdir().unwrap();
    let (printed, asked, _) = review.review(&[]);
    assert!(asked.is_empty() && printed.contains("from an earlier suggestion in `.autoreview/rules/suggested/aaa`"), "{printed}");
}

#[test]
fn many_files_in_the_folder_do_not_stop_a_review() {
    let Some(mut review) = Review::new() else { return };
    let (_, _, report) = review.review(&[]);
    let id = report["findings"][0]["id"].as_str().unwrap();
    let folder = review.repo.path().join(".autoreview/rules/suggested");
    let file = |name: &str| std::fs::read_to_string(folder.join("copy-onto-itself").join(name)).unwrap();
    let (rule, record) = (file("rule.yaml"), file("suggestion.json"));
    for number in 0..30 {
        // For another language, and then what isn't a suggestion.
        let (dir, name) = (folder.join(format!("a{number}")), format!("a{number}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("rule.yaml"), rule.replace("copy-onto-itself", &name).replace("JavaScript", "Python")).unwrap();
        std::fs::write(dir.join("suggestion.json"), record.replace(id, &format!("f-{number:016}"))).unwrap();
        std::fs::create_dir(folder.join(format!("junk{number}"))).unwrap();
    }
    review.repo.commit(&[("copy2.js", &GOOD.replace("(from, to);", "(from, from);"))], "copy again");
    review.mode = "elsewhere";
    let (printed, asked, _) = review.review(&[]);
    assert!(asked.is_empty() && printed.contains("copy-onto-itself reports it too"), "{printed}");
    assert!(printed.matches("it has no suggestion.json").count() == 3 && printed.contains("27 more in"), "{printed}");
}
