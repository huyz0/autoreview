//! `autoreview apply` — applies a finding's suggested patch to the working
//! tree, gated by two deterministic patch-sanity checks per the plan's
//! "Patch-suggestion sanity check" section: `git apply --check` must accept
//! the patch against the current tree before it's ever actually applied,
//! and — the tree-sitter re-parse validation previously deferred at M2 time
//! — supported source files must still parse after applying the patch in
//! a scratch directory, or have no more syntax errors than before. The actual
//! checkout is written only after both checks pass.

use std::path::{Component, Path};
use std::process::Command;

use autoreview_core::execution::keep_test;
use autoreview_core::execution::repro::{ReproStatus, Reproduction};
use autoreview_core::execution::reviewer_patch::unclear_place;
use autoreview_core::{breaks_syntax, parses_cleanly};
use autoreview_schema::{Finding, FindingSourceKind, FixCheckKind, FixVerification};

use super::fix::take_saved_fix;
use super::fix_check;
use super::fix_test::{note_failed_test, take_saved_test};
use super::history::{find_finding_with_target, history_dir_for};

fn patched_file_paths(
    repo_root: &Path,
    patch_path: &Path,
    reverse: bool,
) -> anyhow::Result<Vec<String>> {
    let mut command = Command::new("git");
    command
        .current_dir(repo_root)
        .args(["apply", "--numstat", "-z"]);
    if reverse {
        command.arg("--reverse");
    }
    let output = command.arg(patch_path).output()?;
    anyhow::ensure!(
        output.status.success(),
        "cannot read patch paths: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = std::str::from_utf8(&output.stdout)?;
    stdout
        .split_terminator('\0')
        .map(|record| {
            let path = record
                .splitn(3, '\t')
                .nth(2)
                .ok_or_else(|| anyhow::anyhow!("invalid patch path record"))?;
            anyhow::ensure!(
                !path.is_empty()
                    && Path::new(path)
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "invalid patch path: {path}"
            );
            Ok(path.to_owned())
        })
        .collect()
}

/// Outcome of trying to apply one patch to a repo — a plain enum (rather than
/// printing/exiting inline) so the sanity-check + apply logic is directly
/// unit-testable against a real git repo, independent of the id-lookup and
/// CLI-output plumbing around it.
#[derive(Debug)]
pub enum ApplyOutcome {
    /// `unparsed`: files that the parser rejects, as it did before.
    Applied { unparsed: Vec<String> },
    FailedCheck { stderr: String },
    ApplyFailedAfterCheckPassed { stderr: String },
    RejectedAfterParseFailure { path: String },
}

/// `text` in any encoding that has ASCII, with `\n` at the end of its lines.
fn unix_lines(text: &[u8]) -> Vec<u8> {
    let ends_line = |at: usize| text[at] == b'\r' && text.get(at + 1) == Some(&b'\n');
    (0..text.len()).filter(|at| !ends_line(*at)).map(|at| text[at]).collect()
}

pub fn apply_patch_to_repo(repo_root: &Path, patch: &str) -> anyhow::Result<ApplyOutcome> {
    let scratch = tempfile::tempdir()?;
    let patch_path = scratch.path().join("suggestion.patch");
    std::fs::write(&patch_path, patch)?;

    let check = Command::new("git")
        .args(["apply", "--check"])
        .arg(&patch_path)
        .current_dir(repo_root)
        .output()?;
    if !check.status.success() {
        return Ok(ApplyOutcome::FailedCheck {
            stderr: String::from_utf8_lossy(&check.stderr).trim().to_string(),
        });
    }

    let paths = patched_file_paths(repo_root, &patch_path, false)?;
    let old_paths = patched_file_paths(repo_root, &patch_path, true)?;
    let work = scratch.path().join("work");
    std::fs::create_dir(&work)?;
    let init = Command::new("git")
        .args(["init", "--quiet", "--template="])
        .current_dir(&work)
        .output()?;
    anyhow::ensure!(
        init.status.success(),
        "cannot initialize patch validation directory: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let canonical_root = repo_root.canonicalize()?;
    for path in old_paths.iter().chain(&paths) {
        let source = repo_root.join(path);
        let metadata = match source.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        anyhow::ensure!(
            metadata.is_file() && source.canonicalize()?.starts_with(&canonical_root),
            "cannot validate patch path {path} as a regular repository file"
        );
        let destination = work.join(path);
        std::fs::create_dir_all(destination.parent().unwrap())?;
        std::fs::write(destination, std::fs::read(source)?)?;
    }

    let before: Vec<Option<String>> = paths.iter().map(|path| std::fs::read_to_string(work.join(path)).ok()).collect();
    let try_out = |patch: &Path| Command::new("git").arg("apply").arg(patch).current_dir(&work).output();
    let mut trial = try_out(&patch_path)?;
    if !trial.status.success() {
        // The patch applies in the repository, whose settings and attributes
        // can give files other line endings than the patch has. They don't
        // matter to the syntax.
        let plain = scratch.path().join("plain.patch");
        std::fs::write(&plain, unix_lines(patch.as_bytes()))?;
        for file in old_paths.iter().map(|path| work.join(path)) {
            if file.exists() {
                std::fs::write(&file, unix_lines(&std::fs::read(&file)?))?;
            }
        }
        trial = try_out(&plain)?;
    }
    anyhow::ensure!(
        trial.status.success(),
        "patch validation failed: {}",
        String::from_utf8_lossy(&trial.stderr)
    );
    let mut unparsed = Vec::new();
    for (path, before) in paths.into_iter().zip(before) {
        let file = work.join(&path);
        if file
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file())
        {
            let Ok(content) = std::fs::read_to_string(&file) else {
                continue;
            };
            if breaks_syntax(&file, before.as_deref(), &content) {
                return Ok(ApplyOutcome::RejectedAfterParseFailure { path });
            }
            if parses_cleanly(&file, &content) == Some(false) {
                unparsed.push(path);
            }
        }
    }

    let apply = Command::new("git")
        .arg("apply")
        .arg(&patch_path)
        .current_dir(repo_root)
        .output()?;
    if apply.status.success() {
        Ok(ApplyOutcome::Applied { unparsed })
    } else {
        Ok(ApplyOutcome::ApplyFailedAfterCheckPassed {
            stderr: String::from_utf8_lossy(&apply.stderr).trim().to_string(),
        })
    }
}

/// Says for which files the syntax check couldn't tell much.
pub fn note_unparsed(paths: &[String]) {
    for path in paths {
        println!("Note: autoreview's parser rejects {path}, as it did before the patch, so its syntax wasn't fully checked. Build it before committing.");
    }
}

/// `apply --check`: run the patch before writing it.
pub struct CheckOptions {
    pub sandbox: Option<autoreview_schema::SandboxMode>,
    pub untrusted: bool,
}

/// Runs the check ladder for `patch`; `false` when the fix was rejected.
fn check_before_applying(
    repo_root: &Path,
    history_dir: &Path,
    finding: &Finding,
    patch: &str,
    options: &CheckOptions,
) -> anyhow::Result<bool> {
    let Some((_, target, run_id)) = find_finding_with_target(history_dir, &finding.id, None)? else {
        anyhow::bail!("the report for finding {} is gone", finding.id);
    };
    let report_path = history_dir.join("runs").join(&run_id).join("report.json");
    let report: autoreview_schema::ReviewReport = serde_json::from_slice(&std::fs::read(&report_path)?)?;
    println!("Checking the fix for finding {} ({}) in a scratch checkout of the reviewed head...", finding.id, finding.title);
    let context = fix_check::CheckContext {
        repo: repo_root,
        target: &target,
        report_findings: &report.findings,
        sandbox: options.sandbox,
        untrusted: options.untrusted,
    };
    let verification = fix_check::check(&context, finding, patch, 1)?;
    fix_check::print_verification(&verification);
    if verification.failure().is_some_and(|check| check.kind == FixCheckKind::ReproTest) {
        note_failed_test(&history_dir.join("runs").join(&run_id), &finding.id);
    }
    Ok(verification.label != autoreview_schema::FixLabel::Rejected)
}

/// Why it isn't clear which place a patch changes. A model that wrote it can
/// get line numbers wrong. One that was applied before has autoreview's own.
fn unclear(repo_root: &Path, finding: &Finding, patch: &str) -> Option<String> {
    let was_applied = FixVerification::of(finding).is_some_and(|checks| checks.passed(FixCheckKind::Applies));
    if finding.source.kind != FindingSourceKind::Agent || was_applied {
        return None;
    }
    unclear_place(repo_root, &finding.location.path, patch)
}

pub fn run_apply(repo_root: &Path, finding_id: &str, check: Option<CheckOptions>) -> anyhow::Result<()> {
    let history_dir = history_dir_for(repo_root);
    let finding = match find_finding_with_target(&history_dir, finding_id, None)? {
        Some((mut finding, _, run_id)) => {
            let run_dir = history_dir.join("runs").join(run_id);
            take_saved_test(&run_dir, &mut finding)?;
            take_saved_fix(&run_dir, &mut finding)?;
            finding
        }
        None => {
            println!("No finding with id '{finding_id}' was found in this repo's recorded run reports at {}.", history_dir.display());
            println!("`apply` only works on a finding id printed by a previous `autoreview diff` run on this machine.");
            std::process::exit(1);
        }
    };

    let Some(suggestion) = &finding.suggestion else {
        println!(
            "Finding {finding_id} ({}) has no suggested fix.",
            finding.title
        );
        return Ok(());
    };
    let Some(patch) = &suggestion.patch else {
        println!(
            "Finding {finding_id}'s suggestion has no patch to apply: \"{}\"",
            suggestion.description
        );
        return Ok(());
    };

    let unclear = unclear(repo_root, &finding, patch);
    if let Some(options) = &check {
        if !check_before_applying(repo_root, &history_dir, &finding, patch, options)? {
            println!("The fix failed a check, so it was not applied.");
            std::process::exit(1);
        }
    }

    match apply_patch_to_repo(repo_root, patch)? {
        ApplyOutcome::Applied { unparsed } => {
            println!(
                "Applied patch for finding {finding_id} ({}): {}",
                finding.title, suggestion.description
            );
            println!("Review the change with `git diff` before committing.");
            if let Some(why) = unclear {
                println!("Note: only the patch's line numbers say where it belongs, and a model can get those wrong. Check that it changed the right place: {why}.");
            }
            note_unparsed(&unparsed);
        }
        ApplyOutcome::FailedCheck { stderr } => {
            println!("Patch for finding {finding_id} failed the sanity check (`git apply --check`) — not applying.");
            println!("This is exactly what downgrades a patch to needs-review: the suggestion no longer cleanly applies (likely the code has moved on since the review that generated it).");
            println!("{stderr}");
            std::process::exit(1);
        }
        ApplyOutcome::ApplyFailedAfterCheckPassed { stderr } => {
            println!("`git apply` failed for finding {finding_id} after the sanity checks passed:");
            println!("{stderr}");
            std::process::exit(1);
        }
        ApplyOutcome::RejectedAfterParseFailure { path } => {
            println!("Patch for finding {finding_id} would leave {path} syntactically broken (failed a tree-sitter reparse).");
            println!("This suggestion should have been marked needs-review rather than safe-autofix; not applying.");
            std::process::exit(1);
        }
    }
    Ok(())
}

/// What `apply --keep-test` did, kept separate from printing so it can be
/// tested against a real repo.
#[derive(Debug)]
pub enum KeepOutcome {
    Kept {
        file: String,
        name: String,
        command: String,
    },
    NoTest,
    NotReproduced {
        status: String,
    },
}

pub fn keep_reproduced_test(repo_root: &Path, finding: &Finding) -> anyhow::Result<KeepOutcome> {
    let Some(reproduction) = Reproduction::of(finding) else {
        return Ok(KeepOutcome::NoTest);
    };
    let Some(test) = reproduction.test else {
        return Ok(KeepOutcome::NoTest);
    };
    if reproduction.status != ReproStatus::Reproduced {
        return Ok(KeepOutcome::NotReproduced {
            status: serde_json::to_value(reproduction.status)?
                .as_str()
                .unwrap_or("not reproduced")
                .replace('_', " "),
        });
    }
    keep_test(repo_root, &test.file, &test.code, test.mode)?;
    Ok(KeepOutcome::Kept {
        file: test.file,
        name: test.name,
        command: test.command,
    })
}

pub fn run_keep_test(repo_root: &Path, finding_id: &str) -> anyhow::Result<()> {
    let history_dir = history_dir_for(repo_root);
    let Some((mut finding, _, run_id)) = find_finding_with_target(&history_dir, finding_id, None)? else {
        println!("No finding with id '{finding_id}' was found in this repo's recorded run reports at {}.", history_dir.display());
        std::process::exit(1);
    };
    take_saved_test(&history_dir.join("runs").join(run_id), &mut finding)?;
    match keep_reproduced_test(repo_root, &finding)? {
        KeepOutcome::Kept {
            file,
            name,
            command,
        } => {
            println!(
                "Added test {name} to {file} for finding {finding_id} ({}).",
                finding.title
            );
            println!("It fails on the reviewed code and should pass once the finding is fixed.");
            println!("Run it with: {command}");
        }
        KeepOutcome::NoTest => {
            println!("Finding {finding_id} has no generated test. `autoreview fix {finding_id}` and `autoreview diff --execute repro` try to write one.");
            std::process::exit(1);
        }
        KeepOutcome::NotReproduced { status } => {
            println!("Finding {finding_id}'s test was {status}, so it is not a regression test; not adding it.");
            std::process::exit(1);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_test_support::init_repo;

    fn make_patch(old: &str, new: &str) -> String {
        format!(
            "diff --git a/main.go b/main.go\nindex 0000000..1111111 100644\n--- a/main.go\n+++ b/main.go\n@@ -1,3 +1,3 @@\n package main\n \n-func main() {{{old}}}\n+func main() {{{new}}}\n"
        )
    }

    fn reproduced_finding(status: ReproStatus) -> Finding {
        use autoreview_schema::{
            FindingFingerprints, FindingSource, FindingSourceKind, Location, LocationRange,
            Severity, Side,
        };
        let mut finding = Finding {
            id: "f1".into(),
            fingerprints: FindingFingerprints {
                primary: "f1".into(),
                secondary: None,
            },
            source: FindingSource {
                kind: FindingSourceKind::Agent,
                tool: "claude-code".into(),
                rule_id: None,
                aspect: Some("correctness".into()),
                backend: None,
            },
            category: "correctness".into(),
            severity: Severity::High,
            confidence: 0.95,
            title: "Clamp drops hi".into(),
            message: "Clamp(5, 5) returns 4.".into(),
            location: Location {
                path: "clamp.go".into(),
                range: LocationRange {
                    start_line: 4,
                    ..Default::default()
                },
                snippet: "if v >= hi {".into(),
                side: Side::New,
            },
            related_locations: None,
            suggestion: None,
            tags: None,
            meta: None,
        };
        let reproduction = Reproduction {
            status,
            reason: "Clamp(5, 5) returned 4".into(),
            test: Some(autoreview_core::execution::repro::ReproTest {
                file: "clamp_repro_test.go".into(),
                name: "TestClampKeepsHi".into(),
                mode: autoreview_core::execution::PlaceMode::Create,
                code: "package clamp\n".into(),
                command: "go test . -count=1 -run '^TestClampKeepsHi$'".into(),
                race: false,
            }),
            head: None,
            base: None,
            attempts: 1,
            retries: Vec::new(),
        };
        let value = serde_json::to_value(&reproduction).unwrap();
        finding.meta = Some([("reproduction".to_string(), value)].into_iter().collect());
        finding
    }

    #[test]
    fn keep_test_writes_a_reproduced_test_into_the_tree() {
        let repo = init_repo(&[("clamp.go", "package clamp\n")]);
        let outcome =
            keep_reproduced_test(repo.path(), &reproduced_finding(ReproStatus::Reproduced))
                .unwrap();
        assert!(
            matches!(outcome, KeepOutcome::Kept { ref name, .. } if name == "TestClampKeepsHi"),
            "{outcome:?}"
        );
        let kept = std::fs::read_to_string(repo.path().join("clamp_repro_test.go")).unwrap();
        assert_eq!(kept, "package clamp\n");
    }

    #[test]
    fn keep_test_refuses_a_test_that_did_not_reproduce() {
        let repo = init_repo(&[("clamp.go", "package clamp\n")]);
        let outcome =
            keep_reproduced_test(repo.path(), &reproduced_finding(ReproStatus::NotReproduced))
                .unwrap();
        assert!(
            matches!(outcome, KeepOutcome::NotReproduced { ref status } if status == "not reproduced"),
            "{outcome:?}"
        );
        assert!(!repo.path().join("clamp_repro_test.go").exists());
    }

    /// The parser doesn't know all that compilers accept.
    #[test]
    fn a_file_that_the_parser_rejected_before_can_be_patched() {
        let old = "package main\n\nfunc main() {}\n\nvar m = new(map[string]int{\"a\": 1})\n";
        for (body, applied) in [("{ main() }", true), ("{ ( }", false)] {
            let repo = init_repo(&[("odd.go", old)]);
            let patch = autoreview_core::text_edits::unified_diff("odd.go", old, &old.replace("{}", body)).unwrap();
            let outcome = apply_patch_to_repo(repo.path(), &patch).unwrap();
            assert_eq!(matches!(&outcome, ApplyOutcome::Applied { unparsed } if unparsed == &["odd.go"]), applied, "{outcome:?}");
        }
    }

    /// The copy for the syntax check is outside the repository, without them.
    #[test]
    fn a_patch_keeps_the_line_endings_that_the_repository_asks_for() {
        for (attributes, autocrlf) in [("*.go eol=crlf\n", "false"), ("*.go eol=crlf filter=x\n", "false"), ("", "true"), ("", "false")] {
            let repo = init_repo(&[("sub/.gitattributes", attributes), ("sub/a.go", "package a\n\nfunc f() {}\n")]);
            let git = |args: &[&str]| assert!(Command::new("git").args(args).current_dir(repo.path()).status().unwrap().success());
            git(&["config", "core.autocrlf", autocrlf]);
            git(&["config", "apply.whitespace", "error"]);
            // A program of the project, which isn't in the copy.
            std::fs::write(repo.path().join("x"), "#!/bin/sh\ncat\n").unwrap();
            for setting in [["filter.x.clean", "sh ./x"], ["filter.x.smudge", "sh ./x"], ["filter.x.required", "true"]] {
                git(&["config", setting[0], setting[1]]);
            }
            std::fs::write(repo.path().join("sub/a.go"), "").unwrap();
            git(&["checkout", "-q", "sub/a.go"]);
            let content = || std::fs::read_to_string(repo.path().join("sub/a.go")).unwrap();
            let old = "package a\n\nfunc f() {}\n";
            let windows = content().contains('\r');
            assert_eq!(windows, !attributes.is_empty() || autocrlf == "true");
            let patch = autoreview_core::text_edits::unified_diff("sub/a.go", old, &old.replace("{}", "{ g() }")).unwrap();
            let index = std::fs::read(repo.path().join(".git/index")).unwrap();
            let outcome = apply_patch_to_repo(repo.path(), &patch).unwrap();
            assert!(matches!(outcome, ApplyOutcome::Applied { .. }), "{attributes}{autocrlf}: {outcome:?}");
            let new = old.replace("{}", "{ g() }");
            assert_eq!(content(), if windows { new.replace('\n', "\r\n") } else { new });
            assert_eq!(std::fs::read(repo.path().join(".git/index")).unwrap(), index);

            git(&["checkout", "-q", "sub/a.go"]);
            let moved = patch.replace("+++ b/sub/a.go", "+++ b/sub/b.go").replace("--- a/sub/a.go", "similarity index 50%\nrename from sub/a.go\nrename to sub/b.go\n--- a/sub/a.go");
            let moved = format!("diff --git a/sub/a.go b/sub/b.go\n{}", &moved[moved.find("similarity").unwrap()..]);
            let outcome = apply_patch_to_repo(repo.path(), &moved).unwrap();
            assert!(matches!(outcome, ApplyOutcome::Applied { .. }), "{attributes}{autocrlf}: {outcome:?}");
            assert!(!repo.path().join("sub/a.go").exists() && repo.path().join("sub/b.go").exists());
        }
    }

    #[test]
    fn a_patch_can_have_other_line_endings_than_a_file_that_is_not_utf8() {
        let repo = init_repo(&[(".gitattributes", "*.go eol=crlf\n")]);
        let file = repo.path().join("a.go");
        std::fs::write(&file, b"package a\r\n\r\n// caf\xe9\r\n\r\nfunc f() {}\r\n").unwrap();
        let patch = "--- a/a.go\n+++ b/a.go\n@@ -4,2 +4,2 @@\n \n-func f() {}\n+func g() {}\n";
        let outcome = apply_patch_to_repo(repo.path(), patch).unwrap();
        assert!(matches!(outcome, ApplyOutcome::Applied { .. }), "{outcome:?}");
        assert_eq!(std::fs::read(&file).unwrap(), b"package a\r\n\r\n// caf\xe9\r\n\r\nfunc g() {}\r\n");
    }

    /// Only a model's own line numbers can be wrong.
    #[test]
    fn says_when_a_model_did_not_say_clearly_where_its_patch_belongs() {
        let repo = init_repo(&[("a.go", "a()\nb()\na()\n")]);
        let patch = "--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-a()\n+c()\n";
        let checked = |status: &str| serde_json::json!({"fixVerification": {"label": "unchecked", "checks": [{"kind": "applies", "status": status, "detail": ""}]}});
        for (kind, meta, note) in [
            ("agent", serde_json::json!({}), true),
            ("agent", checked("skipped"), true),
            ("agent", checked("passed"), false),
            ("analyzer", serde_json::json!({}), false),
        ] {
            let finding = serde_json::from_value(serde_json::json!({
                "id": "f1", "fingerprints": {"primary": "p"}, "source": {"kind": kind, "tool": "t"},
                "category": "correctness", "severity": "low", "confidence": 1.0, "title": "t", "message": "m",
                "location": {"path": "a.go", "range": {"startLine": 1}, "snippet": "", "side": "new"}, "meta": meta
            }))
            .unwrap();
            assert_eq!(unclear(repo.path(), &finding, patch).is_some(), note, "{kind} {meta}");
        }
    }

    #[test]
    fn applies_a_clean_patch_to_the_working_tree() {
        let repo = init_repo(&[("main.go", "package main\n\nfunc main() {}\n")]);
        let patch = make_patch("", " println(\"hi\") ");
        let outcome = apply_patch_to_repo(repo.path(), &patch).unwrap();
        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "expected Applied, got {outcome:?}"
        );
        let content = std::fs::read_to_string(repo.path().join("main.go")).unwrap();
        assert!(
            content.contains("println(\"hi\")"),
            "file should contain the applied change, got:\n{content}"
        );
    }

    #[test]
    fn a_patch_against_stale_context_fails_the_check_and_leaves_the_file_untouched() {
        let repo = init_repo(&[(
            "main.go",
            "package main\n\nfunc main() {\n\tprintln(\"already different\")\n}\n",
        )]);
        let patch = make_patch("", " println(\"hi\") ");
        let outcome = apply_patch_to_repo(repo.path(), &patch).unwrap();
        assert!(
            matches!(outcome, ApplyOutcome::FailedCheck { .. }),
            "expected FailedCheck, got {outcome:?}"
        );
        let content = std::fs::read_to_string(repo.path().join("main.go")).unwrap();
        assert!(
            content.contains("already different"),
            "file must be untouched when the sanity check fails, got:\n{content}"
        );
    }

    #[test]
    fn a_patch_that_breaks_go_preserves_the_worktree_and_index() {
        let repo = init_repo(&[("main.go", "package main\n\nfunc main() {}\n")]);
        // This patch applies cleanly (context matches) but replaces the
        // closing brace with an unrelated line, leaving main.go unparseable.
        let patch = "diff --git a/main.go b/main.go\nindex 0000000..1111111 100644\n--- a/main.go\n+++ b/main.go\n@@ -1,3 +1,3 @@\n package main\n \n-func main() {}\n+func main() {\n";
        let outcome = apply_patch_to_repo(repo.path(), patch).unwrap();
        assert!(
            matches!(outcome, ApplyOutcome::RejectedAfterParseFailure { .. }),
            "expected RejectedAfterParseFailure, got {outcome:?}"
        );
        let content = std::fs::read_to_string(repo.path().join("main.go")).unwrap();
        assert_eq!(content, "package main\n\nfunc main() {}\n");
        let index = Command::new("git")
            .args(["diff", "--cached", "--exit-code"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(index.status.success(), "failed apply changed the index");
    }
}
