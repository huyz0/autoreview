use std::process::Command;

use autoreview_schema::{
    ExecutionConfig, FindingFingerprints, FindingSource, FindingSourceKind, FixLabel, Location,
    LocationRange, Severity, Side as LineSide,
};

use super::*;
use crate::execution::repro::{META_KEY, ReproTest};
use crate::execution::{PlaceMode, SandboxKind};

const HEAD: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v >= hi {\n\t\treturn hi - 1\n\t}\n\treturn v\n}\n";
const KEPT_TEST: &str = "package demo\n\nimport \"testing\"\n\nfunc TestClampBelow(t *testing.T) {\n\tif got := Clamp(1, 5); got != 1 {\n\t\tt.Fatal(got)\n\t}\n}\n";
const REPRO_TEST: &str = "package demo\n\nimport \"testing\"\n\nfunc TestAutoreviewReproClamp(t *testing.T) {\n\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatalf(\"Clamp(5, 5) = %d, want 5\", got)\n\t}\n}\n";

/// A diff of `clamp.go` from HEAD to `fixed`.
fn patch_for(fixed_body: &str) -> String {
    let old: Vec<&str> = HEAD.lines().collect();
    let new: Vec<&str> = fixed_body.lines().collect();
    let mut patch = format!(
        "diff --git a/clamp.go b/clamp.go\n--- a/clamp.go\n+++ b/clamp.go\n@@ -1,{} +1,{} @@\n",
        old.len(),
        new.len()
    );
    for line in &old {
        patch.push_str(&format!("-{line}\n"));
    }
    for line in &new {
        patch.push_str(&format!("+{line}\n"));
    }
    patch
}

const FIXED: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n";
const NO_BUILD: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn w\n}\n";
/// Passes the repro test but breaks `TestClampBelow`.
const GAMED: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\treturn hi\n}\n";

fn git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A head checkout of a Go module with one passing test, or `None`
/// without Go.
fn go_env(extra: &[(&str, &str)]) -> Option<(tempfile::TempDir, ExecutionEnv)> {
    let go = Command::new("go").arg("version").output();
    if !go.is_ok_and(|output| output.status.success()) {
        return None;
    }
    let scratch = tempfile::tempdir().unwrap();
    let head = scratch.path().join("head");
    std::fs::create_dir_all(&head).unwrap();
    std::fs::create_dir_all(scratch.path().join("cache")).unwrap();
    std::fs::write(head.join("go.mod"), "module demo\n\ngo 1.21\n").unwrap();
    std::fs::write(head.join("clamp.go"), HEAD).unwrap();
    std::fs::write(head.join("clamp_test.go"), KEPT_TEST).unwrap();
    for (path, body) in extra {
        std::fs::write(head.join(path), body).unwrap();
    }
    git(&head, &["init", "-q"]);
    git(&head, &["add", "-A"]);
    git(&head, &["commit", "-qm", "head"]);
    let env = ExecutionEnv {
        base: head.clone(),
        head,
        cache: scratch.path().join("cache"),
        sandbox: SandboxKind::None,
        config: ExecutionConfig {
            flake_runs: 1,
            ..Default::default()
        },
        copies: Default::default(),
        packages: Default::default(),
    };
    Some((scratch, env))
}

fn finding(reproduced: bool) -> Finding {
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
        title: "Clamp returns hi-1 at the limit".into(),
        message: "Clamp(5, 5) returns 4.".into(),
        location: Location {
            path: "clamp.go".into(),
            range: LocationRange {
                start_line: 4,
                ..Default::default()
            },
            snippet: "if v >= hi {".into(),
            side: LineSide::New,
        },
        related_locations: None,
        suggestion: None,
        tags: None,
        meta: None,
    };
    if reproduced {
        let reproduction = Reproduction {
            status: ReproStatus::Reproduced,
            reason: "Clamp(5, 5) returned 4".into(),
            test: Some(ReproTest {
                file: "clamp_autoreview_test.go".into(),
                name: "TestAutoreviewReproClamp".into(),
                mode: PlaceMode::Create,
                code: REPRO_TEST.into(),
                command: String::new(),
                race: false,
            }),
            head: None,
            base: None,
            attempts: 1,
            retries: Vec::new(),
        };
        let value = serde_json::to_value(&reproduction).unwrap();
        finding.meta = Some([(META_KEY.to_string(), value)].into_iter().collect());
    }
    finding
}

fn gone(_: &Path, _: &[String]) -> FixCheck {
    check(FixCheckKind::FindingGone, FixCheckStatus::Passed, None, "")
}

fn statuses(verification: &FixVerification) -> Vec<(FixCheckKind, FixCheckStatus)> {
    verification
        .checks
        .iter()
        .map(|check| (check.kind, check.status))
        .collect()
}

#[test]
fn a_real_fix_is_verified() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let verification = check_fix(&env, &finding(true), &patch_for(FIXED), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Verified, "{verification:#?}");
    use FixCheckKind::*;
    use FixCheckStatus::*;
    assert_eq!(
        statuses(&verification),
        vec![
            (Applies, Passed),
            (FindingGone, Passed),
            (Builds, Passed),
            (ReproTest, Passed),
            (ExistingTests, Passed)
        ]
    );
    assert!(
        !env.head.join("clamp_autoreview_test.go").exists(),
        "the repro test must be taken out again"
    );
}

#[test]
fn a_fix_that_does_not_compile_is_rejected_at_the_build() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let verification = check_fix(&env, &finding(true), &patch_for(NO_BUILD), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Rejected);
    let failure = verification.failure().unwrap();
    assert_eq!(failure.kind, FixCheckKind::Builds);
    assert!(
        failure.detail.contains("undefined: w"),
        "{}",
        failure.detail
    );
    assert_eq!(verification.checks.len(), 3, "later checks must not run");
}

/// Two projects, each with the exit status of its build without the fix and
/// with it. The build command reads the status from the first line of
/// `x.ts`, which the fix changes; 9 means that it never ends.
#[test]
fn each_projects_build_counts_unless_it_fails_without_the_fix() {
    let again = "already failing without the fix";
    for (projects, status, detail) in [
        (["0 0", "0 0"], FixCheckStatus::Passed, "".to_string()),
        (["0 1", "0 0"], FixCheckStatus::Failed, "exits 1".into()),
        (["0 0", "0 1"], FixCheckStatus::Failed, "exits 1".into()),
        (["1 1", "0 0"], FixCheckStatus::Skipped, again.into()),
        (["1 1", "0 1"], FixCheckStatus::Failed, "exits 1".into()),
        (["1 1", "1 1"], FixCheckStatus::Skipped, format!("{again}; {again}")),
        (["1 0", "0 0"], FixCheckStatus::Passed, "".into()),
        // Not installed (127), and not a failure of the unfixed code.
        (["127 127", "0 1"], FixCheckStatus::Failed, "exits 1".into()),
        (["127 127", "0 0"], FixCheckStatus::Skipped, "the build command's program is not installed".into()),
        (["127 1", "0 0"], FixCheckStatus::Failed, "exits 1".into()),
        // Runs into the time limit.
        (["9 1", "0 0"], FixCheckStatus::Failed, "exits 1".into()),
        (["0 9", "0 1"], FixCheckStatus::Failed, "exits 1".into()),
        (["0 9", "0 0"], FixCheckStatus::Skipped, "timed out; raise execution.runTimeoutSec".into()),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let head = scratch.path().join("head");
        let mut patch = String::new();
        for (name, statuses) in ["a", "b"].iter().zip(projects) {
            let (old, new) = statuses.split_once(' ').unwrap();
            std::fs::create_dir_all(head.join(name)).unwrap();
            std::fs::write(head.join(name).join("package.json"), "{}").unwrap();
            std::fs::write(head.join(name).join("x.ts"), format!("{old}\n")).unwrap();
            // With a second line, so that there is a change in every case.
            patch += &format!("--- a/{name}/x.ts\n+++ b/{name}/x.ts\n@@ -1 +1,2 @@\n-{old}\n+{new}\n+// fixed\n");
        }
        git(&head, &["init", "-q"]);
        let mut config = ExecutionConfig { run_timeout_sec: 4, ..Default::default() };
        let command = "status=$(head -n 1 x.ts); [ $status = 9 ] && sleep 30; echo exits $status; exit $status";
        config.fix.build_commands.insert("typescript".into(), command.into());
        let env = ExecutionEnv {
            base: head.clone(),
            head: head.clone(),
            cache: scratch.path().join("cache"),
            sandbox: SandboxKind::None,
            config,
            copies: Default::default(),
            packages: Default::default(),
        };
        let patch_file = scratch.path().join("fix.patch");
        std::fs::write(&patch_file, &patch).unwrap();
        let (applied, paths) = apply(&head, &patch_file);
        let built = build(&env, &head, &patch_file, &paths.unwrap_or_else(|| panic!("{applied:?}")));
        assert_eq!((built.status, built.detail.trim()), (status, detail.as_str()), "{projects:?}");
        let left = std::fs::read_to_string(head.join("a/x.ts")).unwrap();
        assert!(left.ends_with("// fixed\n"), "the fix stays applied");
    }
}

#[test]
fn a_fix_that_breaks_a_passing_test_is_rejected() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let verification = check_fix(&env, &finding(true), &patch_for(GAMED), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Rejected, "{verification:#?}");
    assert_eq!(
        verification.failure().unwrap().kind,
        FixCheckKind::ExistingTests
    );
    assert!(
        verification
            .failure()
            .unwrap()
            .detail
            .contains("TestClampBelow")
    );
}

#[test]
fn tests_that_already_fail_without_the_fix_are_not_held_against_it() {
    let broken = "package demo\n\nimport \"testing\"\n\nfunc TestAlwaysFails(t *testing.T) {\n\tt.Fatal(\"broken before the fix\")\n}\n";
    let Some((_scratch, env)) = go_env(&[("broken_test.go", broken)]) else {
        return;
    };
    let verification = check_fix(&env, &finding(false), &patch_for(FIXED), 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Builds, "{verification:#?}");
    let tests = verification.checks.last().unwrap();
    assert_eq!(
        (tests.kind, tests.status),
        (FixCheckKind::ExistingTests, FixCheckStatus::Skipped)
    );
    assert!(
        tests.detail.contains("already failing without the fix"),
        "{}",
        tests.detail
    );
    assert_eq!(
        std::fs::read_to_string(env.head.join("clamp.go")).unwrap(),
        FIXED,
        "the fix stays applied"
    );
}

#[test]
fn a_patch_that_does_not_apply_stops_at_the_first_check() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let stale = patch_for(FIXED).replace("-\tif v >= hi {", "-\tif v >= limit {");
    let verification = check_fix(&env, &finding(true), &stale, 1, &mut gone).unwrap();
    assert_eq!(verification.label, FixLabel::Rejected);
    assert_eq!(
        statuses(&verification),
        vec![(FixCheckKind::Applies, FixCheckStatus::Failed)]
    );
}

#[test]
fn the_finding_still_firing_stops_the_ladder() {
    let Some((_scratch, env)) = go_env(&[]) else {
        return;
    };
    let mut still_there = |_: &Path, paths: &[String]| {
        assert_eq!(paths, ["clamp.go"]);
        check(
            FixCheckKind::FindingGone,
            FixCheckStatus::Failed,
            None,
            "rule still fires",
        )
    };
    let verification =
        check_fix(&env, &finding(true), &patch_for(FIXED), 1, &mut still_there).unwrap();
    assert_eq!(verification.label, FixLabel::Rejected);
    assert_eq!(verification.checks.len(), 2);
}

#[test]
fn output_tail_keeps_the_end() {
    let long = format!("{}error: here", "x".repeat(5000));
    let tail = output_tail(&long);
    assert!(tail.starts_with("...") && tail.ends_with("error: here"));
    assert!(tail.len() <= DETAIL_BYTES + 3);
}
