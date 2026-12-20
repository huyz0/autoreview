//! `autoreview diff --execute repro` end to end, with a scripted `claude`
//! on PATH standing in for the model and a real Go toolchain running the
//! generated test.

use std::path::Path;

use assert_cmd::Command;
use autoreview_test_support::init_repo;
use serde_json::Value;

const BASE: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n";
const HEAD: &str = "package demo\n\nfunc Clamp(v, hi int) int {\n\tif v >= hi {\n\t\treturn hi - 1\n\t}\n\treturn v\n}\n";

/// Answers each kind of prompt the review sends: one correctness finding
/// from the correctness specialist, keep from the verifier, a Go test from
/// the repro writer, and yes from the repro judge.
const FAKE_CLAUDE: &str = r##"#!/usr/bin/env python3
import json, sys

if "--version" in sys.argv:
    print("2.1.0 (fake)")
    sys.exit(0)
system = sys.argv[sys.argv.index("--append-system-prompt") + 1] if "--append-system-prompt" in sys.argv else ""
prompt = sys.stdin.read()
if "Write the smallest automated test" in prompt:
    test = 'package demo\n\nimport "testing"\n\nfunc TestAutoreviewReproClamp(t *testing.T) {\n\tif got := Clamp(5, 5); got != 5 {\n\t\tt.Fatalf("Clamp(5, 5) = %d, want 5", got)\n\t}\n}\n'
    body = {"skip": False, "reason": "Clamp at the limit", "file": "clamp_autoreview_test.go", "mode": "create", "name": "TestAutoreviewReproClamp", "code": test}
elif "Does this failure demonstrate" in prompt:
    body = {"demonstrates": True, "reason": "Clamp(5, 5) returned 4"}
elif "skeptical verifier" in prompt:
    body = {"keep": True, "reason": "real"}
elif "# Correctness review" in system:
    body = {"findings": [{
        "category": "correctness", "severity": "high", "confidence": 0.7,
        "title": "Clamp returns hi-1 at the limit",
        "message": "Clamp(5, 5) returns 4: a value equal to hi should be kept.",
        "location": {"path": "clamp.go", "range": {"startLine": 4, "endLine": 4}, "snippet": "\tif v >= hi {"},
    }]}
else:
    body = {"findings": []}
text = "```json\n" + json.dumps(body) + "\n```"
print(json.dumps({"type": "result", "subtype": "success", "result": text, "total_cost_usd": 0.0,
                  "usage": {"input_tokens": 1, "output_tokens": 1}}))
"##;

fn have(binary: &str) -> bool {
    std::process::Command::new(binary)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
        || std::process::Command::new(binary)
            .arg("version")
            .output()
            .is_ok_and(|output| output.status.success())
}

#[cfg(unix)]
fn fake_claude(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("claude");
    std::fs::write(&path, FAKE_CLAUDE).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn a_reproduced_finding_carries_its_test_and_gains_confidence() {
    if !have("go") || !have("python3") {
        return;
    }
    let repo = init_repo(&[("go.mod", "module demo\n\ngo 1.21\n"), ("clamp.go", BASE)]);
    repo.commit(&[("clamp.go", HEAD)], "clamp at the limit");
    let bin = tempfile::tempdir().unwrap();
    fake_claude(bin.path());
    let config_home = tempfile::tempdir().unwrap();
    let path = format!("{}:{}", bin.path().display(), std::env::var("PATH").unwrap_or_default());
    let report = repo.path().join("report.json");
    let output = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .env("PATH", path)
        .env("XDG_CONFIG_HOME", config_home.path())
        .args(["diff", "--base", "HEAD~1", "--tier", "standard", "--aspects", "correctness"])
        .args(["--execute", "repro", "--execute-untrusted", "--report-json"])
        .arg(&report)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("✓ reproduced by clamp_autoreview_test.go::TestAutoreviewReproClamp"), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    let report: Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["title"] == "Clamp returns hi-1 at the limit")
        .expect("the agent finding is reported");
    assert_eq!(finding["confidence"], 0.95);
    let reproduction = &finding["meta"]["reproduction"];
    assert_eq!(reproduction["status"], "reproduced");
    assert_eq!(reproduction["head"]["outcome"], "failed");
    assert_eq!(reproduction["base"]["outcome"], "passed");
    assert!(reproduction["head"]["excerpt"].as_str().unwrap().contains("want 5"));
    assert!(report["costs"]["perStage"]["execution"].is_object(), "{}", report["costs"]);
    // The user's tree is never touched.
    assert!(!repo.path().join("clamp_autoreview_test.go").exists());
}
