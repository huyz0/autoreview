//! The check of the Qedo models that a change edits.

use assert_cmd::Command;
use autoreview_test_support::init_repo;

const JAR: &str = "model \"Jar\"\nvar cookies: 0..2 = 2\nvar eaten: 0..2 = 0\naction take:\n    when cookies > 0\n    cookies -= 1\n    eaten += 1\ndone when cookies == 0\nexpect \"sum\": always cookies + eaten == 2\n";

fn has_qedo() -> bool {
    std::process::Command::new("qedo").arg("--version").output().is_ok_and(|output| output.status.success())
}

/// What is printed, and the report.
fn review(repo: &std::path::Path, arguments: &[&str]) -> (String, serde_json::Value) {
    let home = tempfile::tempdir().unwrap();
    let report = home.path().join("report.json");
    let mut command = Command::cargo_bin("autoreview").unwrap();
    command.env("HOME", home.path()).env_remove("XDG_CONFIG_HOME").env_remove("XDG_CACHE_HOME").current_dir(repo);
    command.args(["diff", "--base", "HEAD~1", "--head", "HEAD", "--static-only", "--report-json"]).arg(&report).args(arguments);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    (String::from_utf8(output.stdout).unwrap(), serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap())
}

fn of_qedo(report: &serde_json::Value) -> Vec<&serde_json::Value> {
    report["findings"].as_array().unwrap().iter().filter(|finding| finding["source"]["tool"] == "qedo").collect()
}

#[test]
fn a_change_that_breaks_a_model() {
    if !has_qedo() {
        return;
    }
    let user = "use \"defs.qed\" as D\nmodel \"User\"\nvar x: 0..5 = 0\naction go:\n    when x < D.most\n    x += 1\ndone when x == D.most\nexpect \"small\": always x <= 2\n";
    let repo = init_repo(&[("jar.qed", JAR), ("user.qed", user), ("defs.qed", "model \"Defs\"\ndef most = 2\n"), ("old/moved.qed", &JAR.replace("Jar", "Moved"))]);
    let moved = format!("{}expect \"few\": always cookies <= 2\n", JAR.replace("Jar", "Moved"));
    let wrong = JAR.replace("eaten += 1", "eaten += 0");
    std::fs::rename(repo.path().join("old/moved.qed"), repo.path().join("moved.qed")).unwrap();
    repo.commit(&[("jar.qed", &wrong), ("defs.qed", "model \"Defs\"\ndef most = 3\n"), ("moved.qed", &moved)], "break");
    // The failing rules are on lines that the change leaves alone, and one is in another file.
    for scope in [&[][..], &["--changed-lines"], &["--changed-lines", "--new-findings"]] {
        let (printed, report) = review(repo.path(), scope);
        let mut places: Vec<_> = of_qedo(&report).iter().map(|finding| (finding["location"]["path"].as_str().unwrap(), finding["location"]["range"]["startLine"].as_u64().unwrap(), finding["severity"].as_str().unwrap())).collect();
        places.sort();
        assert_eq!(places, [("jar.qed", 9, "high"), ("user.qed", 8, "high")], "{printed}");
        let checks: Vec<_> = report["modelChecks"].as_array().unwrap().iter().map(|check| (check["file"].as_str().unwrap(), check["result"].as_str().unwrap())).collect();
        assert_eq!(checks, [("defs.qed", "holds"), ("jar.qed", "fails"), ("moved.qed", "holds"), ("user.qed", "fails")]);
        assert!(printed.contains("[qedo] moved.qed:1 holds: all rules hold in all 3 state(s)"), "{printed}");
    }
    let home = tempfile::tempdir().unwrap();
    let mut command = Command::cargo_bin("autoreview").unwrap();
    command.env("HOME", home.path()).env_remove("XDG_CONFIG_HOME").env_remove("XDG_CACHE_HOME").current_dir(repo.path());
    let run = command.args(["diff", "--base", "HEAD~1", "--head", "HEAD", "--static-only"]).assert().success();
    let printed = String::from_utf8(run.get_output().stdout.clone()).unwrap();
    let report = printed.split_whitespace().find(|word| word.ends_with("report.json")).unwrap_or_else(|| panic!("{printed}"));
    let beside = |name: &str| std::fs::read_to_string(std::path::Path::new(report).with_file_name(name)).unwrap();
    assert!(beside("report.md").contains("- `jar.qed:1` Jar **fails** · the rule \"sum\"\n"), "{}", beside("report.md"));
    assert!(beside("index.md").contains("Qedo models: fails: 2 | holds: 2\n"));
    let (_, report) = review(repo.path(), &["--aspects", "security"]);
    assert!(report["modelChecks"].is_null() && of_qedo(&report).is_empty());
}

#[test]
fn the_check_can_be_off_and_needs_no_qedo_without_models() {
    let repo = init_repo(&[("jar.qed", JAR), (".autoreview/config.yaml", "qedo:\n  enabled: false\n")]);
    repo.commit(&[("jar.qed", &JAR.replace("eaten += 1", "eaten += 0"))], "break");
    let gaps = |report: &serde_json::Value| report["analysisCoverage"].as_array().into_iter().flatten().filter(|gap| gap["analyzer"] == "qedo").count();
    let (_, report) = review(repo.path(), &[]);
    assert!(report["modelChecks"].is_null() && of_qedo(&report).is_empty());
    assert_eq!(gaps(&report), 0);
    repo.commit(&[("notes.txt", "a jar\n"), (".autoreview/config.yaml", "{}\n")], "no model");
    let (_, report) = review(repo.path(), &[]);
    assert!(report["modelChecks"].is_null() && gaps(&report) == 0);
}
