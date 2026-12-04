use std::path::Path;
use std::process::Command;

use autoreview_core::rule_packs::resolve_rule_packs;
use autoreview_core::run_ast_grep;
use autoreview_schema::{RulePackConfig, RulePackSourceConfig, RulePackTrust};

#[test]
fn spring_pack_passes_positive_and_negative_cases() {
    let core = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = tempfile::tempdir().unwrap();
    let configurations = ["spring", "spring-web-security-policy"].map(|id| RulePackConfig {
        id: id.to_owned(),
        source: RulePackSourceConfig::Local {
            path: core
                .join("../../packs")
                .join(id)
                .to_string_lossy()
                .into_owned(),
        },
        trust: RulePackTrust::Full,
    });
    let packs: Vec<_> = resolve_rule_packs(workspace.path(), workspace.path(), &configurations)
        .into_iter()
        .map(|(_, pack)| pack.unwrap())
        .collect();
    let fixtures = core.join("tests/fixtures/spring-pack");
    let mut paths = Vec::new();
    let mut expectations = Vec::new();
    for fixture in std::fs::read_dir(&fixtures).unwrap() {
        let fixture = fixture.unwrap();
        let id = fixture.file_name().into_string().unwrap();
        let extension = if id.starts_with("java-") {
            "java"
        } else {
            "kt"
        };
        for (case, expected) in [("positive", 1), ("negative", 0)] {
            let path = format!("{id}/{case}.{extension}");
            let destination = workspace.path().join(&path);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            std::fs::copy(fixtures.join(&path), &destination).unwrap();
            expectations.push((path.clone(), id.clone(), expected));
            paths.push(path);
        }
    }
    assert!(!paths.is_empty());
    if !Command::new("ast-grep")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping Spring pattern execution: ast-grep is unavailable");
        return;
    }
    let findings = run_ast_grep(workspace.path(), &paths, &packs).unwrap();
    let mut failures = Vec::new();
    for (path, id, expected) in expectations {
        let actual = findings
            .iter()
            .filter(|finding| {
                finding.location.path.replace('\\', "/") == path
                    && finding.source.rule_id.as_deref() == Some(&id)
            })
            .count();
        if expected != actual {
            failures.push(format!("{path} expected {expected} matches, got {actual}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
