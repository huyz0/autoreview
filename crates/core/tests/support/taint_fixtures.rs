use std::path::{Path, PathBuf};

use autoreview_core::run_dataflow_check;

use crate::fixture_rule_selection::TaintRuleMeta;

pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("rules")
}

fn extension_for_language(language: &str) -> &'static str {
    match language {
        "Go" => "go",
        "Java" => "java",
        "Kotlin" => "kt",
        "JavaScript" => "js",
        "TypeScript" => "ts",
        "Rust" => "rs",
        "Python" => "py",
        "Ruby" => "rb",
        "Php" => "php",
        other => panic!("taint_rule_conformance doesn't know the fixture extension for language {other:?} — add it to extension_for_language"),
    }
}

fn scan_filename_for_language(language: &str) -> &'static str {
    match language {
        "Go" => "main.go",
        "Java" => "Main.java",
        "Kotlin" => "Main.kt",
        "JavaScript" => "main.js",
        "TypeScript" => "main.ts",
        "Rust" => "main.rs",
        "Python" => "main.py",
        "Ruby" => "main.rb",
        "Php" => "main.php",
        other => panic!("taint_rule_conformance doesn't know the scan filename for language {other:?} — add it to scan_filename_for_language"),
    }
}

pub fn write_single_file(filename: &str, contents: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(filename), contents).unwrap();
    dir
}

pub fn check_selected_taint_fixtures(rules: &[TaintRuleMeta]) {
    assert!(
        !rules.is_empty(),
        "the selection contains no taint fixture cases"
    );
    check_taint_fixtures(rules);
    eprintln!(
        "checked positive and clean fixtures for {} taint rule(s)",
        rules.len()
    );
}

pub fn check_taint_fixtures(rules: &[TaintRuleMeta]) {
    let mut failures = Vec::new();

    for rule in rules {
        let ext = extension_for_language(&rule.language);
        let filename = scan_filename_for_language(&rule.language);
        let fixture_dir = fixtures_dir().join(&rule.id);
        let positive_path = fixture_dir.join(format!("positive.{ext}"));
        let negative_path = fixture_dir.join(format!("negative.{ext}"));

        let (Ok(positive), Ok(negative)) = (
            std::fs::read_to_string(&positive_path),
            std::fs::read_to_string(&negative_path),
        ) else {
            failures.push(format!(
                "{}: missing fixture files (expected {} and {})",
                rule.id,
                positive_path.display(),
                negative_path.display()
            ));
            continue;
        };

        let positive_dir = write_single_file(filename, &positive);
        if let Ok(template) = std::fs::read(fixture_dir.join("template.yaml")) {
            std::fs::write(positive_dir.path().join("template.yaml"), template).unwrap();
        }
        let positive_findings =
            run_dataflow_check(positive_dir.path(), &[filename.to_string()], &[]);
        let positive_matches: Vec<_> = positive_findings
            .iter()
            .filter(|f| f.source.rule_id.as_deref() == Some(rule.id.as_str()))
            .collect();
        if positive_matches.len() != 1 {
            failures.push(format!(
                "{}: expected exactly 1 match on positive fixture, got {} (all findings: {:?})",
                rule.id,
                positive_matches.len(),
                positive_findings
                    .iter()
                    .map(|f| f.source.rule_id.clone())
                    .collect::<Vec<_>>()
            ));
        }

        let negative_dir = write_single_file(filename, &negative);
        if let Ok(template) = std::fs::read(fixture_dir.join("template.yaml")) {
            std::fs::write(negative_dir.path().join("template.yaml"), template).unwrap();
        }
        let negative_findings =
            run_dataflow_check(negative_dir.path(), &[filename.to_string()], &[]);
        let negative_matches: Vec<_> = negative_findings
            .iter()
            .filter(|f| f.source.rule_id.as_deref() == Some(rule.id.as_str()))
            .collect();
        if !negative_matches.is_empty() {
            failures.push(format!(
                "{}: expected 0 matches on negative fixture, got {}",
                rule.id,
                negative_matches.len()
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "taint rule conformance failures ({} rule(s) checked):\n{}",
        rules.len(),
        failures.join("\n")
    );
}
