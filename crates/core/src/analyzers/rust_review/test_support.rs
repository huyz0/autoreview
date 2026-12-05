use autoreview_schema::AgentFinding;

use super::{analyze_file, run_rust_review};

pub(super) fn count_rule(source: &str, id: &str) -> usize {
    count_findings(&analyze_file("src/lib.rs", source), id)
}

pub(super) fn count_manifest_rule(source: &str, manifest: &str, paths: &[&str], id: &str) -> usize {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(root.join("src/lib.rs"), source).unwrap();
    std::fs::write(root.join("Cargo.toml"), manifest).unwrap();
    let changed: Vec<_> = paths.iter().map(|path| (*path).to_owned()).collect();
    count_findings(&run_rust_review(root, &changed), id)
}

fn count_findings(findings: &[AgentFinding], id: &str) -> usize {
    findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
        .count()
}
