//! Cross-file analyzers report a coverage gap for every rule, function and
//! unresolved call they give up on. A five-line Rust change can then print
//! 80 near-identical warnings, the same file once per rule. That volume
//! hides the gap a reviewer should act on. This folds the list to one issue
//! per analyzer and file, keeping every reason, rule and line in its detail,
//! for warnings and rendered reports. The JSON report keeps the full list.

use std::collections::{BTreeSet, HashMap};

use autoreview_schema::AnalysisCoverageIssue;

/// Groups `issues` so each `(analyzer, path)` pair appears once, in the order
/// first seen. Issues without a path are kept as they are, and a group of
/// one is unchanged.
pub fn group_coverage_by_file(issues: Vec<AnalysisCoverageIssue>) -> Vec<AnalysisCoverageIssue> {
    let mut groups: Vec<Vec<AnalysisCoverageIssue>> = Vec::new();
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    for issue in issues {
        let Some(path) = issue.path.clone() else {
            groups.push(vec![issue]);
            continue;
        };
        match index.get(&(issue.analyzer.clone(), path.clone())) {
            Some(&at) => groups[at].push(issue),
            None => {
                index.insert((issue.analyzer.clone(), path), groups.len());
                groups.push(vec![issue]);
            }
        }
    }
    groups.into_iter().map(merge_file).collect()
}

/// A gap that cross-file analysis hit in a file the diff did not change,
/// such as an imported module. It limits how far results reach through that
/// file, but nothing is missing from the review of the changed files, so it
/// is reported without failing the review gate. Gaps without a path (a
/// missing tool, a failed analyzer) are never advisory.
pub fn is_advisory_coverage(issue: &AnalysisCoverageIssue, changed_files: &[String]) -> bool {
    issue
        .path
        .as_deref()
        .is_some_and(|path| !changed_files.iter().any(|changed| changed == path))
}

fn merge_file(mut issues: Vec<AnalysisCoverageIssue>) -> AnalysisCoverageIssue {
    if issues.len() == 1 {
        return issues.remove(0);
    }
    let first = issues[0].clone();
    let rules: BTreeSet<_> = issues.iter().filter_map(|issue| issue.rule.as_deref()).collect();
    let lines: BTreeSet<_> = issues.iter().filter_map(|issue| issue.line).collect();
    let mut details = Vec::new();
    for issue in &issues {
        if !details.contains(&issue.detail.as_str()) {
            details.push(issue.detail.as_str());
        }
    }
    let mut detail = format!("{} coverage gaps in this file", issues.len());
    if !rules.is_empty() {
        detail.push_str(&format!(" for {}", join(rules.iter())));
    }
    if !lines.is_empty() {
        detail.push_str(&format!(" at lines {}", join(lines.iter())));
    }
    detail.push_str(&format!(": {}", details.join(" ")));
    AnalysisCoverageIssue {
        scope: if issues.iter().all(|issue| issue.scope == first.scope) { first.scope } else { "file".into() },
        line: (lines.len() == 1).then(|| lines.into_iter().next()).flatten(),
        rule: (rules.len() == 1 && issues.iter().all(|issue| issue.rule.is_some()))
            .then(|| rules.into_iter().next().map(str::to_owned))
            .flatten(),
        detail,
        ..first
    }
}

fn join<T: std::fmt::Display>(items: impl Iterator<Item = T>) -> String {
    items.map(|item| item.to_string()).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(path: &str, reason: &str, rule: Option<&str>, line: Option<u32>) -> AnalysisCoverageIssue {
        AnalysisCoverageIssue {
            analyzer: "call-sequence".into(),
            reason: reason.into(),
            scope: "function".into(),
            path: Some(path.into()),
            line,
            rule: rule.map(str::to_owned),
            detail: format!("{reason} detail."),
        }
    }

    #[test]
    fn folds_rules_and_reasons_into_one_issue_per_changed_file() {
        let grouped = group_coverage_by_file(
            vec![
                issue("src/a.rs", "unsupported_rust_control_flow", Some("rule-one"), Some(4)),
                issue("src/a.rs", "unsupported_rust_control_flow", Some("rule-two"), Some(4)),
                issue("src/a.rs", "unresolved_helper_target", Some("rule-one"), Some(9)),
            ],
        );
        assert_eq!(grouped.len(), 1, "{grouped:#?}");
        let merged = &grouped[0];
        assert_eq!(merged.path.as_deref(), Some("src/a.rs"));
        assert_eq!(merged.reason, "unsupported_rust_control_flow");
        assert_eq!(merged.rule, None);
        assert_eq!(merged.line, None);
        assert!(merged.detail.starts_with("3 coverage gaps in this file for rule-one, rule-two at lines 4, 9:"), "{}", merged.detail);
        assert!(merged.detail.contains("unresolved_helper_target detail."));
    }

    #[test]
    fn keeps_files_and_analyzers_apart() {
        let mut other = issue("src/b.rs", "unresolved_rust_module_import", None, Some(1));
        other.scope = "dependency".into();
        let mut dataflow = issue("src/a.rs", "unresolved_helper_target", None, Some(2));
        dataflow.analyzer = "dataflow".into();
        let grouped = group_coverage_by_file(vec![
            issue("src/a.rs", "unresolved_helper_target", Some("rule-one"), Some(2)),
            other.clone(),
            dataflow.clone(),
            issue("src/a.rs", "unresolved_helper_target", Some("rule-two"), Some(2)),
        ]);
        assert_eq!(grouped.len(), 3, "{grouped:#?}");
        assert_eq!(grouped[0].line, Some(2));
        assert!(grouped[0].detail.starts_with("2 coverage gaps in this file for rule-one, rule-two at lines 2:"));
        assert_eq!(grouped[1], other);
        assert_eq!(grouped[2], dataflow);
    }

    #[test]
    fn only_gaps_in_unchanged_files_are_advisory() {
        let changed = vec!["src/a.rs".to_string()];
        let mut dependency = issue("src/dep.rs", "unresolved_rust_module_import", None, Some(1));
        dependency.scope = "dependency".into();
        assert!(is_advisory_coverage(&dependency, &changed));
        let mut in_changed = dependency.clone();
        in_changed.path = Some("src/a.rs".into());
        assert!(!is_advisory_coverage(&in_changed, &changed));
        let mut without_path = dependency.clone();
        without_path.path = None;
        assert!(!is_advisory_coverage(&without_path, &changed));
        assert!(is_advisory_coverage(&issue("src/dep.rs", "unsupported_rust_control_flow", None, None), &changed));
        assert!(!is_advisory_coverage(&issue("src/a.rs", "unsupported_rust_control_flow", None, None), &changed));
    }

    #[test]
    fn keeps_single_issues_and_analyzer_issues_unchanged() {
        let single = issue("src/a.rs", "unresolved_helper_target", Some("rule-one"), Some(3));
        let analyzer = AnalysisCoverageIssue { path: None, scope: "analyzer".into(), ..single.clone() };
        let grouped = group_coverage_by_file(vec![analyzer.clone(), single.clone()]);
        assert_eq!(grouped, vec![analyzer, single]);
    }
}
