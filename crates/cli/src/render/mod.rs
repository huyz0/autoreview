pub mod index;
pub mod markdown;
pub mod sarif;
pub(crate) mod web;

pub use index::render_index;
pub use markdown::render_markdown;
pub use sarif::render_sarif;

fn render_analyzer_warnings(out: &mut String, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    out.push_str("## Analyzer warnings\n\n");
    for warning in warnings {
        out.push_str(&format!(
            "- {}\n",
            warning.lines().collect::<Vec<_>>().join(" ")
        ));
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use autoreview_schema::{
        DiffStats, Finding, FindingFingerprints, FindingSource, FindingSourceKind, Location,
        LocationRange, PlanBudgets, ReviewPlan, ReviewReport, ReviewTarget, Severity, Side,
        SuppressedFinding, SuppressedReason, Tier, TriageSignalScore,
    };

    fn make_finding(
        severity: Severity,
        category: &str,
        title: &str,
        path: &str,
        line: u32,
    ) -> Finding {
        Finding {
            id: format!("f-{title}"),
            fingerprints: FindingFingerprints {
                primary: title.to_string(),
                secondary: None,
            },
            source: FindingSource {
                kind: FindingSourceKind::Analyzer,
                tool: "ast-grep".into(),
                rule_id: Some("some-rule".into()),
                aspect: None,
                backend: None,
            },
            category: category.to_string(),
            severity,
            confidence: 1.0,
            title: title.to_string(),
            message: format!("{title} is a problem"),
            location: Location {
                path: path.to_string(),
                range: LocationRange {
                    start_line: line,
                    start_col: None,
                    end_line: None,
                    end_col: None,
                },
                snippet: "x == x".into(),
                side: Side::New,
            },
            related_locations: None,
            suggestion: None,
            tags: None,
            meta: None,
        }
    }

    fn make_report(findings: Vec<Finding>, suppressed: Vec<SuppressedFinding>) -> ReviewReport {
        ReviewReport {
            run_id: "run-123".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            target: ReviewTarget {
                repo_root: "/repo".into(),
                base_ref: "main~1".into(),
                head_ref: "main".into(),
                commits: None,
                diff_stats: DiffStats {
                    files: 1,
                    additions: 5,
                    deletions: 1,
                    languages: HashMap::new(),
                },
            },
            plan: ReviewPlan {
                tier: Tier::Standard,
                score: 22.7,
                signals: vec![TriageSignalScore {
                    signal: "linesChanged".into(),
                    points: 1.2,
                    detail: None,
                }],
                specialists: vec![],
                capped_specialists: Vec::new(),
                budgets: PlanBudgets {
                    max_agents: 3,
                    total_token_cap: 400_000,
                    wall_clock_sec: 480,
                },
                overrides: vec![],
            },
            findings,
            suppressed,
            ..autoreview_test_support::sample_review_report()
        }
    }

    #[test]
    fn renders_no_findings_as_a_clean_report() {
        let report = make_report(vec![], vec![]);
        let md = render_markdown(&report);
        assert!(md.contains("No findings"));
        assert!(!md.contains("## Findings"));
    }

    #[test]
    fn report_coverage_is_optional_for_old_reports_and_round_trips_when_present() {
        let mut report = make_report(vec![], vec![]);
        let old = serde_json::to_value(&report).unwrap();
        assert!(old.get("analysisCoverage").is_none());
        let restored: ReviewReport = serde_json::from_value(old).unwrap();
        assert!(restored.analysis_coverage.is_empty());
        report
            .analysis_coverage
            .push(autoreview_schema::AnalysisCoverageIssue {
                analyzer: "dataflow".into(),
                reason: "syntax_errors".into(),
                scope: "file".into(),
                path: Some("main.go".into()),
                line: None,
                rule: None,
                detail: "partial".into(),
            });
        let encoded = serde_json::to_value(&report).unwrap();
        let restored: ReviewReport = serde_json::from_value(encoded).unwrap();
        assert_eq!(restored.analysis_coverage, report.analysis_coverage);
    }

    #[test]
    fn both_markdown_views_show_incomplete_coverage_even_without_findings() {
        let mut report = make_report(vec![], vec![]);
        report
            .analyzer_warnings
            .push("clippy run failed\nSee compiler diagnostics.".into());
        for view in [render_markdown(&report), render_index(&report)] {
            assert!(view.contains("## Analyzer warnings\n\n- clippy run failed See compiler diagnostics.\n\nNo findings."));
        }
    }

    #[test]
    fn groups_findings_by_severity_in_order_then_by_category() {
        let report = make_report(
            vec![
                make_finding(Severity::Low, "style", "low-issue", "b.go", 5),
                make_finding(Severity::High, "security", "high-issue", "a.go", 1),
                make_finding(Severity::Medium, "correctness", "medium-issue", "c.go", 3),
            ],
            vec![],
        );
        let md = render_markdown(&report);

        let high_pos = md.find("### High").unwrap();
        let medium_pos = md.find("### Medium").unwrap();
        let low_pos = md.find("### Low").unwrap();
        assert!(
            high_pos < medium_pos && medium_pos < low_pos,
            "severities must render in blocker>...>info order:\n{md}"
        );

        assert!(md.contains("high-issue"));
        assert!(md.contains("a.go:1"));
    }

    #[test]
    fn includes_summary_tables_by_severity_and_category() {
        let report = make_report(
            vec![
                make_finding(Severity::High, "security", "x", "a.go", 1),
                make_finding(Severity::High, "security", "y", "b.go", 2),
            ],
            vec![],
        );
        let md = render_markdown(&report);
        assert!(md.contains("| High | 2 |"));
        assert!(md.contains("| security | 2 |"));
    }

    #[test]
    fn lists_suppressed_findings_separately_from_the_main_findings_section() {
        let suppressed_finding = make_finding(Severity::Low, "style", "dup", "a.go", 1);
        let report = make_report(
            vec![make_finding(Severity::High, "security", "kept", "a.go", 1)],
            vec![SuppressedFinding {
                finding: suppressed_finding,
                reason: SuppressedReason::Duplicate,
            }],
        );
        let md = render_markdown(&report);
        assert!(md.contains("## Suppressed (1)"));
        assert!(md.contains("dup"));
    }

    #[test]
    fn shows_the_tier_score_and_any_overrides() {
        let mut report = make_report(vec![], vec![]);
        report.plan.overrides = vec!["--tier=quick".to_string()];
        let md = render_markdown(&report);
        assert!(md.contains("**Tier:** standard (score 22.7) — overrides: --tier=quick"));
    }
}
