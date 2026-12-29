use std::collections::BTreeMap;

use autoreview_schema::{Finding, ReviewReport, Severity};

use super::render_analyzer_warnings;

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Blocker => "BLOCKER",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

fn rule_or_tool(f: &Finding) -> String {
    let rule = f
        .source
        .rule_id
        .as_deref()
        .unwrap_or(f.source.tool.as_str());
    format!("{}:{}", f.source.tool, rule)
}

fn index_line(f: &Finding) -> String {
    format!(
        "- `{}` [{}] {}:{} — {} ({})",
        f.id,
        severity_label(f.severity),
        f.location.path,
        f.location.range.start_line,
        f.title,
        rule_or_tool(f)
    )
}

/// Each finding has one row under its category. The row includes the path for searching.
pub fn render_index(report: &ReviewReport) -> String {
    let mut out = String::new();
    out.push_str("# Review Index\n\n");
    out.push_str(&format!(
        "run: `{}` | tier: {} | findings: {} | suppressed: {}\n\n",
        report.run_id,
        report.plan.tier,
        report.findings.len(),
        report.suppressed.len()
    ));
    let gate = report.summary.gate.as_ref().map_or("unavailable", |gate| {
        if gate.passed {
            "passed"
        } else {
            "failed"
        }
    });
    out.push_str(&format!(
        "gate: {gate} | coverage gaps: {} | criterion verdicts: {}\n\n",
        report.analysis_coverage.len(),
        report.spec_verdicts.len()
    ));
    if !report.invariant_verdicts.is_empty() {
        let mut counts = BTreeMap::new();
        for item in &report.invariant_verdicts {
            *counts.entry(item.verdict.label()).or_insert(0) += 1;
        }
        let counts = counts
            .into_iter()
            .map(|(verdict, count)| format!("{verdict}: {count}"))
            .collect::<Vec<_>>()
            .join(" | ");
        out.push_str(&format!("invariants: {counts}\n\n"));
    }
    if !report.model_checks.is_empty() {
        let mut counts = BTreeMap::new();
        for item in &report.model_checks {
            *counts.entry(item.result.label()).or_insert(0) += 1;
        }
        let counts: Vec<_> = counts.into_iter().map(|(result, count)| format!("{result}: {count}")).collect();
        out.push_str(&format!("Qedo models: {}\n\n", counts.join(" | ")));
    }
    render_analyzer_warnings(&mut out, &report.analyzer_warnings);

    if report.findings.is_empty() {
        out.push_str("No findings.\n");
        return out;
    }

    out.push_str("## By category\n\n");
    let mut by_category: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in &report.findings {
        by_category.entry(f.category.as_str()).or_default().push(f);
    }
    for (category, mut findings) in by_category {
        findings.sort_by(|a, b| {
            a.location.path.cmp(&b.location.path).then(
                a.location
                    .range
                    .start_line
                    .cmp(&b.location.range.start_line),
            )
        });
        out.push_str(&format!("### {category} ({})\n\n", findings.len()));
        for f in findings {
            out.push_str(&index_line(f));
            out.push('\n');
        }
        out.push('\n');
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_schema::{
        FindingFingerprints, FindingSource, FindingSourceKind, Location, LocationRange, Side,
        SuppressedFinding, SuppressedReason, Tier,
    };

    fn make_finding(
        id: &str,
        category: &str,
        path: &str,
        line: u32,
        severity: Severity,
    ) -> Finding {
        Finding {
            id: id.to_string(),
            fingerprints: FindingFingerprints {
                primary: id.to_string(),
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
            title: format!("issue in {path}"),
            message: "m".into(),
            location: Location {
                path: path.to_string(),
                range: LocationRange {
                    start_line: line,
                    ..Default::default()
                },
                snippet: "x".into(),
                side: Side::New,
            },
            related_locations: None,
            suggestion: None,
            tags: None,
            meta: None,
        }
    }

    fn make_report(findings: Vec<Finding>, suppressed: Vec<SuppressedFinding>) -> ReviewReport {
        let mut report = autoreview_test_support::sample_review_report();
        report.created_at = "2026-01-01T00:00:00Z".into();
        report.plan.tier = Tier::Standard;
        report.findings = findings;
        report.suppressed = suppressed;
        report
    }

    #[test]
    fn renders_no_findings_as_a_clean_index() {
        let index = render_index(&make_report(vec![], vec![]));
        assert!(index.contains("No findings."));
        assert!(!index.contains("## By category"));
    }

    #[test]
    fn lists_a_finding_once_with_its_category_and_path() {
        let f = make_finding("f-1", "security", "a.ts", 10, Severity::High);
        let index = render_index(&make_report(vec![f], vec![]));
        assert!(index.contains("## By category"));
        assert!(index.contains("### security (1)"));
        assert!(index.contains("a.ts:10"));
        assert_eq!(index.matches("f-1").count(), 1);
    }

    #[test]
    fn every_line_is_self_contained_with_id_severity_location_and_rule() {
        let f = make_finding("f-1", "security", "a.ts", 10, Severity::Blocker);
        let index = render_index(&make_report(vec![f], vec![]));
        assert!(index.contains("`f-1` [BLOCKER] a.ts:10"));
        assert!(index.contains("ast-grep:some-rule"));
    }

    #[test]
    fn categories_and_paths_render_in_deterministic_alphabetical_order() {
        let findings = vec![
            make_finding("f-1", "style", "z.ts", 1, Severity::Low),
            make_finding("f-2", "correctness", "b.ts", 1, Severity::Low),
            make_finding("f-3", "correctness", "a.ts", 1, Severity::Low),
        ];
        let index = render_index(&make_report(findings, vec![]));
        let category_pos = index.find("### correctness").unwrap();
        let style_pos = index.find("### style").unwrap();
        assert!(category_pos < style_pos);
        assert!(index.find("a.ts:1").unwrap() < index.find("b.ts:1").unwrap());
    }

    #[test]
    fn header_reports_run_tier_and_counts() {
        let f = make_finding("f-1", "security", "a.ts", 1, Severity::High);
        let suppressed = SuppressedFinding {
            finding: make_finding("f-2", "security", "a.ts", 2, Severity::Low),
            reason: SuppressedReason::Duplicate,
        };
        let index = render_index(&make_report(vec![f], vec![suppressed]));
        assert!(index.contains("run: `run-1`"));
        assert!(index.contains("tier: standard"));
        assert!(index.contains("findings: 1"));
        assert!(index.contains("suppressed: 1"));
    }
}
