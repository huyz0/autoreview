//! SARIF 2.1.0 export — interchange format for GitHub code scanning and IDE
//! viewers, per the plan's Core data model section ("SARIF is export/ingest
//! interchange, not the native store"). `report.json` remains canonical;
//! this is a pure, lossy projection of it.

use autoreview_schema::{ReviewReport, Severity};

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Blocker | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn rule_id_for(finding: &autoreview_schema::Finding) -> String {
    finding
        .source
        .rule_id
        .clone()
        .unwrap_or_else(|| format!("{}/{}", finding.source.tool, finding.category))
}

/// One replacement in SARIF terms: old lines `start..start+deleted` give
/// way to `inserted`. A pure insertion deletes nothing before `start`.
struct Replacement {
    start: u32,
    deleted: u32,
    inserted: String,
}

impl Replacement {
    fn to_json(&self) -> serde_json::Value {
        let region = if self.deleted == 0 {
            serde_json::json!({ "startLine": self.start, "startColumn": 1, "endLine": self.start, "endColumn": 1 })
        } else {
            serde_json::json!({ "startLine": self.start, "endLine": self.start + self.deleted - 1 })
        };
        serde_json::json!({ "deletedRegion": region, "insertedContent": { "text": self.inserted } })
    }
}

/// Splits a unified diff into per-file replacements, one per run of
/// changed lines.
fn replacements(patch: &str) -> Vec<(String, Vec<Replacement>)> {
    let mut files: Vec<(String, Vec<Replacement>)> = Vec::new();
    let mut line = 0u32;
    let mut current: Option<Replacement> = None;
    let flush = |current: &mut Option<Replacement>, files: &mut Vec<(String, Vec<Replacement>)>| {
        if let (Some(done), Some((_, list))) = (current.take(), files.last_mut()) {
            list.push(done);
        }
    };
    for text in patch.lines() {
        if let Some(path) = text.strip_prefix("+++ b/") {
            flush(&mut current, &mut files);
            files.push((path.to_string(), Vec::new()));
        } else if text.starts_with("+++ ") || text.starts_with("--- ") || text.starts_with("diff ")
        {
            flush(&mut current, &mut files);
        } else if let Some(hunk) = text.strip_prefix("@@ -") {
            flush(&mut current, &mut files);
            line = hunk
                .split([',', ' '])
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(1);
        } else if text.starts_with('-') {
            current
                .get_or_insert(Replacement {
                    start: line,
                    deleted: 0,
                    inserted: String::new(),
                })
                .deleted += 1;
            line += 1;
        } else if let Some(added) = text.strip_prefix('+') {
            let replacement = current.get_or_insert(Replacement {
                start: line,
                deleted: 0,
                inserted: String::new(),
            });
            replacement.inserted.push_str(added);
            replacement.inserted.push('\n');
        } else {
            flush(&mut current, &mut files);
            line += 1;
        }
    }
    flush(&mut current, &mut files);
    files
}

/// SARIF `fixes` for a finding whose fix was verified. Fixes that only
/// build, or were never run, stay in report.json and the markdown report. So
/// do the reviewer's own patches, as a viewer goes by the line numbers.
fn sarif_fixes(finding: &autoreview_schema::Finding) -> Option<serde_json::Value> {
    let verification = autoreview_schema::FixVerification::of(finding)?;
    if verification.label != autoreview_schema::FixLabel::Verified || verification.by_reviewer {
        return None;
    }
    let suggestion = finding.suggestion.as_ref()?;
    let changes: Vec<serde_json::Value> = replacements(suggestion.patch.as_deref()?)
        .into_iter()
        .filter(|(_, list)| !list.is_empty())
        .map(|(path, list)| {
            serde_json::json!({
                "artifactLocation": { "uri": path },
                "replacements": list.iter().map(Replacement::to_json).collect::<Vec<_>>()
            })
        })
        .collect();
    (!changes.is_empty()).then(|| {
        serde_json::json!([{ "description": { "text": suggestion.description }, "artifactChanges": changes }])
    })
}

pub fn render_sarif(report: &ReviewReport) -> String {
    let mut rule_ids: Vec<String> = report.findings.iter().map(rule_id_for).collect();
    rule_ids.sort();
    rule_ids.dedup();
    let rules: Vec<serde_json::Value> = rule_ids
        .iter()
        .map(|id| {
            serde_json::json!({
                "id": id,
                "shortDescription": { "text": id },
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|finding| {
            let mut result = serde_json::json!({
                "ruleId": rule_id_for(finding),
                "level": sarif_level(finding.severity),
                "message": { "text": finding.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": finding.location.path },
                        "region": { "startLine": finding.location.range.start_line.max(1) }
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": finding.fingerprints.primary
                },
                "properties": {
                    "category": finding.category,
                    "confidence": finding.confidence
                }
            });
            if let Some(fixes) = sarif_fixes(finding) {
                result["fixes"] = fixes;
            }
            result
        })
        .collect();

    let doc = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "autoreview",
                    "informationUri": "https://github.com/anthropics/autoreview",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&doc).expect("SARIF document is always valid JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_schema::{
        Finding, FindingFingerprints, FindingSource, FindingSourceKind, Location, LocationRange,
        Side,
    };

    fn make_finding(severity: Severity, rule_id: Option<&str>, path: &str, line: u32) -> Finding {
        Finding {
            id: "f-abc".into(),
            fingerprints: FindingFingerprints {
                primary: "abc123".into(),
                secondary: None,
            },
            source: FindingSource {
                kind: FindingSourceKind::Analyzer,
                tool: "ast-grep".into(),
                rule_id: rule_id.map(String::from),
                aspect: None,
                backend: None,
            },
            category: "correctness".into(),
            severity,
            confidence: 1.0,
            title: "t".into(),
            message: "self comparison is always true".into(),
            location: Location {
                path: path.into(),
                range: LocationRange {
                    start_line: line,
                    ..Default::default()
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

    fn make_report(findings: Vec<Finding>) -> ReviewReport {
        ReviewReport {
            created_at: "2026-01-01T00:00:00Z".into(),
            findings,
            ..autoreview_test_support::sample_review_report()
        }
    }

    #[test]
    fn produces_valid_json_with_the_sarif_2_1_0_shape() {
        let report = make_report(vec![make_finding(
            Severity::High,
            Some("go-no-self-comparison"),
            "main.go",
            5,
        )]);
        let sarif = render_sarif(&report);
        let doc: serde_json::Value = serde_json::from_str(&sarif).unwrap();
        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "autoreview");
        assert_eq!(
            doc["runs"][0]["results"][0]["ruleId"],
            "go-no-self-comparison"
        );
        assert_eq!(doc["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "main.go"
        );
        assert_eq!(
            doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            5
        );
        assert_eq!(
            doc["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"],
            "abc123"
        );
    }

    #[test]
    fn maps_severity_to_sarif_level() {
        assert_eq!(sarif_level(Severity::Blocker), "error");
        assert_eq!(sarif_level(Severity::High), "error");
        assert_eq!(sarif_level(Severity::Medium), "warning");
        assert_eq!(sarif_level(Severity::Low), "note");
        assert_eq!(sarif_level(Severity::Info), "note");
    }

    #[test]
    fn falls_back_to_tool_and_category_when_no_rule_id() {
        let report = make_report(vec![make_finding(Severity::Medium, None, "a.ts", 1)]);
        let sarif = render_sarif(&report);
        let doc: serde_json::Value = serde_json::from_str(&sarif).unwrap();
        assert_eq!(
            doc["runs"][0]["results"][0]["ruleId"],
            "ast-grep/correctness"
        );
    }

    #[test]
    fn deduplicates_rules_in_the_driver_rules_list() {
        let report = make_report(vec![
            make_finding(Severity::High, Some("go-no-self-comparison"), "a.go", 1),
            make_finding(Severity::High, Some("go-no-self-comparison"), "b.go", 2),
        ]);
        let sarif = render_sarif(&report);
        let doc: serde_json::Value = serde_json::from_str(&sarif).unwrap();
        assert_eq!(
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 2);
    }

    /// `finding` with a stored fix verification that passed `checks`.
    fn checked(mut finding: Finding, label: &str, checks: &[&str]) -> Finding {
        let checks: Vec<serde_json::Value> = checks
            .iter()
            .map(|kind| serde_json::json!({ "kind": kind, "status": "passed" }))
            .collect();
        let value = serde_json::json!({ "label": label, "checks": checks, "rounds": 1 });
        finding.meta = Some(
            [(autoreview_schema::FIX_META_KEY.to_string(), value)]
                .into_iter()
                .collect(),
        );
        finding
    }

    #[test]
    fn a_verified_fix_becomes_sarif_replacements() {
        use autoreview_schema::{PatchSafety, Suggestion};
        let mut finding = make_finding(Severity::Low, Some("r"), "a.rs", 3);
        finding.suggestion = Some(Suggestion {
            description: "use x".into(),
            patch: Some("diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -2,4 +2,4 @@\n one\n-two\n+TWO\n three\n+four\n five\n".into()),
            safety: PatchSafety::SafeAutofix,
        });
        let verified = checked(
            finding.clone(),
            "verified",
            &["applies", "finding_gone", "existing_tests"],
        );
        let doc: serde_json::Value =
            serde_json::from_str(&render_sarif(&make_report(vec![verified]))).unwrap();
        let change = &doc["runs"][0]["results"][0]["fixes"][0]["artifactChanges"][0];
        assert_eq!(change["artifactLocation"]["uri"], "a.rs");
        let replacements = change["replacements"].as_array().unwrap();
        assert_eq!(
            replacements[0]["deletedRegion"],
            serde_json::json!({"startLine": 3, "endLine": 3})
        );
        assert_eq!(replacements[0]["insertedContent"]["text"], "TWO\n");
        assert_eq!(replacements[1]["deletedRegion"]["startLine"], 5);
        assert_eq!(replacements[1]["deletedRegion"]["endColumn"], 1);
        assert_eq!(replacements[1]["insertedContent"]["text"], "four\n");

        // The reviewer's own patch is left out, as its line numbers can be wrong.
        let mut own = checked(finding.clone(), "verified", &["applies", "finding_gone", "repro_test"]);
        own.meta.as_mut().unwrap().get_mut(autoreview_schema::FIX_META_KEY).unwrap()["byReviewer"] = true.into();
        let doc: serde_json::Value = serde_json::from_str(&render_sarif(&make_report(vec![own]))).unwrap();
        assert!(doc["runs"][0]["results"][0].get("fixes").is_none());

        // So is a fix that only builds.
        let builds = checked(finding, "builds", &["applies", "finding_gone", "builds"]);
        let doc: serde_json::Value =
            serde_json::from_str(&render_sarif(&make_report(vec![builds]))).unwrap();
        assert!(doc["runs"][0]["results"][0].get("fixes").is_none());
    }

    #[test]
    fn renders_no_findings_as_an_empty_results_list() {
        let report = make_report(vec![]);
        let sarif = render_sarif(&report);
        let doc: serde_json::Value = serde_json::from_str(&sarif).unwrap();
        assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 0);
    }
}
