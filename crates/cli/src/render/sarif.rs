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

/// A line and a column, both from 1. What ends a line is part of it.
type Place = (u32, u32);

/// One replacement in SARIF terms: what is between `start` and `end` gives
/// way to `inserted`.
struct Replacement {
    start: Place,
    end: Place,
    inserted: String,
}

impl Replacement {
    fn to_json(&self) -> serde_json::Value {
        let region = serde_json::json!({ "startLine": self.start.0, "startColumn": self.start.1, "endLine": self.end.0, "endColumn": self.end.1 });
        serde_json::json!({ "deletedRegion": region, "insertedContent": { "text": self.inserted } })
    }
}

/// Splits a unified diff into per-file replacements, one per run of
/// changed lines.
fn replacements(patch: &str) -> Vec<(String, Vec<Replacement>)> {
    let mut files: Vec<(String, Vec<Replacement>)> = Vec::new();
    let mut line = 0u32;
    // Where the last old line ends. The next one may not exist.
    let mut line_end: Option<Place> = None;
    // Lines of the hunk still to come. Only outside a hunk is `--- ` a header.
    let (mut old_left, mut new_left) = (0u32, 0u32);
    let mut current: Option<Replacement> = None;
    let mut last_added = false;
    let flush = |current: &mut Option<Replacement>, files: &mut Vec<(String, Vec<Replacement>)>| {
        if let (Some(done), Some((_, list))) = (current.take(), files.last_mut()) {
            list.push(done);
        }
    };
    for text in patch.split_inclusive('\n') {
        let text = text.strip_suffix('\n').unwrap_or(text);
        if text.starts_with('\\') {
            // The line before has no newline at its end.
            match (&mut current, last_added) {
                (Some(replacement), true) => drop(replacement.inserted.pop()),
                (Some(replacement), false) => replacement.end.1 -= 1,
                (None, _) => {}
            }
        } else if old_left == 0 && new_left == 0 {
            flush(&mut current, &mut files);
            if let Some(path) = text.strip_prefix("+++ b/") {
                // Git ends a name that has a space in it with a tab.
                files.push((path.trim_end_matches(['\r', '\t']).to_string(), Vec::new()));
            } else if let Some((start, old, new)) = text.strip_prefix("@@ -").and_then(hunk_header) {
                // Without old lines, it goes after the one named.
                line = if old == 0 { start + 1 } else { start };
                (old_left, new_left) = (old, new);
                line_end = None;
            }
        } else {
            let at = |place: Place| Replacement { start: place, end: place, inserted: String::new() };
            last_added = text.starts_with('+');
            if let Some(added) = text.strip_prefix('+') {
                let replacement = current.get_or_insert_with(|| at(line_end.unwrap_or((line, 1))));
                replacement.inserted.push_str(added);
                replacement.inserted.push('\n');
            } else {
                // After its newline. That isn't in `text`, but the mark is.
                let end = (line, text.encode_utf16().count() as u32 + 1);
                line_end = Some(end);
                if text.starts_with('-') {
                    current.get_or_insert_with(|| at((line, 1))).end = end;
                } else {
                    if let Some(replacement) = &mut current {
                        if replacement.start == replacement.end {
                            replacement.start = (line, 1);
                        }
                        replacement.end = (line, 1);
                    }
                    flush(&mut current, &mut files);
                }
                line += 1;
                old_left = old_left.saturating_sub(1);
            }
            if !text.starts_with('-') {
                new_left = new_left.saturating_sub(1);
            }
        }
    }
    flush(&mut current, &mut files);
    files
}

/// The first old line and the numbers of old and new lines, from what comes
/// after `@@ -`: `3,4 +3,5 @@`. A number that is left out is 1.
fn hunk_header(text: &str) -> Option<(u32, u32, u32)> {
    let (old, rest) = text.split_once(" +")?;
    let new = rest.split(' ').next()?;
    let count = |range: &str| range.split_once(',').map_or(Some(1), |(_, count)| count.parse().ok());
    Some((old.split(',').next()?.parse().ok()?, count(old)?, count(new)?))
}

/// SARIF `fixes` for a finding whose fix was verified. Fixes that only
/// build, or were never run, stay in report.json and the markdown report.
fn sarif_fixes(finding: &autoreview_schema::Finding) -> Option<serde_json::Value> {
    let verification = autoreview_schema::FixVerification::of(finding)?;
    if verification.label != autoreview_schema::FixLabel::Verified {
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
            "columnKind": "utf16CodeUnits",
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

    type Parsed = Vec<(String, Vec<(Place, Place, String)>)>;

    /// Any two files: with the replacements, the one becomes the other.
    #[test]
    fn replacements_do_what_git_would() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = 7u32;
        let mut random = |below: u32| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (state >> 16) % below
        };
        for round in 0..150 {
            let end = ["\n", "\r\n"][random(2) as usize];
            let mut file = || {
                let lines: Vec<&str> = (0..=random(25)).map(|_| ["a", "", "-- b", "++ c", "\\ d", "@@ -1 +1 @@"][random(6) as usize]).collect();
                lines.join(end) + if random(2) == 0 { "x" } else { end }
            };
            let (old, new) = (file(), file());
            std::fs::write(dir.path().join("old"), &old).unwrap();
            std::fs::write(dir.path().join("new"), &new).unwrap();
            let context = format!("-U{}", round % 4);
            let output = std::process::Command::new("git").current_dir(dir.path()).args(["diff", "--no-index", "--text", &context, "old", "new"]).output().unwrap();
            let patch = String::from_utf8(output.stdout).unwrap();
            let mut fixed = old.clone();
            for replacement in replacements(&patch).into_iter().flat_map(|(_, list)| list).rev() {
                let json = replacement.to_json();
                let region = |name: &str| json["deletedRegion"][name].as_u64().map(|number| number as usize);
                // Lines and columns as SARIF counts them.
                let line_start = |line: usize| old.split_inclusive('\n').take(line - 1).map(str::len).sum::<usize>();
                let last = region("endLine").unwrap();
                assert!(last <= old.split_inclusive('\n').count() || round % 4 == 0, "without context, nothing says where the file ends: {patch}");
                let end = line_start(last) + region("endColumn").unwrap() - 1;
                let start = line_start(region("startLine").unwrap()) + region("startColumn").unwrap() - 1;
                fixed.replace_range(start..end, json["insertedContent"]["text"].as_str().unwrap());
            }
            assert_eq!(fixed, new, "{patch}");
        }
    }

    #[test]
    fn replacements_go_by_the_hunks() {
        let parsed = |patch: &str| -> Parsed {
            let list = |list: Vec<Replacement>| list.into_iter().map(|r| (r.start, r.end, r.inserted)).collect();
            replacements(patch).into_iter().map(|(path, all)| (path, list(all))).collect()
        };
        let one = |path: &str, start, end, inserted: &str| vec![(path.to_string(), vec![(start, end, inserted.to_string())])];
        // A deleted comment of SQL or Lua looks like a header.
        let comment = "--- a/a.lua\n+++ b/a.lua\n@@ -3,3 +3,3 @@\n x\n--- old\n+++ b/new\n y\n";
        assert_eq!(parsed(comment), one("a.lua", (4, 1), (5, 1), "++ b/new\n"));
        let no_newline = "--- a/a b.py\t\n+++ b/a b.py\t\n@@ -1,2 +1,2 @@\n x\n-y\n\\ No newline at end of file\n+z\n\\ No newline at end of file\n";
        assert_eq!(parsed(no_newline), one("a b.py", (2, 1), (2, 2), "z"));
        let gets_newline = "--- a/a\n+++ b/a\n@@ -1 +1 @@\n-y\n\\ No newline at end of file\n+z\n";
        assert_eq!(parsed(gets_newline), one("a", (1, 1), (1, 2), "z\n"));
        assert_eq!(parsed("--- a/a\n+++ b/a\n@@ -1 +1 @@\n-y\r\n+z\r\n"), one("a", (1, 1), (1, 4), "z\r\n"));
        assert_eq!(parsed("--- a/a\n+++ b/a\n@@ -2,0 +3 @@\n+z\n"), one("a", (3, 1), (3, 1), "z\n"));
        let two = "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@ f\n-y\n+z\n@@ -9 +9 @@\n-y\n+z\ndiff --git a/b b/b\n--- a/b\n+++ b/b\n@@ -5 +4,0 @@\n-y\n";
        let (first, second) = (((1, 1), (1, 3), "z\n".to_string()), ((9, 1), (9, 3), "z\n".to_string()));
        // Columns are UTF-16 units.
        assert_eq!(parsed("--- a/a\n+++ b/a\n@@ -1,2 +1,3 @@\n x\n é😀\n+z\n"), one("a", (2, 5), (2, 5), "z\n"));
        assert_eq!(parsed(two), vec![("a".to_string(), vec![first, second]), ("b".to_string(), vec![((5, 1), (5, 3), String::new())])]);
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
            serde_json::json!({"startLine": 3, "startColumn": 1, "endLine": 4, "endColumn": 1})
        );
        assert_eq!(replacements[0]["insertedContent"]["text"], "TWO\n");
        assert_eq!(replacements[1]["deletedRegion"]["startLine"], 5);
        assert_eq!(replacements[1]["deletedRegion"]["endColumn"], 1);
        assert_eq!(replacements[1]["insertedContent"]["text"], "four\n");

        // A fix that only builds is left out.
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
