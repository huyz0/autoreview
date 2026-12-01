use std::path::Path;

use assert_cmd::Command;
use autoreview_schema::{
    AnalysisCoverageIssue, CriterionResult, CriterionVerdict, Gate, SuppressedFinding,
    SuppressedReason,
};
use autoreview_test_support::{init_repo_with_diff, sample_finding, sample_review_report};
use serde_json::{json, Value};

fn query(dir: &Path, args: &[&str]) -> Value {
    let output = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(dir)
        .args(args)
        .assert()
        .success();
    serde_json::from_slice(&output.get_output().stdout).unwrap()
}

fn write(dir: &Path, path: &str, contents: impl AsRef<[u8]>) {
    let path = dir.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

#[test]
fn compact_diff_output_retains_queryable_findings() {
    let repo = init_repo_with_diff(
        &[("main.js", "export function run() {}\n")],
        &[("main.js", "import { rename } from 'node:fs/promises';\nexport function run(a, b) { rename(a, b); }\n")],
        "discard a result",
    );
    let output = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .args([
            "diff",
            "--base",
            "HEAD~1",
            "--static-only",
            "--no-finding-details",
            "--report-json",
            "out.json",
        ])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    let report: Value =
        serde_json::from_slice(&std::fs::read(repo.path().join("out.json")).unwrap()).unwrap();
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["source"]["ruleId"] == "javascript-node-fs-discarded-promise")
        .expect("expected a finding");
    let id = finding["id"].as_str().unwrap();
    let run = report["runId"].as_str().unwrap();
    assert!(stdout.contains("findings:"));
    assert!(!stdout.contains(id));
    let detail = query(repo.path(), &["report", "--run", run, "show", id]);
    assert_eq!(detail["finding"], *finding);
}

#[test]
fn report_queries_keep_evidence_in_the_selected_run() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "old.json",
        serde_json::to_vec(&sample_review_report()).unwrap(),
    );
    let mut report = sample_review_report();
    report.run_id = "selected-run".into();
    let mut finding = sample_finding("example", Some("example-rule"), None);
    finding.location.snippet =
        "</script><script>throw Error('report data executed')</script>".into();
    let mut related = finding.location.clone();
    related.path = "src\\helpers\\example.go".into();
    finding.related_locations = Some(vec![related]);
    report.findings = vec![finding, sample_finding("second", Some("other-rule"), None)];
    report.suppressed.push(SuppressedFinding {
        finding: sample_finding("hidden", None, None),
        reason: SuppressedReason::Baseline,
    });
    report.analysis_coverage.push(AnalysisCoverageIssue {
        analyzer: "checker".into(),
        reason: "missing-tool".into(),
        scope: "run".into(),
        path: None,
        line: None,
        rule: None,
        detail: "Install checker".into(),
    });
    report
        .analyzer_warnings
        .push("No analyzer was available".into());
    report.summary.gate = Some(Gate {
        passed: false,
        failed_conditions: vec!["incomplete".into()],
    });
    report.spec_verdicts.push(CriterionResult {
        criterion: "Keep behavior".into(),
        verdict: CriterionVerdict::Uncertain,
        evidence: "Partial analysis".into(),
    });
    write(
        dir.path(),
        "selected.json",
        serde_json::to_vec(&report).unwrap(),
    );

    let summary = query(
        dir.path(),
        &["report", "summary", "--file", "selected.json"],
    );
    let web = export_web(
        dir.path(),
        &["report", "--file", "selected.json"],
        "selected.html",
    );
    assert_eq!(web["run"]["id"], "selected-run");
    assert_eq!(
        web["run"]["findings"][0]["location"]["snippet"],
        report.findings[0].location.snippet
    );
    assert_eq!(web["checks"], json!([]));
    assert_eq!(summary["runId"], "selected-run");
    assert_eq!(summary["gate"]["passed"], false);
    assert_eq!(
        summary["coverageGaps"],
        json!([{"analyzer":"checker","reason":"missing-tool","count":1}])
    );
    assert_eq!(summary["criterionVerdicts"], json!({"uncertain":1}));
    assert_eq!(summary["warningCount"], 1);
    assert_eq!(
        query(dir.path(), &["report", "--file", "old.json", "summary"])["coverageGaps"],
        json!([])
    );

    let rows = query(
        dir.path(),
        &[
            "report",
            "--file",
            "selected.json",
            "findings",
            "--path",
            "src/**",
            "--rule",
            "example-rule",
        ],
    );
    assert_eq!(rows["total"], 1);
    assert_eq!(rows["items"][0]["id"], "f-example");
    assert!(rows["items"][0].get("message").is_none());
    let page = query(
        dir.path(),
        &[
            "report",
            "--file",
            "selected.json",
            "findings",
            "--limit",
            "1",
        ],
    );
    assert_eq!(page["nextOffset"], 1);
    let tail = query(
        dir.path(),
        &[
            "report",
            "--file",
            "selected.json",
            "findings",
            "--limit",
            "1",
            "--offset",
            "1",
        ],
    );
    assert_eq!(tail["items"][0]["id"], "f-second");
    assert!(tail["nextOffset"].is_null());
    assert_eq!(
        query(
            dir.path(),
            &["report", "--file", "selected.json", "show", "f-hidden"]
        )["suppression"],
        "baseline"
    );
    assert_eq!(
        query(
            dir.path(),
            &["report", "--file", "selected.json", "criteria"]
        )["items"][0]["evidence"],
        "Partial analysis"
    );

    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(dir.path())
        .args(["report", "--file", "old.json", "show", "f-example"])
        .assert()
        .failure();
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(dir.path())
        .args(["report", "--run", "../outside", "summary"])
        .assert()
        .failure();
}

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn invariant(id: &str, binding: Option<Value>) -> Value {
    json!({
        "id": id, "title": "Keep input formats readable", "category": "Compatibility",
        "rule": "Keep the old input format readable.",
        "conditions": {"paths": ["src/**"], "excludePaths": ["src/tests/**"], "languages": ["Rust"], "inferred": true},
        "reason": "Support rolling upgrades.",
        "sources": [{"label": "docs/api.md:10–12", "url": format!("https://example.test/{COMMIT}/docs/api.md#L10-L12")}],
        "verification": {"kind": "deterministic", "detail": "Exercise the old format."},
        "binding": binding
    })
}

fn catalog(items: Vec<Value>) -> String {
    json!({"schemaVersion": 1, "revision": COMMIT, "sourceCoverage": ["Read API documentation."], "candidates": items}).to_string()
}

fn export_web(root: &Path, args: &[&str], output: &str) -> Value {
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(root)
        .args(args)
        .args(["web", "--output", output])
        .assert()
        .success();
    let html = std::fs::read_to_string(root.join(output)).unwrap();
    web_data(&html)
}

fn web_data(html: &str) -> Value {
    let section = html.split_once("id=\"report-data\">").unwrap().1;
    serde_json::from_str(section.split_once("</script>").unwrap().0).unwrap()
}

#[test]
fn local_review_accepts_the_displayed_invariant_version() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::{Child, Stdio};
    use std::time::Duration;

    struct Session(Child);
    impl Drop for Session {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let repo = autoreview_test_support::init_repo(&[("README.md", "fixture\n")]);
    let root = repo.path();
    let path = ".autoreview/invariant-drafts/compatibility/invariant.json";
    write(root, path, catalog(vec![invariant("compatibility", None)]));
    let mut server = Session(
        std::process::Command::new(env!("CARGO_BIN_EXE_autoreview"))
            .current_dir(root)
            .args(["invariants", "serve"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(server.0.stdout.take().unwrap());
    let mut first = String::new();
    output.read_line(&mut first).unwrap();
    let (host, route) = first
        .trim()
        .strip_prefix("Open http://")
        .unwrap()
        .split_once('/')
        .unwrap();
    let origin = format!("http://{host}");
    let path_prefix = format!("/{route}");
    let request = |method: &str, path: &str, host_header: &str, origin: &str| {
        let mut socket = TcpStream::connect(host).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(socket, "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nOrigin: {origin}\r\nContent-Length: 0\r\n\r\n").unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    };
    let open = || web_data(&request("GET", &path_prefix, host, &origin));
    let approval_path = |view: &Value| {
        format!(
            "{path_prefix}approve/{}",
            view["invariants"][0]["action"].as_str().unwrap()
        )
    };
    let submit = |path: &str, origin: &str| request("POST", path, host, origin);
    let get_state = || query(root, &["invariants", "show", "compatibility"]);
    let first_action = approval_path(&open());

    assert!(request("GET", &path_prefix, "unrelated.test", &origin).starts_with("HTTP/1.1 403"));
    assert!(request("GET", "/", host, &origin).starts_with("HTTP/1.1 404"));
    assert!(submit(&first_action, "http://unrelated.test").starts_with("HTTP/1.1 403"));
    assert_eq!(get_state()["acceptance"]["status"], "pending");
    assert!(submit(&first_action, &origin).starts_with("HTTP/1.1 200"));
    let accepted = get_state();
    assert_eq!(accepted["acceptance"]["status"], "accepted");
    assert_eq!(accepted["status"], "saved");
    assert!(open()["invariants"][0]["action"].is_null());

    let mut edited = invariant("compatibility", None);
    edited["conditions"]["paths"] = json!(["src/io/**"]);
    write(root, path, catalog(vec![edited]));
    assert_eq!(get_state()["acceptance"]["status"], "changed");
    assert!(submit(&first_action, &origin).starts_with("HTTP/1.1 409"));
    let next_action = approval_path(&open());
    assert_ne!(first_action, next_action);
    assert!(submit(&next_action, &origin).starts_with("HTTP/1.1 200"));
    let revised = get_state();
    assert_eq!(revised["acceptance"]["status"], "accepted");
    assert_ne!(
        revised["acceptance"]["version"],
        accepted["acceptance"]["version"]
    );
    let receipts = root.join(".autoreview/invariant-drafts/compatibility/acceptance");
    assert_eq!(std::fs::read_dir(receipts).unwrap().count(), 2);
    assert!(
        export_web(root, &["invariants"], "inventory.html")["invariants"][0]["action"].is_null()
    );
}

fn review(root: &Path, base: &str, head: &str, extra: &[&str]) -> Value {
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(root)
        .args([
            "diff",
            "--static-only",
            "--base",
            base,
            "--head",
            head,
            "--report-json",
            "out.json",
        ])
        .args(extra)
        .assert()
        .success();
    serde_json::from_slice(&std::fs::read(root.join("out.json")).unwrap()).unwrap()
}

fn head(repo: &Path) -> String {
    let commit = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(commit.status.success());
    String::from_utf8(commit.stdout).unwrap().trim().into()
}

#[test]
fn generated_rules_link_to_the_invariant_and_produce_commit_bound_verdicts() {
    let imports = "import { rename } from 'node:fs/promises';\nimport { helper } from './dep';\nfunction open() {}\nfunction close() {}\n";
    let clean = format!("{imports}export async function run(a: string, b: string) {{ helper(); open(); close(); await rename(a,b); }}\n");
    let bad = format!("{imports}export function run(a: string, b: string) {{ helper(); open(); rename(a,b); return; }}\n");
    let repo = autoreview_test_support::init_repo(&[
        ("src/main.ts", &clean),
        ("src/dep.ts", "export function helper() {}\n"),
    ]);
    let root = repo.path();
    let base = head(root);
    repo.commit(&[("src/main.ts", &bad)], "add unpaired operation");
    let before = head(root);
    let run = review(root, &base, &before, &[]);
    let finding = run["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["source"]["ruleId"] == "typescript-node-fs-discarded-promise")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    std::fs::remove_file(root.join("out.json")).unwrap();
    repo.commit(
        &[
            ("src/main.ts", &clean),
            ("src/dep.ts", "export function helper( {\n"),
        ],
        "break imported evidence",
    );
    let incomplete = head(root);
    repo.commit(
        &[("src/dep.ts", "export function helper() {}\n")],
        "restore the dependency",
    );
    let fixed = head(root);

    let mut candidate = invariant("paired-call", None);
    candidate["conditions"]["languages"] = json!(["TypeScript"]);
    write(
        root,
        ".autoreview/invariant-drafts/paired-call/invariant.json",
        catalog(vec![candidate]),
    );
    write(root, "proposal.yaml", "id: paired-call-example\nkind: call-sequence\nlanguage: TypeScript\ncategory: correctness\nseverity: warning\nmessage: Pair calls in the example\nafter: [{call: open}]\nunless: [{call: close}]\ncheckBeforeReturn: true\n");
    let draft = |fixed: &str| {
        let mut cmd = Command::cargo_bin("autoreview").unwrap();
        cmd.current_dir(root).args([
            "rules",
            "draft",
            finding,
            "--run",
            run["runId"].as_str().unwrap(),
            "--invariant",
            "paired-call",
            "--fixed",
            fixed,
            "--proposal",
            "proposal.yaml",
        ]);
        cmd
    };
    draft(&incomplete)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "fixed revision could not be verified",
        ));
    assert!(!root.join(".autoreview/rules/drafts").exists());
    draft(&fixed).assert().success();
    let show = query(root, &["invariants", "show", "paired-call"]);
    assert_eq!(show["drafts"][0]["evidence"]["runId"], run["runId"]);
    assert_eq!(
        show["drafts"][0]["evidence"]["validation"],
        "positive-and-negative"
    );
    let directory = show["drafts"][0]["directory"].as_str().unwrap();
    let web = export_web(
        root,
        &["report", "--run", run["runId"].as_str().unwrap()],
        "draft.html",
    );
    assert_eq!(web["invariants"][0]["candidate"]["id"], "paired-call");
    assert_eq!(web["checks"][0]["evidence"]["findingId"], finding);
    assert_eq!(web["checks"][0]["evidence"]["runId"], run["runId"]);
    assert!(web["checks"][0]["approval"]
        .as_str()
        .unwrap()
        .contains("rules packs add --shadow"));
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(root)
        .args(["rules", "packs", "add", "--shadow", directory])
        .assert()
        .success();
    assert_eq!(
        query(root, &["invariants", "show", "paired-call"])["status"],
        "shadow"
    );
    let checked = review(root, &base, &before, &[]);
    assert_eq!(checked["target"]["commits"]["head"], before);
    let verdict = query(
        root,
        &[
            "report",
            "--file",
            "out.json",
            "invariants",
            "--id",
            "paired-call",
        ],
    );
    assert_eq!(verdict["items"][0]["verdict"], "not-satisfied", "{verdict}");
    assert_eq!(verdict["checkedCommit"], before);
    assert_eq!(verdict["items"][0]["lifecycle"], "shadow");
    let web = export_web(
        root,
        &["report", "--run", checked["runId"].as_str().unwrap()],
        "checked.html",
    );
    assert_eq!(web["run"]["commits"]["head"], before);
    assert_eq!(web["run"]["verdicts"][0]["verdict"], "not-satisfied");
    assert!(web["checks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|rule| rule["approval"].is_null()));
    assert_eq!(
        verdict["items"][0]["ruleDigest"].as_str().unwrap().len(),
        64
    );
    let checked = review(root, &before, &fixed, &[]);
    assert_eq!(
        checked["invariantVerdicts"][0]["verdict"], "satisfied",
        "{checked:?}"
    );
}

#[test]
fn invariant_review_distinguishes_skipped_out_of_scope_and_stale_ci() {
    let repo = init_repo_with_diff(
        &[("src/main.ts", "export const a = 1;\n")],
        &[("src/main.ts", "export const a = 2;\n")],
        "edit browser code",
    );
    let root = repo.path();
    let mut ci = invariant(
        "ci",
        Some(json!({"kind":"check","checkId":"provider","reference":"ci.yml"})),
    );
    ci["conditions"]["languages"] = json!(["TypeScript"]);
    let mut skill = invariant(
        "skill",
        Some(json!({"kind":"skill","aspect":"design","proposalId":"check"})),
    );
    skill["conditions"]["languages"] = json!(["TypeScript"]);
    let other = invariant("other", None);
    for (id, entry) in [("ci", ci), ("skill", skill), ("other", other)] {
        write(
            root,
            &format!(".autoreview/invariant-drafts/{id}/invariant.json"),
            catalog(vec![entry]),
        );
    }
    write(
        root,
        ".autoreview/skills/design/proposals/check.approved.json",
        r#"{"appliedLine":"Check the UI."}"#,
    );
    write(
        root,
        ".autoreview/skills/design/instructions.md",
        "Check the UI.\n",
    );
    write(
        root,
        "ci.json",
        json!({"commit": COMMIT, "checks": [{"id":"provider","status":"passed"}]}).to_string(),
    );
    let checked = review(
        root,
        "HEAD~1",
        "HEAD",
        &["--invariant-ci-results", "ci.json"],
    );
    let verdicts = checked["invariantVerdicts"].as_array().unwrap();
    assert_eq!(
        verdicts
            .iter()
            .map(|item| (
                item["id"].as_str().unwrap(),
                item["verdict"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        vec![
            ("ci", "unverified"),
            ("other", "not-applicable"),
            ("skill", "skipped")
        ]
    );
    assert!(verdicts[0]["evidence"]
        .as_str()
        .unwrap()
        .contains("expected"));
    write(
        root,
        "ci.json",
        json!({"commit": head(root), "checks": [{"id":"provider","status":"passed"}]}).to_string(),
    );
    let checked = review(
        root,
        "HEAD~1",
        "HEAD",
        &["--invariant-ci-results", "ci.json"],
    );
    assert_eq!(checked["invariantVerdicts"][0]["verdict"], "satisfied");
}

#[test]
fn invariant_queries_filter_previews_and_follow_saved_check_state() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = invariant("first", None);
    let mut planned = invariant("second", None);
    planned["applicability"] = "planned".into();
    write(root, "catalog.json", catalog(vec![first.clone(), planned]));
    let summary = query(root, &["invariants", "--file", "catalog.json", "summary"]);
    assert_eq!(summary["byStatus"], json!({"preview":2}));
    assert_eq!(
        summary["sourceCoverage"],
        json!(["Read API documentation."])
    );
    let rows = query(
        root,
        &[
            "invariants",
            "--file",
            "catalog.json",
            "list",
            "--category",
            "compatibility",
            "--language",
            "rust",
            "--path",
            "src/main.rs",
            "--status",
            "preview",
            "--verifier",
            "deterministic",
            "--limit",
            "1",
        ],
    );
    assert_eq!(rows["total"], 2);
    assert_eq!(rows["nextOffset"], 1);
    assert_eq!(rows["items"][0]["id"], "first");
    assert!(rows["items"][0].get("sources").is_none());
    assert_eq!(
        query(
            root,
            &[
                "invariants",
                "--file",
                "catalog.json",
                "list",
                "--path",
                "src/tests/test.rs"
            ]
        )["total"],
        0
    );
    let detail = query(
        root,
        &["invariants", "--file", "catalog.json", "show", "second"],
    );
    assert_eq!(detail["candidate"]["applicability"], "planned");
    assert_eq!(
        query(
            root,
            &[
                "invariants",
                "--file",
                "catalog.json",
                "list",
                "--applicability",
                "planned"
            ]
        )["total"],
        1
    );
    assert_eq!(
        detail["candidate"]["sources"][0]["label"],
        "docs/api.md:10–12"
    );
    let rendered = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(root)
        .args(["invariants", "--file", "catalog.json", "render"])
        .assert()
        .success();
    assert!(String::from_utf8_lossy(&rendered.get_output().stdout).contains("#L10-L12"));

    let rule = invariant(
        "first",
        Some(json!({"kind":"pattern","candidateId":"factory","ruleId":"actual-rule"})),
    );
    let skill = invariant(
        "second",
        Some(json!({"kind":"skill","aspect":"design","proposalId":"guide"})),
    );
    let check = invariant(
        "third",
        Some(
            json!({"kind":"check","checkId":"ci-provider","reference":".github/workflows/ci.yml"}),
        ),
    );
    write(
        root,
        ".autoreview/invariant-drafts/first/invariant.json",
        catalog(vec![rule]),
    );
    write(
        root,
        ".autoreview/invariant-drafts/second/invariant.json",
        catalog(vec![skill]),
    );
    write(
        root,
        ".autoreview/invariant-drafts/third/invariant.json",
        catalog(vec![check]),
    );
    write(
        root,
        ".autoreview/rules/candidates/factory/rule.yaml",
        "id: actual-rule\nlanguage: Rust\n",
    );
    write(
        root,
        ".autoreview/rules/candidates/old/seed.json",
        r#"{"category":"correctness"}"#,
    );
    write(
        root,
        ".autoreview/rules/shadow/actual-rule.yaml",
        "id: actual-rule\nlanguage: Rust\n",
    );
    write(
        root,
        ".autoreview/skills/design/proposals/guide.md",
        "a proposal",
    );
    write(
        root,
        ".autoreview/skills/design/proposals/guide.approved.json",
        r#"{"appliedLine":"Keep the old format readable."}"#,
    );
    write(
        root,
        ".autoreview/skills/design/instructions.md",
        "Keep the old format readable.\n",
    );
    write(
        root,
        ".autoreview/invariant-drafts/legacy/evidence.md",
        "Older evidence.",
    );

    let saved = query(root, &["invariants", "summary"]);
    assert_eq!(
        saved["byStatus"],
        json!({"applied":1,"linked":1,"saved":1,"seed":1,"shadow":1})
    );
    assert_eq!(saved["total"], 5);
    assert_eq!(
        query(root, &["invariants", "show", "first"])["candidate"]["binding"]["ruleId"],
        "actual-rule"
    );
    assert_eq!(
        query(root, &["invariants", "show", "legacy"])["detail"],
        "Older evidence."
    );
    write(
        root,
        ".autoreview/skills/design/instructions.md",
        "Restored previous instructions.\n",
    );
    assert_eq!(
        query(root, &["invariants", "show", "second"])["status"],
        "approved"
    );

    let queue = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(root)
        .args(["rules", "review"])
        .assert()
        .success();
    let queue = String::from_utf8_lossy(&queue.get_output().stdout);
    assert!(queue.contains("factory  status=pending"));
    assert!(queue.contains("old  status=seed"));
    assert!(!queue.contains("bench="));

    write(root, "duplicate.json", catalog(vec![first.clone(), first]));
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(root)
        .args(["invariants", "--file", "duplicate.json", "summary"])
        .assert()
        .failure();
}
