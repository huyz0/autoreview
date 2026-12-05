use super::*;
use serde_json::{Value, json};

fn observation(id: &str, fact: Value) -> Value {
    json!({
        "site": {"id": id, "at": {"path": format!("src/{id}"), "line": 2},
            "related": [{"path": "framework.lock", "line": 4}]},
        "frameworkVersion": "1.2.3", "fact": fact,
    })
}

fn cases() -> [(Value, &'static str, Value); 5] {
    [
        (
            json!({"kind":"spring-post-commit", "synchronous":true,"afterCommit":true,"writeUsesCompletedTransaction":true}),
            "writeUsesCompletedTransaction",
            json!(false),
        ),
        (
            json!({"kind":"jpa-bulk-update", "bulkTargetsLoadedRowAndReadField":true,"sameManagedEntityReadAfterUpdate":true,"entityRefreshedBeforeRead":false}),
            "entityRefreshedBeforeRead",
            json!(true),
        ),
        (
            json!({"kind":"ktor-receive", "sameServerCall":true,"firstReceiveConsumesBody":true,"secondReceiveReadsBody":true,"effectiveBodyCacheSupportsRepeat":false}),
            "effectiveBodyCacheSupportsRepeat",
            json!(true),
        ),
        (
            json!({"kind":"axum-route-layer", "sameRouter":true,"requiresLayer":true,"layerOrder":1,"routeOrder":2,"equivalentProtectionApplied":false}),
            "routeOrder",
            json!(0),
        ),
        (
            json!({"kind":"tokio-resource-timeout", "timeoutOwnsJoinHandle":true,"cleanupOnTimeout":true,"workerCanUseSameResource":true,"workerStoppedBeforeCleanup":false}),
            "workerStoppedBeforeCleanup",
            json!(true),
        ),
    ]
}

#[test]
fn each_rule_compares_a_regression_and_reports_an_unresolved_fact() {
    for (fact, control, pass) in cases() {
        let mut before = fact.clone();
        before[control] = pass;
        let mut evidence = json!({"version":1,"base":"old","head":"new","producer":"ci-fixture", "scopes":[{
            "module":"demo","profile":"test","before":[observation("site", before.clone())], "after":[observation("site", fact.clone())]
        }]});
        let changed = BTreeSet::from(["framework.lock"]);
        let evaluate = |evidence: &Value| {
            serde_json::from_value::<Bundle>(evidence.clone())
                .unwrap()
                .evaluate(&changed)
                .unwrap()
        };
        let positive = evaluate(&evidence);
        assert_eq!(positive.findings.len(), 1, "{fact:?}");
        assert!(positive.gaps.is_empty());
        assert_eq!(positive.findings[0].location.path, "src/site");
        assert_eq!(
            positive.findings[0].related_locations.as_ref().unwrap()[0].path,
            "framework.lock"
        );
        evidence["scopes"][0]["after"][0]["fact"] = before;
        let passing = evaluate(&evidence);
        assert!(passing.findings.is_empty() && passing.gaps.is_empty());
        evidence["scopes"][0]["after"][0]["fact"] = fact;
        evidence["scopes"][0]["after"][0]["fact"][control] = Value::Null;
        let unresolved = evaluate(&evidence);
        assert!(unresolved.findings.is_empty());
        assert_eq!(unresolved.gaps.len(), 1);
    }
}

#[test]
fn rejects_stale_artifacts_and_ignores_unchanged_or_preexisting_contracts() {
    let [(fact, control, pass), ..] = cases();
    let mut evidence = json!({"version":1,"base":"old","head":"new","producer":"ci-fixture", "scopes":[{
        "module":"demo","profile":"test","before":[observation("site", fact.clone())], "after":[observation("site", fact.clone())]
    }]});
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("contracts.json");
    std::fs::write(&path, evidence.to_string()).unwrap();
    let changed = BTreeSet::from(["framework.lock"]);
    assert!(compare(root.path(), "contracts.json", "old", "stale", &changed).is_err());
    assert!(
        compare(root.path(), "contracts.json", "old", "new", &changed)
            .unwrap()
            .findings
            .is_empty()
    );
    evidence["scopes"][0]["before"][0]["fact"][control] = pass;
    std::fs::write(&path, evidence.to_string()).unwrap();
    assert!(
        compare(
            root.path(),
            "contracts.json",
            "old",
            "new",
            &BTreeSet::from(["other"])
        )
        .unwrap()
        .findings
        .is_empty()
    );
}
