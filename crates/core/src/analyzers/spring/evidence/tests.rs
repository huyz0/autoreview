use std::collections::BTreeSet;

use autoreview_schema::{Side, SpringReviewConfig, SpringRuleFamily};
use serde_json::{json, Value};

use super::{evaluate, Bundle};

fn site(id: &str, path: &str) -> Value {
    json!({"id": id, "at": {"path": path, "line": 2}})
}

fn bundle(before: Value, after: Value) -> Bundle {
    serde_json::from_value(json!({
        "version": 1, "producer": "spring-fixture",
        "base": "base", "head": "head",
        "before": [before], "after": [after]
    }))
    .unwrap()
}

#[test]
fn resolves_first_chain_and_self_calls_with_related_evidence() {
    let routes = |selector: Value, access| {
        json!({
            "chainsComplete": true,
            "routes": [
                {"site": site("admin", "app/Admin.java"), "path": "/admin", "method": "POST",
                    "protectedByPolicy": true, "browserFacing": true},
                {"site": site("admin-list", "app/Admin.java"), "path": "/administrator", "method": "GET",
                    "protectedByPolicy": false}
            ],
            "chains": [
                {"at": {"path": "app/Security.java", "line": 3}, "order": 1, "selector": selector,
                    "credentialMode": "browser-session", "csrfEnabled": false,
                    "rules": [{"at": {"path": "app/Security.java", "line": 4}, "selector": {"kind": "any"}, "access": access}]},
                {"at": {"path": "app/Security.java", "line": 6}, "order": 2, "selector": {"kind": "any"},
                    "credentialMode": "bearer-only", "csrfEnabled": true,
                    "rules": [{"at": {"path": "app/Security.java", "line": 7}, "selector": {"kind": "any"}, "access": "authenticated"}]}
            ]
        })
    };
    let scope = |routes: Value, dispatch| {
        json!({"module": "app", "profile": "prod", "jvm": {
            "routes": routes,
            "methods": [
                {"id": "admin", "bean": "admin", "at": {"path": "app/Admin.java", "line": 2},
                    "interception": "proxy", "advice": []},
                {"id": "save", "bean": "admin", "at": {"path": "app/Admin.java", "line": 3},
                    "interception": "proxy", "advice": ["transaction"]}
            ],
            "invocations": [{"site": site("call", "app/Admin.java"), "caller": "admin", "callee": "save", "dispatch": dispatch}]
        }})
    };
    let before = scope(
        routes(json!({"kind": "exact", "path": "/unrelated"}), "public"),
        "through-proxy",
    );
    let after = scope(
        routes(json!({"kind": "prefix", "path": "/admin"}), "public"),
        "self-call",
    );
    let changes = BTreeSet::from(["app/Security.java", "app/Admin.java"]);
    let (findings, warnings) = evaluate(
        &bundle(before.clone(), after),
        &changes,
        &SpringReviewConfig::default(),
    )
    .unwrap();
    let rules = findings
        .iter()
        .filter_map(|item| item.source.rule_id.as_deref())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        rules,
        BTreeSet::from([
            "spring-route-auth-policy-regression",
            "spring-session-route-with-csrf-disabled",
            "spring-transactional-self-invocation",
        ])
    );
    assert!(warnings.is_empty());
    let access = findings
        .iter()
        .find(|item| item.source.rule_id.as_deref() == Some("spring-route-auth-policy-regression"))
        .unwrap();
    assert_eq!(
        access.related_locations.as_ref().unwrap()[0].path,
        "app/Security.java"
    );
    let custom = scope(routes(json!({"kind": "custom"}), "public"), "through-proxy");
    let (findings, _) = evaluate(
        &bundle(before, custom),
        &changes,
        &SpringReviewConfig::default(),
    )
    .unwrap();
    assert!(findings.is_empty());
}

#[test]
fn preserves_each_related_span_when_the_declaration_file_also_changed() {
    let route = |variable| {
        json!({
            "module": "app", "profile": "prod", "jvm": {"routes": {"chainsComplete": false, "chains": [], "routes": [{
                "site": {"id": "orders", "at": {"path": "app/Routes.java", "line": 20},
                    "related": [
                        {"path": "app/Routes.java", "line": 10},
                        {"path": "app/Mapping.java", "line": 2}
                    ]},
                "path": "/orders/{id}", "method": "GET", "requiredVariables": [variable]
            }]}}
        })
    };
    let changes = BTreeSet::from(["app/Routes.java", "app/Mapping.java"]);
    let (findings, _) = evaluate(
        &bundle(route("id"), route("other")),
        &changes,
        &SpringReviewConfig::default(),
    )
    .unwrap();
    assert_eq!(findings.len(), 1);
    let related = findings[0].related_locations.as_ref().unwrap();
    assert_eq!(related.len(), 2);
    assert_eq!(related[0].range.start_line, 10);
    assert_eq!(related[1].path, "app/Mapping.java");
}

#[test]
fn distinguishes_missing_baseline_facts_from_examined_empty_collections() {
    let head = json!({"module": "app", "profile": "prod",
        "jvm": {"injectionSites": [{"site": site("dependency", "app/Service.java"),
            "optional": false, "multiple": false, "candidatesComplete": true, "candidates": []}]},
        "ecosystem": {"queries": [{"site": site("query", "app/Service.java"),
            "namedParameters": ["id"], "boundParameters": ["other"],
            "paginated": false, "fetchesCollection": false}]}
    });
    let changes = BTreeSet::from(["app/Service.java"]);
    let missing = json!({"module": "app", "profile": "prod", "jvm": {}, "ecosystem": {}});
    let (findings, warnings) = evaluate(
        &bundle(missing, head.clone()),
        &changes,
        &SpringReviewConfig::default(),
    )
    .unwrap();
    assert!(findings.is_empty());
    assert!(warnings[0].contains("jvm.injectionSites, ecosystem.queries"));

    let empty = json!({"module": "app", "profile": "prod",
        "jvm": {"injectionSites": []}, "ecosystem": {"queries": []}});
    let (findings, warnings) = evaluate(
        &bundle(empty, head),
        &changes,
        &SpringReviewConfig::default(),
    )
    .unwrap();
    assert_eq!(findings.len(), 2);
    assert!(warnings.is_empty());
}

#[test]
fn compares_ecosystem_facts_and_preserves_removal_locations() {
    let before = json!({"module": "app", "profile": "prod", "ecosystem": {
        "openapi": [{"site": site("GET /orders", "app/api.yml"), "requiredRequests": [], "knownResponses": ["200"]}],
        "reactive": [], "kafka": [],
        "migrations": [{"site": site("v001", "app/V001.sql"), "released": true, "checksum": "one"}],
        "reactive": [{"site": site("blocking", "app/Orders.kt"), "blocking": true, "scheduler": "blocking-allowed"}],
        "kafka": [{"site": site("listener", "app/Orders.kt"), "ackMode": "manual", "usesExplicitAck": true,
            "requiredWriteCommittedBeforeAck": true}]
    }});
    let after = json!({"module": "app", "profile": "prod", "ecosystem": {
        "openapi": [],
        "migrations": [{"site": site("v001", "app/V001.sql"), "released": true, "checksum": "new"}],
        "reactive": [{"site": site("blocking", "app/Orders.kt"), "blocking": true, "scheduler": "non-blocking"}],
        "kafka": [{"site": site("listener", "app/Orders.kt"), "ackMode": "container-managed", "usesExplicitAck": true,
            "requiredWriteCommittedBeforeAck": false}]
    }});
    let changes = BTreeSet::from(["app/api.yml", "app/V001.sql", "app/Orders.kt"]);
    let evidence = bundle(before, after);
    let (findings, warnings) =
        evaluate(&evidence, &changes, &SpringReviewConfig::default()).unwrap();
    let rules = findings
        .iter()
        .filter_map(|item| item.source.rule_id.as_deref())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        rules,
        BTreeSet::from([
            "spring-blocking-on-reactive-thread",
            "spring-db-migration-immutable",
            "spring-kafka-ack-before-required-write",
            "spring-kafka-manual-ack-mode-mismatch",
            "spring-openapi-breaking-contract",
        ])
    );
    assert!(warnings.is_empty());
    let removed = findings
        .iter()
        .find(|item| item.source.rule_id.as_deref() == Some("spring-openapi-breaking-contract"))
        .unwrap();
    assert_eq!(removed.location.side, Side::Old);
    let contracts_only = SpringReviewConfig {
        families: Some(vec![SpringRuleFamily::Contracts]),
        ..Default::default()
    };
    let (filtered, warnings) = evaluate(&evidence, &changes, &contracts_only).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(filtered.len(), 1);
    assert_eq!(
        filtered[0].source.rule_id.as_deref(),
        Some("spring-openapi-breaking-contract")
    );
}

#[test]
fn jvm_evidence_requires_measured_effects_and_a_comparable_origin_policy() {
    let scoped = |retry: &str,
                  archive_bytes: u64,
                  exact_counts: bool,
                  origin: &str,
                  repositories: &[&str]| {
        json!({"module": "app", "profile": "prod", "ecosystem": {
            "reactiveRetries": [{
                "site": {"id": "order-retry", "at": {"path": "app/Orders.java", "line": 9},
                         "related": [{"path": "app/Write.java", "line": 2}]},
                "resubscribesWrite": true, "mayRetryAfterEffect": true, "replaySafety": retry
            }],
            "archiveBudgets": [{
                "site": site("shared-archive-limit", "app/Archives.java"),
                "limitBytes": 1000, "acceptedExpandedBytes": archive_bytes,
                "withinPerEntryLimits": true
            }],
            "jdbcBatches": [{
                "site": site("insert-batch", "app/Insert.java"),
                "driver": "test.jdbc:driver", "driverVersion": "1",
                "successNoInfoObserved": true, "reportsExecutionFailure": true,
                "requiresExactCounts": exact_counts
            }],
            "repositoryOrigins": [{
                "site": {"id": "runtime-orders", "at": {"path": "app/build.gradle.kts", "line": 2},
                         "related": [{"path": "app/settings.gradle.kts", "line": 2}]},
                "component": "example.internal:orders:1.0", "configuration": "runtimeClasspath",
                "origin": origin, "approvedOrigins": repositories
            }]
        }})
    };
    let before = scoped("idempotent", 700, true, "internal", &["internal"]);
    let after = scoped("non-idempotent", 1200, false, "external", &["internal"]);
    let changed = BTreeSet::from([
        "app/Write.java",
        "app/Archives.java",
        "app/Insert.java",
        "app/settings.gradle.kts",
    ]);
    let (findings, warnings) = evaluate(
        &bundle(before.clone(), after.clone()),
        &changed,
        &SpringReviewConfig::default(),
    )
    .unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let rules = findings
        .iter()
        .filter_map(|finding| finding.source.rule_id.as_deref())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        rules,
        BTreeSet::from([
            "gradle-internal-dependency-origin-regression",
            "jvm-archive-extraction-exceeds-aggregate-budget",
            "jvm-jdbc-batch-success-sentinel-treated-as-failure",
            "spring-reactor-retry-replays-external-write",
        ])
    );
    for (rule, cause) in [
        (
            "gradle-internal-dependency-origin-regression",
            "app/settings.gradle.kts",
        ),
        (
            "spring-reactor-retry-replays-external-write",
            "app/Write.java",
        ),
    ] {
        let hit = findings
            .iter()
            .find(|f| f.source.rule_id.as_deref() == Some(rule))
            .unwrap();
        assert!(hit
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|loc| loc.path == cause));
    }
    let fixed = scoped("unknown", 1000, true, "external", &["external", "internal"]);
    let (findings, warnings) = evaluate(
        &bundle(before, fixed),
        &changed,
        &SpringReviewConfig::default(),
    )
    .unwrap();
    assert!(findings.is_empty(), "{findings:#?}");
    assert!(warnings.is_empty(), "{warnings:?}");

    let missing = json!({"module": "app", "profile": "prod", "ecosystem": {}});
    let (findings, warnings) = evaluate(
        &bundle(missing, after),
        &changed,
        &SpringReviewConfig::default(),
    )
    .unwrap();
    assert!(findings.is_empty(), "{findings:#?}");
    for collection in [
        "repositoryOrigins",
        "archiveBudgets",
        "jdbcBatches",
        "reactiveRetries",
    ] {
        assert!(
            warnings.iter().any(|warning| warning.contains(collection)),
            "{warnings:?}"
        );
    }
}
