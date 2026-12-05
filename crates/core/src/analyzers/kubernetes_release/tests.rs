use super::*;
use serde_json::{json, Value};

fn object(version: &str, kind: &str, name: &str, spec: Value) -> Value {
    json!({"apiVersion": version, "kind": kind, "metadata": {"name": name}, "spec": spec})
}

fn resource(object: Value, source: &str, owner: &str) -> Value {
    json!({"object": object, "at": {"path": format!("deploy/{source}.yaml"), "line": 2}, "owner": owner})
}

fn id(group: &str, kind: &str, name: &str) -> Value {
    json!({"group": group, "kind": kind, "namespace": "prod", "name": name})
}

fn deployment(name: &str, labels: Value, container: Value) -> Value {
    object(
        "apps/v1",
        "Deployment",
        name,
        json!({
            "selector": {"matchLabels": labels},
            "template": {"metadata": {"labels": labels}, "spec": {"containers": [container]}}
        }),
    )
}

fn config(name: &str, data: Value) -> Value {
    let mut config = object("v1", "ConfigMap", name, Value::Null);
    config["data"] = data;
    config
}

fn pod(name: &str, labels: Value) -> Value {
    let mut pod = object(
        "v1",
        "Pod",
        name,
        json!({"containers": [{"name": "main", "image": "example:test"}]}),
    );
    pod["metadata"]["labels"] = labels;
    pod
}

fn bundle_fixture() -> Value {
    json!({
        "version": 1, "base": "old", "head": "new", "producer": "ci-fixture",
        "scopes": [{
            "release": "app", "namespace": "prod", "kubernetesVersion": "1.34.0", "valuesProfile": "production", "helmVersion": "4.0.0",
            "contracts": {"reapplyReplicas": true, "hpaRequestsAreEffective": true, "completeWorkloads": true,
                "completeConfiguration": true, "completeGateways": true, "completeNetworkPolicies": true,
                "drainWorkloads": [id("apps", "Deployment", "app")],
                "networkPaths": [{"source": id("", "Pod", "caller"), "target": id("", "Pod", "receiver"), "protocol": "TCP", "port": 443}]},
            "before": {"resources": snapshot(false), "helmProbes": probes(false)},
            "after": {"resources": snapshot(true), "helmProbes": probes(true)}
        }]
    })
}

fn snapshot(after: bool) -> Vec<Value> {
    [
        workload_snapshot(after),
        network_snapshot(after),
        chart_snapshot(after),
    ]
    .concat()
}

fn workload_snapshot(after: bool) -> Vec<Value> {
    let labels = json!({"workload": "app", "track": "stable"});
    let mut app = deployment(
        "app",
        labels,
        json!({"name": "app", "resources": {"requests": {"cpu": "100m"}}}),
    );
    if after {
        app["spec"]["replicas"] = json!(2);
        app["spec"]["selector"]["matchLabels"] = json!({"workload": "app"});
        app["spec"]["template"]["spec"]["containers"][0]["resources"] = json!({"requests": {}});
    }
    let reader = deployment(
        "reader",
        json!({"workload": "reader"}),
        json!({
            "name": "reader", "env": [{"name": "MODE", "valueFrom": {"configMapKeyRef": {"name": "settings", "key": "mode"}}}]
        }),
    );
    let foreign = deployment(
        "foreign",
        json!({"route": "blue", "release": "other"}),
        json!({"name": "web"}),
    );
    let hpa = object(
        "autoscaling/v2",
        "HorizontalPodAutoscaler",
        "app",
        json!({
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "app"}, "minReplicas": 2, "maxReplicas": 10,
            "metrics": [{"type": "Resource", "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": 70}}}]
        }),
    );
    let budget = object(
        "policy/v1",
        "PodDisruptionBudget",
        "app",
        json!({"selector": {"matchLabels": {"workload": "app"}}, "minAvailable": if after { 2 } else { 1 }}),
    );
    let service = object(
        "v1",
        "Service",
        "web",
        json!({"selector": if after {json!({"route": "blue"})} else {json!({"route": "blue", "release": "app"})}, "ports": [{"port": 80}]}),
    );
    vec![
        resource(app, "app", "app"),
        resource(reader, "reader", "app"),
        resource(foreign, "foreign", "other"),
        resource(hpa, "hpa", "app"),
        resource(budget, "pdb", "app"),
        resource(service, "service", "app"),
    ]
}

fn network_snapshot(after: bool) -> Vec<Value> {
    let mut gateway = object(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        "edge",
        json!({"listeners": [{"name": "web", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": if after {"Same"} else {"All"}}}}]}),
    );
    gateway["metadata"]["namespace"] = json!("infra");
    let route = object(
        "gateway.networking.k8s.io/v1",
        "HTTPRoute",
        "app",
        json!({"parentRefs": [{"name": "edge", "namespace": "infra", "sectionName": "web"}]}),
    );
    let net = object(
        "networking.k8s.io/v1",
        "NetworkPolicy",
        "receiver",
        json!({
            "podSelector": {"matchLabels": {"role": "server"}}, "policyTypes": ["Ingress"],
            "ingress": if after { json!([{"from": [{"podSelector": {"matchLabels": {"role": "client"}}}], "ports": [{"port": 443}]}]) } else { json!([]) }
        }),
    );
    vec![
        resource(gateway, "gateway", "infra"),
        resource(route, "route", "app"),
        resource(net, "network", "app"),
        resource(pod("caller", json!({"role": "client"})), "caller", "other"),
        resource(
            pod("receiver", json!({"role": "server"})),
            "receiver",
            "app",
        ),
    ]
}

fn chart_snapshot(after: bool) -> Vec<Value> {
    let mut opts = deployment("opts", json!({"workload": "opts"}), json!({"name": "app"}));
    opts["spec"]["template"]["spec"]["enableServiceLinks"] = json!(after);
    let mut secret = object("v1", "Secret", "repeat", Value::Null);
    secret["data"] = json!({"token": "fingerprint"});
    let store = object(
        "apps/v1",
        "StatefulSet",
        if after { "store-b" } else { "store-a" },
        json!({"volumeClaimTemplates": [{"metadata": {"name": "persistence"}}]}),
    );
    let mut store = resource(store, "store", "app");
    store["logicalId"] = json!("chart:persistence");
    let mut hook = object(
        "batch/v1",
        "Job",
        "migrate",
        json!({"template": {"spec": {"containers": [{"name": "migrate", "env": [{"name": "PLAN", "valueFrom": {"configMapKeyRef": {"name": "plan", "key": if after {"next"} else {"current"}}}}]}]}}}),
    );
    hook["metadata"]["annotations"] = json!({"helm.sh/hook": "pre-upgrade"});
    let mut resources = vec![
        resource(opts, "options", "app"),
        resource(secret, "repeat", "app"),
        store,
        resource(hook, "hook", "app"),
        resource(
            config(
                "plan",
                if after {
                    json!({"current": "v1", "next": "v2"})
                } else {
                    json!({"current": "v1"})
                },
            ),
            "plan",
            "app",
        ),
        resource(
            config(
                "settings",
                json!({"mode": if after {"active"} else {"passive"}}),
            ),
            "settings",
            "app",
        ),
        resource(config("copy", json!({"a": "value"})), "first-copy", "app"),
    ];
    if after {
        resources.push(resource(
            config("copy", json!({"a": "value"})),
            "second-copy",
            "app",
        ));
    }
    resources
}

fn probes(after: bool) -> Vec<Value> {
    let digest = "a".repeat(64);
    let other = "b".repeat(64);
    let one = id("apps", "Deployment", "opts");
    let field = "/spec/template/spec/enableServiceLinks";
    vec![
        json!({"site": {"id": "boolean-default", "at": {"path": "deploy/options.yaml", "line": 2}}, "resource": one, "field": field,
            "observation": {"kind": "default", "supplied": false, "fallback": true, "rendered": after}}),
        json!({"site": {"id": "accepted-override", "at": {"path": "deploy/options.yaml", "line": 3}}, "resource": one, "field": field,
            "observation": {"kind": "override", "supported": true, "schemaAccepted": true, "toggledValueDigest": digest,
                "defaultFieldDigest": digest, "overriddenFieldDigest": if after { &digest } else { &other }}}),
        json!({"site": {"id": "repeat-secret", "at": {"path": "deploy/repeat.yaml", "line": 2}}, "resource": id("", "Secret", "repeat"), "field": "/data/token",
            "observation": {"kind": "repeat-render", "function": "randAlphaNum", "first": {"inputDigest": digest, "fieldDigest": digest},
                "second": {"inputDigest": digest, "fieldDigest": if after { &other } else { &digest }}}}),
    ]
}

fn changed() -> BTreeSet<&'static str> {
    BTreeSet::from([
        "deploy/app.yaml",
        "deploy/settings.yaml",
        "deploy/service.yaml",
        "deploy/pdb.yaml",
        "deploy/gateway.yaml",
        "deploy/network.yaml",
        "deploy/options.yaml",
        "deploy/repeat.yaml",
        "deploy/store.yaml",
        "deploy/plan.yaml",
        "deploy/second-copy.yaml",
    ])
}

fn rule_ids(analysis: &Analysis) -> BTreeSet<&str> {
    analysis
        .findings
        .iter()
        .filter_map(|finding| finding.source.rule_id.as_deref())
        .collect()
}

fn analyze(input: Value, changed: &BTreeSet<&str>) -> Analysis {
    evaluate(&serde_json::from_value(input).unwrap(), changed).unwrap()
}

#[test]
fn all_release_rules_require_a_revision_bound_transition() {
    let fixture = bundle_fixture();
    let repo = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join("release.json"), fixture.to_string()).unwrap();
    let result = compare(repo.path(), "release.json", "old", "new", &changed()).unwrap();
    assert_eq!(
        rule_ids(&result),
        RULES.iter().map(|rule| rule.id).collect()
    );
    assert_eq!(result.findings.len(), RULES.len());
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    assert!(result
        .findings
        .iter()
        .all(|finding| finding.location.snippet.is_empty()));
    assert!(compare(repo.path(), "release.json", "elsewhere", "new", &changed()).is_err());
    let mut steady = fixture;
    steady["scopes"][0]["after"] = steady["scopes"][0]["before"].clone();
    assert!(analyze(steady, &changed()).findings.is_empty());
}

#[test]
fn declared_inventory_and_passing_controls_prevent_findings() {
    let mut fixture = bundle_fixture();
    let scope = &mut fixture["scopes"][0];
    scope["contracts"]["completeNetworkPolicies"] = json!(false);
    scope["contracts"]["completeGateways"] = json!(false);
    scope["contracts"]["hpaRequestsAreEffective"] = json!(false);
    scope["contracts"]["completeConfiguration"] = json!(false);
    scope["contracts"]["updateDryRun"] = json!(true);
    scope["contracts"]["sharedServices"] = json!([id("", "Service", "web")]);
    let result = analyze(fixture, &changed());
    for rule in [
        &rules::NEW_NETWORK_PATH,
        &rules::GATEWAY_LOSS,
        &rules::HPA_REQUEST,
        &rules::HELM_HOOK,
    ] {
        assert!(!rule_ids(&result).contains(rule.id));
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.message.starts_with(rule.id)),
            "{rule_id}",
            rule_id = rule.id
        );
    }
    assert!(!rule_ids(&result).contains(rules::IMMUTABLE.id));
    assert!(!rule_ids(&result).contains(rules::FOREIGN_SERVICE.id));
}

#[test]
fn ingress_allow_does_not_open_a_path_denied_by_egress() {
    let mut fixture = bundle_fixture();
    let scope = &mut fixture["scopes"][0];
    let deny = object(
        "networking.k8s.io/v1",
        "NetworkPolicy",
        "caller",
        json!({"podSelector": {"matchLabels": {"role": "client"}}, "policyTypes": ["Egress"], "egress": []}),
    );
    for side in ["before", "after"] {
        scope[side]["resources"]
            .as_array_mut()
            .unwrap()
            .push(resource(deny.clone(), "egress", "other"));
    }
    assert!(!rule_ids(&analyze(fixture, &changed())).contains(rules::NEW_NETWORK_PATH.id));
}

#[test]
fn empty_namespace_selector_matches_without_namespace_labels() {
    let mut fixture = bundle_fixture();
    let resources = fixture["scopes"][0]["after"]["resources"]
        .as_array_mut()
        .unwrap();
    let policy = resources
        .iter_mut()
        .find(|item| item["object"]["kind"] == "NetworkPolicy")
        .unwrap();
    policy["object"]["spec"]["ingress"][0]["from"][0]["namespaceSelector"] = json!({});
    let result = analyze(fixture, &changed());
    assert!(rule_ids(&result).contains(rules::NEW_NETWORK_PATH.id));
    assert!(result.warnings.is_empty());
}

#[test]
fn effective_pod_request_keeps_resource_utilization_defined() {
    let mut fixture = bundle_fixture();
    let resources = fixture["scopes"][0]["after"]["resources"]
        .as_array_mut()
        .unwrap();
    let deployment = resources
        .iter_mut()
        .find(|item| {
            item["object"]["kind"] == "Deployment" && item["object"]["metadata"]["name"] == "app"
        })
        .unwrap();
    deployment["object"]["spec"]["template"]["spec"]["resources"] =
        json!({"requests":{"cpu":"250m"}});
    assert!(!rule_ids(&analyze(fixture, &changed())).contains(rules::HPA_REQUEST.id));
}

#[test]
fn plain_manifest_immutable_changes_keep_the_field_location() {
    let base = tempfile::tempdir().unwrap();
    let head = tempfile::tempdir().unwrap();
    let before = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: immutable\nimmutable: true\ndata:\n  MODE: safe\n";
    std::fs::write(base.path().join("config.yaml"), before).unwrap();
    std::fs::write(
        head.path().join("config.yaml"),
        before.replace("safe", "active"),
    )
    .unwrap();
    let changes = [crate::FileChange {
        path: "config.yaml".into(),
        old_path: None,
        additions: 1,
        deletions: 1,
    }];
    #[cfg(unix)]
    let links = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let (base_path, head_path) = {
        let base_link = links.path().join("base");
        let head_link = links.path().join("head");
        std::os::unix::fs::symlink(base.path(), &base_link).unwrap();
        std::os::unix::fs::symlink(head.path(), &head_link).unwrap();
        (base_link, head_link)
    };
    #[cfg(not(unix))]
    let (base_path, head_path) = (base.path().to_owned(), head.path().to_owned());
    let findings = compare_plain(&base_path, &collect_plain_manifests(&head_path, &changes));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].location.range.start_line, 6);
    assert!(findings[0].location.range.end_line.unwrap() >= 7);
}
