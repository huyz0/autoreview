use super::*;

fn review(source: &str) -> Review {
    let mut review = Review::default();
    inspect(
        "manifests/review.yaml",
        source,
        WorkloadPolicies::default(),
        &mut review,
    );
    review
}

fn ids(report: &Review) -> Vec<&str> {
    report
        .findings
        .iter()
        .map(|item| item.source.rule_id.as_deref().unwrap())
        .collect()
}

#[test]
fn a_mixed_manifest_retains_kubernetes_and_argo_parse_coverage() {
    let result = review(
        "apiVersion: argoproj.io/v1alpha1\nkind: WorkflowEventBinding\nspec: {}\n---\napiVersion: v1\nkind: Pod\nspec: [\n",
    );
    assert_eq!(result.coverage.len(), 2);
    assert_eq!(result.coverage[0].reason, "parse_failed");
    assert_eq!(result.coverage[0].rule, None);
    assert_eq!(
        result.coverage[1].rule.as_deref(),
        Some(ARGO_EVENT_KEY_RULE_ID)
    );
}

#[test]
fn checks_only_hyphenated_dot_access_in_argo_parameter_expressions() {
    let result = review(
        r#"apiVersion: argoproj.io/v1alpha1
kind: WorkflowEventBinding
metadata:
  name: event-binding
spec:
  event:
    selector: payload.selector-key
  submit:
    arguments:
      parameters:
      - valueFrom: {event: payload.base-branch}
      - valueFrom: {event: payload.pull_request.head-name}
      - valueFrom: {event: "payload['base-branch']"}
      - valueFrom: {event: payload.base_branch}
      - valueFrom: {event: payload.count-1}
      - valueFrom: {event: payload.count-namespace}
      - valueFrom: {event: payload.count-payload.offset}
      - valueFrom: {event: payload.count - offset}
      - valueFrom: {event: payload..base-branch}
      - valueFrom: {event: 'let offset = 1; payload.count-offset'}
      - value: payload.literal-key
---
apiVersion: example.com/v1alpha1
kind: WorkflowEventBinding
spec:
  submit:
    arguments:
      parameters:
      - valueFrom: {event: payload.example-product}
"#,
    );
    assert!(result.coverage.is_empty());
    assert_eq!(
        ids(&result),
        [ARGO_EVENT_KEY_RULE_ID, ARGO_EVENT_KEY_RULE_ID]
    );
    let lines: Vec<_> = result
        .findings
        .iter()
        .map(|hit| hit.location.range.start_line)
        .collect();
    assert_eq!(lines, [11, 12]);
}

#[test]
fn checks_typed_workloads_inside_a_stream_and_list() {
    let result = review(
        r"apiVersion: example.com/v1
kind: Deployment
spec:
  template:
    spec:
      hostNetwork: true
---
apiVersion: v1
kind: List
items:
  - apiVersion: batch/v1
    kind: CronJob
    spec:
      jobTemplate:
        spec:
          template:
            spec:
              hostIPC: true
              hostNetwork: false
              hostPID: true
              initContainers:
                - name: setup
                  securityContext: {privileged: true}
              containers:
                - name: clean
                  securityContext: {privileged: false}
  - apiVersion: v1
    kind: Pod
    spec:
      hostNetwork: true
      privileged: true
      containers:
        - name: clean
          securityContext: {privileged: 'true'}
",
    );
    assert!(result.coverage.is_empty(), "{:?}", result.coverage);
    assert_eq!(
        ids(&result),
        [HOST_IPC.id, HOST_PID.id, PRIVILEGED.id, HOST_NETWORK.id]
    );
    assert_eq!(
        result
            .findings
            .iter()
            .map(|f| f.location.range.start_line)
            .collect::<Vec<_>>(),
        [18, 20, 23, 30]
    );
}

#[test]
fn pairs_a_socket_source_with_its_mount_and_honors_seccomp_overrides() {
    let result = review(
        r"apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      securityContext:
        seccompProfile:
          type: Unconfined
      volumes:
        - name: daemon
          hostPath:
            type: Socket
            path: /var/run/docker.sock
        - name: unused
          hostPath:
            path: /run/docker.sock
      initContainers:
        - name: setup
          securityContext:
            seccompProfile: {type: RuntimeDefault}
      containers:
        - name: app
          volumeMounts:
            - name: daemon
              mountPath: /var/run/docker.sock
              readOnly: true
        - name: clean
          securityContext:
            seccompProfile: {type: Localhost, localhostProfile: restricted.json}
      ephemeralContainers:
        - name: inspect
          securityContext:
            allowPrivilegeEscalation: true
            seccompProfile: {type: RuntimeDefault}
",
    );
    assert!(result.coverage.is_empty(), "{:?}", result.coverage);
    assert_eq!(ids(&result), [SECCOMP.id, SOCKET.id, ESCALATION.id]);
    let related = result.findings[1].related_locations.as_ref().unwrap();
    assert!(related
        .iter()
        .any(|location| location.range.start_line == 15));
    assert!(result.findings[0]
        .related_locations
        .as_ref()
        .unwrap()
        .iter()
        .any(|location| location.range.start_line == 24));
}

#[test]
fn inspects_rbac_and_both_tls_shapes() {
    let result = review(
        r#"apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
rules:
  - {apiGroups: ['apps'], verbs: ['*'], resources: ['*']}
  - {apiGroups: [''], verbs: ['*'], resources: ['pods']}
  - {apiGroups: [''], verbs: ['*'], resources: ['*'], resourceNames: ['one']}
  - {apiGroups: ['', 'apps'], verbs: ['*'], resources: ['*']}
---
apiVersion: v1
kind: Config
clusters:
  - name: isolated
    cluster: {server: 'https://dev.invalid', insecure-skip-tls-verify: true}
  - name: verified
    cluster: {server: 'https://prod.invalid', insecure-skip-tls-verify: false}
---
apiVersion: v1
kind: Service
spec: {insecureSkipTLSVerify: true}
---
apiVersion: apiregistration.k8s.io/v1
kind: APIService
spec:
  service: {name: metrics, namespace: kube-system}
  insecureSkipTLSVerify: true
"#,
    );
    assert!(result.coverage.is_empty(), "{:?}", result.coverage);
    assert_eq!(
        ids(&result),
        [WILDCARD_RBAC.id, KUBECONFIG_TLS.id, API_SERVICE_TLS.id]
    );
}

#[test]
fn secret_findings_exclude_sensitive_values_and_placeholders() {
    let result = review(
        r"apiVersion: v1
kind: Secret
data:
  password: aW52YWxpZC1maXh0dXJl
  host: bG9jYWxob3N0
  invalid key: aW52YWxpZC1maXh0dXJl
stringData:
  API_TOKEN: fake-example-value
  DB_PASSWORD: ENC[AES256_GCM,data:encrypted]
  SSH_PRIVATE_KEY: '<replace>'
---
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
spec:
  encryptedData:
    password: encrypted
",
    );
    assert!(result.coverage.is_empty(), "{:?}", result.coverage);
    assert_eq!(ids(&result), [SECRET.id, SECRET.id]);
    let report = serde_json::to_string(&result.findings).unwrap();
    assert!(!report.contains("fake-example-value") && !report.contains("aW52YWxpZC1maXh0dXJl"));
}

#[test]
fn retains_findings_in_a_valid_document_before_a_parse_error() {
    let result = review("apiVersion: v1\nkind: Pod\nspec:\n  hostPID: true\n---\napiVersion: v1\nkind: Pod\nspec: [");
    assert_eq!(ids(&result), [HOST_PID.id]);
    assert_eq!(result.coverage.len(), 1);
    assert_eq!(result.coverage[0].reason, "parse_failed");
    assert!(review("unrelated: [").coverage.is_empty());
}

#[test]
fn redacts_duplicate_excerpts_that_reference_secret_data() {
    let source = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: test\nstringData:\n  password: safe-fixture-literal\n";
    let result = review(source);
    let mut findings = super::super::duplication::detect_cross_file_duplication(&[
        ("manifests/review.yaml".into(), source.into()),
        ("manifests/repeated.yaml".into(), source.into()),
    ]);
    assert_eq!(findings.len(), 1);
    result.redact_excerpts(&mut findings);
    let rendered = serde_json::to_string(&findings).unwrap();
    assert!(!rendered.contains("safe-fixture-literal"));
    assert!(rendered.contains("Source excerpt omitted"));
}

#[test]
fn duplicate_environment_is_scoped_to_each_container_including_windows() {
    let result = review(
        r#"apiVersion: v1
kind: Pod
metadata: {name: sample}
spec:
  os: {name: windows}
  containers:
    - name: app
      env:
        - {name: MODE, value: initial}
        - {name: PORT, value: '80'}
        - {name: MODE, valueFrom: {configMapKeyRef: {name: cfg, key: mode}}}
    - name: other
      env:
        - {name: MODE, value: separate}
"#,
    );
    assert!(result.coverage.is_empty(), "{:#?}", result.coverage);
    assert_eq!(ids(&result), [DUPLICATE_ENV.id]);
    let finding = &result.findings[0];
    assert_eq!(finding.location.range.start_line, 11);
    assert!(finding
        .related_locations
        .as_ref()
        .unwrap()
        .iter()
        .any(|location| location.range.start_line == 9));
}
