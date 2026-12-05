# Deterministic Kubernetes and Helm release review

Compare the Kubernetes objects that an application deploys under a named release and values profile. For a plain Kubernetes manifest, AutoReview also compares supported immutable fields directly between the Git merge base and head. The source comparison applies to named, same-identity resources in a changed file, including a tracked rename. The release comparison relates each conclusion to its manifest, chart template, policy, or values source.

## Validation boundaries

CI owns YAML and OpenAPI validation, admission and target API checks, chart linting, dependency builds, render and install tests. Existing linters own direct checks such as dangling Services and HPAs, invalid target ports, mismatched selectors, and missing probes. AutoReview compares CI-supplied release evidence against the Git revisions. It adds no calls to Helm, kubectl, Kustomize, kubeconform, linters, or the cluster API. [Chart Testing](https://github.com/helm/chart-testing) · [KubeLinter catalog](https://github.com/stackrox/kube-linter/blob/main/docs/generated/checks.md)

| Rule | Required proof and passing control |
| --- | --- |
| `kubernetes-config-change-without-pod-refresh` | A key differs across revisions. The same pod template still reads that key through a direct `env.valueFrom` or a statically resolved ConfigMap or Secret `subPath` mount. A changed pod template or ordinary volume projection passes. |
| `kubernetes-hpa-release-overwrites-replicas` | The release starts writing a replica count, changes one it writes, or adds an HPA over a count it writes. The producer confirms recurring writes of `spec.replicas`. Omitting the field passes. |
| `kubernetes-hpa-utilization-loses-resource-request` | A retained CPU or memory utilization metric loses a positive request in the same target. Use effective requests after API defaults and admission, including restartable init sidecars. Restore the request or keep the named container to pass. |
| `kubernetes-pdb-blocks-planned-drain` | A policy/v1 PDB changes from permitting a healthy eviction to permitting zero at the workload minimum. Its selector applies only to the declared drain Deployment or StatefulSet. The workload and PDB inventory must be complete. Percentage budgets round up. A budget permitting one eviction passes. |
| `kubernetes-service-adds-foreign-release-backend` | An existing Service newly selects a pod or workload in its namespace with a different verified release owner. Use complete workload inventories. A `sharedServices` declaration expresses intentional sharing. |
| `kubernetes-release-changes-immutable-field` | A same-identity apps/v1 Deployment, StatefulSet, or DaemonSet changes its selector, or a v1 ConfigMap or Secret already marked immutable changes supported data. An unchanged field passes. CI can attest that update dry-run already owns this check for rendered objects. |
| `kubernetes-gateway-route-loses-reference` | A retained HTTPRoute Gateway or Service reference goes from allowed to denied in the supplied complete inventory. The supported model uses HTTP or HTTPS listeners, namespace and kind allowances, hostname intersection, Service ports, and direct ReferenceGrants. A valid grant or allowed listener passes. |
| `kubernetes-network-policy-adds-reachable-path` | A declared TCP, UDP, or SCTP connection between distinct non-host-network Pods changes from denied to allowed under the combined ingress and egress policy sets. Supply both endpoint Pods, effective namespace labels and all applicable policies for both revisions. A deny on either side passes. IP block and ambiguous named-port decisions yield partial coverage when they affect the result. |
| `helm-default-replaces-explicit-false-or-zero` | A producer traces a supported false or zero override through Helm `default`, and the observed result is the fallback at the named field. A render preserving the override passes. |
| `helm-supported-override-no-longer-affects-render` | The same supported, schema-accepted override used to change the targeted field fingerprint and now produces the default fingerprint. An override that still affects the field passes. |
| `helm-upgrade-replaces-stateful-identity` | A stable chart logical ID changes Kubernetes identity and drops its previous claim-backed StatefulSet or bound PVC. Retaining the prior identity passes. The rule identifies a replacement and leaves storage recovery to the deployment contract. |
| `helm-hook-requires-later-release-config` | A required hook environment or mounted configuration reference is present in the new ordinary release manifests and absent when the relevant pre-install or pre-upgrade hook runs. Earlier providers or optional references pass. |
| `helm-repeat-render-changes-secret-or-checksum` | Two renders with identical input fingerprints differ at a Secret key or a `checksum/` pod-template annotation. The producer traces a supported time- or randomness-dependent template function to the field. Stable rerenders pass. |
| `helm-profile-renders-duplicate-resource-identity` | Distinct ordinary template locations newly emit the same API group, kind, namespace and name in one release profile. Different namespaces or identities pass. |

## Supplying release evidence

Set `artifactChecks.kubernetesReleaseEvidence` to a repository-relative JSON file materialized by a trusted CI job. CI should write it after checking out the review head. The file is bounded to 8 MiB, version `1`, and requires the full Git `base` merge-base and `head` commit IDs and a nonempty `producer`. Stale or malformed evidence yields a coverage warning. Standard validations should run before collecting the evidence.

Each entry in `scopes` describes a stable environment with `release`, `namespace`, `kubernetesVersion`, `valuesProfile`, and optional `helmVersion`. Use the same release identity, Kubernetes version, values profile, Helm version, render mode, and applicable capabilities on both sides. A scope contains `before` and `after`, each with `resources` and optional `helmProbes`. An examined empty collection is an empty array. A `helmVersion` enables the Helm-specific comparisons in that scope. Each snapshot represents the complete chart render for that profile. Cluster resources supplied as context can have a different `owner` or omit ownership.

```json
{
  "version": 1,
  "base": "<full merge-base commit ID>",
  "head": "<full head commit ID>",
  "producer": "release-ci",
  "scopes": [{
    "release": "payments",
    "namespace": "prod",
    "kubernetesVersion": "1.34.0",
    "valuesProfile": "prod-eu",
    "helmVersion": "4.0.0",
    "contracts": {"completeWorkloads": true},
    "before": {"resources": []},
    "after": {"resources": []}
  }]
}
```

A resource includes its rendered Kubernetes JSON in `object`, an `at` source location, and optional `owner`, `logicalId`, `clusterScoped` and `origins`. An `at` location has repository-relative `path` and one-based `line`. `origins` maps JSON pointers such as `/spec/replicas` or `/spec/template/spec/containers/0/resources/requests/cpu` to source locations. Give changed values, reference selections, deleted grants, and policy terms their own origins. Resource identity uses group, kind, namespace and name. Omit `metadata.namespace` when the release namespace is correct, and use `clusterScoped` for cluster-scoped custom resources. When supplied, `logicalId` identifies the same stateful chart resource across name or namespace changes. Carry prior bound PVC metadata from a trusted observed inventory. Chart hook resources retain their `helm.sh/hook` annotations.

Use consistent per-value **opaque fingerprints for Secret data**. Normalize effective `stringData` into `data` for the immutable check. Keep credentials, tokens, and raw render logs in CI. A source location must point at the associated revision’s checked-in file, including locations in a values profile used to produce the field. AutoReview reports paths and lines without quoting evidence values.

Declare a contract only when CI has the corresponding facts. `reapplyReplicas` describes an apply or upgrade path that writes desired replicas. `hpaRequestsAreEffective` attests to defaulted and admitted requests on both sides. `completeWorkloads`, `completeConfiguration`, `completeGateways` and `completeNetworkPolicies` attest to the relevant before/after inventories, including external resources. For `completeNetworkPolicies`, CI supplies the effective Kubernetes NetworkPolicy model for direct pod traffic. `updateDryRun` means the exact existing resources and new render already received target API update validation. `drainWorkloads` and `sharedServices` are arrays of resource identities. `networkPaths` lists concrete connections with `source`, `target`, `protocol` and `port`. An identity has `group`, `kind`, `namespace` and `name`; use an empty group for core objects. Configured network paths need Pod endpoints and are limited to 256 per scope.

A Helm probe includes `site` with a stable `id`, an `at` source location and optional `related` locations, the targeted `resource` identity, and a `field` JSON pointer. Its `observation` has one of these shapes.

| `kind` | Observation fields |
| --- | --- |
| `default` | `supplied`, `fallback` and `rendered` scalars from a resolved `default` expression and supported profile. The field in the main render must agree with `rendered`. |
| `override` | `supported`, `schemaAccepted`, `toggledValueDigest`, `defaultFieldDigest` and `overriddenFieldDigest`. Run two profiles with only the selected override varied. Use the same override fingerprint across revisions. |
| `repeat-render` | `function`, `first` and `second`. Each sample contains `inputDigest` and `fieldDigest`. Repeated inputs include the same chart, values, capabilities, release and phase. Trace the named function to the specific field. |

Use canonical lowercase SHA-256 hex fingerprints for probe comparisons. Produce separate observations for each profile and field. For plain manifests, immutable comparison covers explicit selector changes and ConfigMap or Secret data changes that can be resolved without rendering. Resource identities that match release evidence use its before/after values. Out-of-scope custom resources, controllers with undocumented semantics, incomplete namespaces, and unsupported types require further context.

## Capacity checks awaiting evidence

- **Rollout surge blocked by anti-affinity.** Supply eligible nodes and topology labels, taints, resource capacity, effective affinities, and the revision-specific rollout strategy. Verify ordinary scheduler and controller semantics for the target version.
- **HPA and VPA act on the same resource.** Supply effective target and metric binding, VPA update mode, controlled requests and resources, and the controller versions. Confirm the affected workloads share the same scaling signal.
- **CronJob regularly misses runs under `Forbid`.** Supply time zone, effective scheduling deadlines, and duration observations under comparable workload. Separate runs skipped by concurrency policy from unavailable scheduling windows.
