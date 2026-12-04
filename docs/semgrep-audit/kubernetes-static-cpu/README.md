# Kubernetes static CPU Manager eligibility

The pinned definition is `yaml/kubernetes/best-practice/no-fractional-cpu-limits.yaml` at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. Both the original and fixed pinned manifests retain the positive annotation at line 33 and clean annotations at lines 37, 67, and 129. The fixed text changes a CPU limit from 100m to 1000m while leaving the request at 20m, so neither pinned manifest establishes eligibility for exclusive CPUs.

The checkout and archived test-built CLI are from `0de360f4d1dfd4944232a13b7468ef44e3efd4df`. The archive `schedule-batch-django-mail-0de360f4` has SHA-256 `2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60`. The replay confirms the pin hashes and annotated lines, both exact fixture Git commits in each report, and exact rule locations. The two pinned fixtures and 56 controlled manifests passed four static cases with zero coverage skips. The only comparable opt-in built-in `kubernetes-run-as-non-root-policy` reports `prod/pod-independent-nonroot.yaml:13` when its own path policy is on. No current exact native diagnostic models CPU Manager eligibility. Git automatic maintenance and auto GC were disabled. The 3.734-second run had no adopted descendants and persistent zombies stayed at 41. No Helm evaluation, Kubernetes API request, or workload deployment occurred.

## Supported scope

Fractional CPU is valid Kubernetes configuration. The API interprets 100m and 0.1 equivalently and supports units down to 1m. The static CPU Manager grants exclusive CPUs only to containers in Guaranteed Pods whose own CPU request is a positive whole number of cores. That behavior depends on the kubelet policy configured for the nodes used by the workload. A namespace name or manifest label alone establishes no kubelet configuration. [Kubernetes resource quantities](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/#resource-units-in-kubernetes) [CPU management policy](https://kubernetes.io/docs/tasks/administer-cluster/cpu-management-policies/)

Within ordinary container-level resources, a Guaranteed Pod requires equal positive CPU request and limit and equal positive memory request and limit for every regular and init container. A fractional sidecar can still share CPU in an otherwise Guaranteed Pod while a separate integral worker is eligible for exclusivity. A mismatched or unproven sidecar or init request invalidates this proof. The proposed check scopes the named regular containers intended for exclusive CPUs and uses other containers only to establish Pod QoS. It evaluates written resource quantities numerically, including different valid spellings of equal quantities. [Pod QoS criteria](https://kubernetes.io/docs/concepts/workloads/pods/pod-qos/) [Container and Pod resource managers](https://kubernetes.io/docs/concepts/resource-management/resource-managers/)

A limit becomes the request only if no admission-time mechanism has supplied a request. A namespace LimitRange can assign a different default, and a repository manifest cannot establish the full admitted object. This first scope therefore requires explicit proven effective resource pairs and leaves limit-only manifests unresolved. Pods with Pod-level resource blocks use a separate, feature-dependent resource manager model and stay outside this proof. The selected scope also requires a known Linux workload and a declared namespace. Runtime CPU availability, full physical-core requirements, admission mutation, and the actual kubelet allocation remain external. [Kubernetes resource request defaulting](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/#requests-and-limits) [Namespace defaults and LimitRange](https://kubernetes.io/docs/tasks/administer-cluster/manage-resources/cpu-default-namespace/) [Pod-level resource managers](https://kubernetes.io/docs/concepts/resource-management/pod-level-resource-managers/)

## Proposed exact candidate

Use `kubernetes-static-cpu-manager-fractional-request` under `artifactChecks.kubernetesStaticCpuManager`. Proposed scope fields are `paths`, `namespaces`, `kinds`, and `containers`. A scope identifies the workloads and containers whose owners require exclusive static-policy CPU allocation. Anchor `resources.requests.cpu` for the intended regular container and relate the corresponding limit. Advise evaluating CPU sizing and deployment intent, since automatically rounding to one CPU does not preserve resource allocation or guarantee admission.

| Selected fixture under `prod/` | CPU request finding | CPU limit evidence |
| --- | --- | --- |
| `pod-equal-effective.yaml` | 17 | 14 |
| `deployment-fraction-over-one.yaml` | 25 | 22 |
| `cronjob-template.yaml` | 23 | 20 |
| `pod-minimum-millicore.yaml` | 17 | 14 |
| `pod-complete-init-and-sidecar.yaml` | 37 | 34 |

The controls cover integral millicore, decimal and scientific notation, a fractional intentionally shared sidecar, Burstable Pods, BestEffort Pods, missing resources, disabled or excluded scope, unsupported or unresolved OS and workload kind, an unknown namespace, invalid quantities, zero CPU, and Pod-level resource management. The exact archived receipt distinguishes observed findings from proposed spans. The runner supports an integrated test-built CLI with candidate assertions.

```bash
export PATH="/workspace/audit-runtime/test-tools/node_modules/@ast-grep/cli-linux-x64-gnu:$PATH"
python3 /workspace/audit-runtime/supervise.py --timeout 58 -- \
  python3 docs/semgrep-audit/kubernetes-static-cpu/replay_cpu.py \
  /workspace/audit-runtime/verified-clis/schedule-batch-django-mail-0de360f4 \
  /workspace/semgrep-rules "$CHECKPOINT_WORKTREE" \
  --checkpoint "$CHECKPOINT_SHA" --receipt "$RECEIPT"
```

Pass `--candidate` and the expected exact integrated checkpoint to verify prospective scope and anchors against a matching CLI. The `--rule` and `--policy-key` arguments allow integration to choose different names.
