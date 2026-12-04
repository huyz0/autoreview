use super::{Rule, TOOL};

const SECURITY: &str = "https://kubernetes.io/docs/concepts/security/pod-security-standards/";

pub(super) const DUPLICATE_ENV: Rule = Rule {
    id: "kubernetes-duplicate-container-env",
    category: "design",
    subcategory: "maintainability.configuration",
    tool: TOOL,
    title: "Container declares the same environment variable more than once",
    reference: "https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#environment-variables",
    enabled_by: "Kubernetes workload manifest",
};

pub(super) const HOST_IPC: Rule = Rule {
    id: "kubernetes-host-ipc",
    category: "security",
    subcategory: "containers.least-privilege",
    tool: TOOL,
    title: "Pod shares the host IPC namespace",
    reference: SECURITY,
    enabled_by: "Kubernetes manifest",
};
pub(super) const HOST_NETWORK: Rule = Rule {
    id: "kubernetes-host-network",
    title: "Pod shares the host network namespace",
    ..HOST_IPC
};
pub(super) const HOST_PID: Rule = Rule {
    id: "kubernetes-host-pid",
    title: "Pod shares the host process namespace",
    ..HOST_IPC
};
pub(super) const PRIVILEGED: Rule = Rule {
    id: "kubernetes-privileged-container",
    title: "Container enables privileged mode",
    ..HOST_IPC
};
pub(super) const ESCALATION: Rule = Rule {
    id: "kubernetes-allow-privilege-escalation",
    title: "Container explicitly allows privilege escalation",
    ..HOST_IPC
};
pub(super) const REQUIRE_NO_ESCALATION: Rule = Rule {
    id: "kubernetes-require-no-privilege-escalation-policy",
    title: "Repository policy requires explicit Kubernetes privilege escalation prevention",
    enabled_by: "artifactChecks.kubernetesDisallowPrivilegeEscalation",
    ..HOST_IPC
};
pub(super) const SECCOMP: Rule = Rule {
    id: "kubernetes-unconfined-seccomp",
    title: "Container uses an unconfined seccomp profile",
    ..HOST_IPC
};
pub(super) const NON_ROOT: Rule = Rule {
    id: "kubernetes-run-as-non-root-policy",
    title: "Repository policy requires non-root Kubernetes containers",
    enabled_by: "artifactChecks.kubernetesRunAsNonRoot",
    ..HOST_IPC
};
pub(super) const READ_ONLY_ROOT: Rule = Rule {
    id: "kubernetes-read-only-root-filesystem-policy",
    title: "Repository policy requires a read-only container root filesystem",
    enabled_by: "artifactChecks.kubernetesReadOnlyRootFilesystem",
    ..HOST_IPC
};
pub(super) const STATIC_CPU_MANAGER_FRACTIONAL_REQUEST: Rule = Rule {
    id: "kubernetes-static-cpu-manager-fractional-request",
    category: "correctness",
    subcategory: "correctness.configuration",
    tool: TOOL,
    title: "Fractional CPU request cannot receive exclusive static-policy CPUs",
    reference: "https://kubernetes.io/docs/tasks/administer-cluster/cpu-management-policies/",
    enabled_by: "artifactChecks.kubernetesStaticCpuManager",
};
pub(super) const SOCKET: Rule = Rule {
    id: "kubernetes-host-docker-socket",
    title: "Container mounts the host Docker API socket",
    reference: "https://kubernetes.io/docs/concepts/storage/volumes/#hostpath",
    ..HOST_IPC
};
pub(super) const WILDCARD_RBAC: Rule = Rule {
    id: "kubernetes-core-api-wildcard-cluster-role",
    title: "ClusterRole grants wildcard verbs and resources on the core API",
    reference: "https://kubernetes.io/docs/concepts/security/rbac-good-practices/",
    ..HOST_IPC
};
pub(super) const KUBECONFIG_TLS: Rule = Rule {
    id: "kubeconfig-insecure-skip-tls-verify",
    subcategory: "crypto.tls",
    title: "Kubeconfig disables TLS certificate verification",
    reference: "https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/#Cluster",
    enabled_by: "Kubeconfig v1 file",
    ..HOST_IPC
};
pub(super) const API_SERVICE_TLS: Rule = Rule {
    id: "kubernetes-api-service-insecure-tls",
    subcategory: "crypto.tls",
    title: "APIService disables TLS certificate verification",
    reference:
        "https://kubernetes.io/docs/reference/kubernetes-api/apiregistration/api-service-v1/",
    ..HOST_IPC
};
pub(super) const SECRET: Rule = Rule {
    id: "kubernetes-literal-secret",
    subcategory: "secrets.hardcoded-credentials",
    title: "Kubernetes Secret contains a literal credential",
    reference: "https://kubernetes.io/docs/concepts/security/secrets-good-practices/",
    ..HOST_IPC
};
pub const ARGO_EVENT_KEY_RULE_ID: &str = "argo-event-payload-hyphenated-dot-access";
pub(super) const ARGO_EVENT_KEY: Rule = Rule {
    id: ARGO_EVENT_KEY_RULE_ID,
    category: "correctness",
    subcategory: "correctness.configuration",
    title: "An unquoted hyphen in an Argo payload access is read as subtraction",
    reference: "https://argo-workflows.readthedocs.io/en/latest/events/#event-expression-syntax-and-the-event-expression-environment",
    enabled_by: "Argo WorkflowEventBinding",
    ..HOST_IPC
};

pub(in crate::analyzers) const RULES: &[&Rule] = &[
    &DUPLICATE_ENV,
    &HOST_IPC,
    &HOST_NETWORK,
    &HOST_PID,
    &PRIVILEGED,
    &ESCALATION,
    &REQUIRE_NO_ESCALATION,
    &SECCOMP,
    &NON_ROOT,
    &READ_ONLY_ROOT,
    &STATIC_CPU_MANAGER_FRACTIONAL_REQUEST,
    &SOCKET,
    &WILDCARD_RBAC,
    &KUBECONFIG_TLS,
    &API_SERVICE_TLS,
    &SECRET,
    &ARGO_EVENT_KEY,
];
