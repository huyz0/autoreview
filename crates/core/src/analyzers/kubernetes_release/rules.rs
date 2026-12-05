use super::{Rule, TOOL};

const EVIDENCE: &str = "artifactChecks.kubernetesReleaseEvidence";
const UPGRADE: &str = "correctness.deployment";
const RELEASE: &str = "correctness.release";
const NETWORK: &str = "security.network";

macro_rules! rule {
    ($name:ident, $id:literal, $category:literal, $subcategory:ident, $title:literal, $url:literal, $enabled:expr) => {
        pub(super) const $name: Rule = Rule {
            id: $id,
            category: $category,
            subcategory: $subcategory,
            tool: TOOL,
            title: $title,
            reference: $url,
            enabled_by: $enabled,
        };
    };
}

rule!(
    STALE_CONFIG,
    "kubernetes-config-change-without-pod-refresh",
    "correctness",
    UPGRADE,
    "Updated configuration does not reach existing pods",
    "https://kubernetes.io/docs/concepts/configuration/configmap/#using-configmaps",
    EVIDENCE
);
rule!(HPA_REPLICAS, "kubernetes-hpa-release-overwrites-replicas", "correctness", UPGRADE, "The release and HPA both write the replica count", "https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/#migrating-deployments-and-statefulsets-to-horizontal-autoscaling", EVIDENCE);
rule!(
    HPA_REQUEST,
    "kubernetes-hpa-utilization-loses-resource-request",
    "correctness",
    UPGRADE,
    "HPA utilization loses a resource request",
    "https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/#algorithm-details",
    EVIDENCE
);
rule!(
    BLOCK_DRAIN,
    "kubernetes-pdb-blocks-planned-drain",
    "correctness",
    UPGRADE,
    "The disruption budget leaves no room for a planned drain",
    "https://kubernetes.io/docs/tasks/run-application/configure-pdb/",
    EVIDENCE
);
rule!(
    FOREIGN_SERVICE,
    "kubernetes-service-adds-foreign-release-backend",
    "correctness",
    UPGRADE,
    "Service adds a backend from a different release",
    "https://kubernetes.io/docs/concepts/services-networking/service/#services-in-kubernetes",
    EVIDENCE
);
rule!(
    IMMUTABLE,
    "kubernetes-release-changes-immutable-field",
    "correctness",
    UPGRADE,
    "The upgrade changes an immutable Kubernetes field",
    "https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#label-selector-updates",
    "A comparable Kubernetes manifest diff or Kubernetes release evidence"
);
rule!(
    GATEWAY_LOSS,
    "kubernetes-gateway-route-loses-reference",
    "correctness",
    UPGRADE,
    "HTTPRoute loses a previously valid Gateway or backend reference",
    "https://gateway-api.sigs.k8s.io/api-types/referencegrant/",
    EVIDENCE
);
rule!(
    NEW_NETWORK_PATH,
    "kubernetes-network-policy-adds-reachable-path",
    "security",
    NETWORK,
    "NetworkPolicy changes open a previously denied pod path",
    "https://kubernetes.io/docs/concepts/services-networking/network-policies/",
    EVIDENCE
);
rule!(
    HELM_DEFAULT,
    "helm-default-replaces-explicit-false-or-zero",
    "correctness",
    RELEASE,
    "Helm default replaces an explicit false or zero",
    "https://helm.sh/docs/chart_template_guide/function_list/#default",
    EVIDENCE
);
rule!(
    HELM_OVERRIDE,
    "helm-supported-override-no-longer-affects-render",
    "correctness",
    RELEASE,
    "A supported Helm override no longer affects its rendered field",
    "https://helm.sh/docs/chart_best_practices/values/",
    EVIDENCE
);
rule!(
    HELM_STATE,
    "helm-upgrade-replaces-stateful-identity",
    "correctness",
    RELEASE,
    "Helm upgrade replaces a stateful resource identity",
    "https://helm.sh/docs/helm/helm_upgrade/",
    EVIDENCE
);
rule!(
    HELM_HOOK,
    "helm-hook-requires-later-release-config",
    "correctness",
    RELEASE,
    "Helm hook requires configuration applied after the hook",
    "https://helm.sh/docs/topics/charts_hooks/",
    EVIDENCE
);
rule!(
    HELM_NONDETERMINISM,
    "helm-repeat-render-changes-secret-or-checksum",
    "correctness",
    RELEASE,
    "Identical Helm render inputs change a Secret or pod checksum",
    "https://helm.sh/docs/howto/charts_tips_and_tricks/#automatically-roll-deployments",
    EVIDENCE
);
rule!(
    HELM_DUPLICATE,
    "helm-profile-renders-duplicate-resource-identity",
    "correctness",
    RELEASE,
    "Helm release profile renders a Kubernetes resource twice",
    "https://helm.sh/docs/topics/charts/",
    EVIDENCE
);

pub(in crate::analyzers) const RULES: &[&Rule] = &[
    &STALE_CONFIG,
    &HPA_REPLICAS,
    &HPA_REQUEST,
    &BLOCK_DRAIN,
    &FOREIGN_SERVICE,
    &IMMUTABLE,
    &GATEWAY_LOSS,
    &NEW_NETWORK_PATH,
    &HELM_DEFAULT,
    &HELM_OVERRIDE,
    &HELM_STATE,
    &HELM_HOOK,
    &HELM_NONDETERMINISM,
    &HELM_DUPLICATE,
];
