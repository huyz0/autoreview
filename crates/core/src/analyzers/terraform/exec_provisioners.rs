use std::collections::BTreeSet;

use autoreview_schema::{artifact_config::TerraformExecProvisioner, AgentFinding};

use super::syntax::{Resource, Source};
use super::{resource_finding, Rule, TOOL};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-exec-provisioner-disallowed",
    category: "security",
    subcategory: "configuration.cloud-policy",
    tool: TOOL,
    title: "Repository policy disallows this Terraform exec provisioner",
    reference: "https://developer.hashicorp.com/terraform/language/provisioners",
    enabled_by: "artifactChecks.terraformPolicies.execProvisioners",
};

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    checks: &BTreeSet<TerraformExecProvisioner>,
    findings: &mut Vec<AgentFinding>,
) {
    for site in source.single_label_block_names(resource.body, "provisioner") {
        let (kind, snippet) = match source.string(site).as_deref() {
            Some("local-exec") => (
                TerraformExecProvisioner::LocalExec,
                "local-exec provisioner",
            ),
            Some("remote-exec") => (
                TerraformExecProvisioner::RemoteExec,
                "remote-exec provisioner",
            ),
            _ => continue,
        };
        if checks.contains(&kind) {
            findings.push(resource_finding(
                &RULE,
                path,
                resource,
                site,
                snippet,
                "Use a provisioning mechanism permitted by this repository's policy for the selected resource.",
            ));
        }
    }
}
