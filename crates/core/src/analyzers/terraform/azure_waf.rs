use autoreview_schema::AgentFinding;

use super::syntax::{Resource, Source};
use super::{resource_finding, Rule, TOOL};

pub(in crate::analyzers) const AZURE_WAF_POLICY_DISABLED: Rule = Rule {
    id: "terraform-azure-waf-policy-disabled",
    category: "security",
    subcategory: "access-control.network",
    tool: TOOL,
    title: "Azure Web Application Firewall policy is disabled",
    reference: "https://learn.microsoft.com/en-us/azure/web-application-firewall/overview",
    enabled_by: "Terraform Azure Application Gateway and Front Door firewall policy resources",
};

pub(super) fn disabled_policy(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let settings = match kind {
        "azurerm_web_application_firewall_policy" => {
            if !source
                .dynamic_blocks(resource.body, "policy_settings")
                .is_empty()
            {
                return None;
            }
            source.block(resource.body, "policy_settings")?
        }
        "azurerm_frontdoor_firewall_policy" | "azurerm_cdn_frontdoor_firewall_policy" => {
            resource.body
        }
        _ => return None,
    };
    let field = source
        .field(settings, "enabled")
        .filter(|field| source.coerced_boolean(field.value) == Some(false))?;
    Some(resource_finding(
        &AZURE_WAF_POLICY_DISABLED, path, resource, field.site,
        "WAF policy enabled = false",
        "This WAF policy is disabled. Enable it where it is intended to protect traffic, and verify that it is associated with the intended gateway or Front Door domains.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn observes_policy_state_at_the_provider_defined_scope() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("waf.tf"),
            r#"resource "azurerm_web_application_firewall_policy" "disabled" {
  policy_settings { enabled = false }
}
resource "azurerm_frontdoor_firewall_policy" "disabled" {
  enabled = false
  mode = "Detection"
}
resource "azurerm_cdn_frontdoor_firewall_policy" "observing" {
  mode = "Detection"
  custom_rule { enabled = false }
}
resource "azurerm_frontdoor_firewall_policy" "wrong_scope" {
  policy_settings { enabled = false }
}
resource "azurerm_web_application_firewall_policy" "observing" {
  policy_settings { mode = "Detection" }
}
resource "azurerm_web_application_firewall_policy" "computed" {
  policy_settings { enabled = var.enabled }
}
resource "azurerm_application_gateway" "associated_elsewhere" {
  waf_configuration { enabled = false }
}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("waf.tf.json"),
            r#"{"resource": {
  "azurerm_cdn_frontdoor_firewall_policy": {"disabled": {"enabled": "false"}, "defaulted": {"enabled": null}},
  "azurerm_web_application_firewall_policy": {"disabled": {"policy_settings": [{"enabled": false}]}}
}}"#,
        )
        .unwrap();
        let review = run(dir.path(), &["waf.tf".into(), "waf.tf.json".into()], |_| {
            true
        })
        .unwrap();
        assert!(review.coverage.is_empty());
        assert!(
            review
                .findings
                .iter()
                .all(|finding| finding.source.rule_id.as_deref()
                    == Some(AZURE_WAF_POLICY_DISABLED.id))
        );
        let locations: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            locations,
            [
                ("waf.tf", 2),
                ("waf.tf", 5),
                ("waf.tf.json", 2),
                ("waf.tf.json", 3)
            ]
        );
    }
}
