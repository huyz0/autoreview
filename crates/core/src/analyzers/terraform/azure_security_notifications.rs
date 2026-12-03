use std::collections::BTreeSet;

use autoreview_schema::{artifact_config::AzureSecurityNotificationCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::resource_policy::{omitted_or_false, AWS_RDS_MULTI_AZ};
use super::syntax::{Resource, Source};
use super::{resource_finding, Rule};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-security-notifications-policy",
    subcategory: "configuration.cloud-policy",
    title: "Azure resource violates a security notification policy",
    reference: "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs",
    enabled_by: "artifactChecks.terraformPolicies.azureSecurityNotifications",
    ..AWS_RDS_MULTI_AZ
};

const CONTACT: &str = "azurerm_security_center_contact";
const SQL_POLICY: &str = "azurerm_mssql_server_security_alert_policy";

pub(super) fn supports(kind: &str) -> bool {
    matches!(kind, CONTACT | SQL_POLICY)
}

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    checks: &BTreeSet<Check>,
) -> Vec<AgentFinding> {
    if kind == CONTACT {
        return checks
            .iter()
            .filter_map(|check| contact_violation(source, resource, *check))
            .map(|(site, setting, message)| {
                resource_finding(&RULE, path, resource, site, setting, message)
            })
            .collect();
    }
    let mut selected = checks
        .iter()
        .copied()
        .filter(|check| {
            matches!(
                check,
                Check::SqlAlertRecipients
                    | Check::SqlAdminNotifications
                    | Check::SqlAllThreatCategories
            )
        })
        .peekable();
    let Some(state) = source
        .field(resource.body, "state")
        .filter(|_| selected.peek().is_some())
    else {
        return Vec::new();
    };
    match source.string(state.value).as_deref() {
        Some("Disabled") => {
            vec![resource_finding(
            &RULE, path, resource, state.site, "state",
            "Enable this SQL security alert policy before selecting its recipients and categories.",
        )]
        }
        Some("Enabled") => selected
            .filter_map(|check| sql_violation(source, resource, check))
            .map(|(site, setting, message)| {
                resource_finding(&RULE, path, resource, site, setting, message)
            })
            .collect(),
        _ => Vec::new(),
    }
}

type Violation<'tree> = (Node<'tree>, &'static str, &'static str);

fn contact_violation<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<Violation<'tree>> {
    let (setting, message, flag) = match check {
        Check::DefenderAlertEmail => (
            "alert_notifications",
            "Enable threat alert notifications for this Defender contact.",
            true,
        ),
        Check::DefenderContactEmail => (
            "email",
            "Declare an email address for this Defender contact.",
            false,
        ),
        Check::DefenderContactPhone => (
            "phone",
            "Declare a phone number for this Defender contact.",
            false,
        ),
        Check::DefenderAdminNotifications => (
            "alerts_to_admins",
            "Enable administrator alert notifications for this Defender contact.",
            true,
        ),
        _ => return None,
    };
    let site = if flag {
        omitted_or_false(source, resource.body, setting, resource.name)?
    } else {
        missing_contact_detail(source, resource, setting)?
    };
    Some((site, setting, message))
}

fn missing_contact_detail<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    setting: &str,
) -> Option<Node<'tree>> {
    match source.field(resource.body, setting) {
        Some(field) => (source.is_null(field.value)
            || source
                .string(field.value)
                .is_some_and(|value| value.trim().is_empty()))
        .then_some(field.site),
        None if !source.has_field(resource.body, setting) => Some(resource.name),
        None => None,
    }
}

fn sql_violation<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
    check: Check,
) -> Option<Violation<'tree>> {
    match check {
        Check::SqlAlertRecipients => Some((
            missing_sql_recipients(source, resource)?,
            "email_addresses",
            "Declare security alert email recipients for this SQL server.",
        )),
        Check::SqlAdminNotifications => {
            let current = "email_account_admins_enabled";
            let legacy = "email_account_admins";
            let setting = if source.has_field(resource.body, legacy) {
                if source.has_field(resource.body, current) {
                    return None;
                }
                legacy
            } else {
                current
            };
            Some((
                omitted_or_false(source, resource.body, setting, resource.name)?,
                setting,
                "Enable email notifications to this SQL server's account administrators.",
            ))
        }
        Check::SqlAllThreatCategories => {
            let field = source.field(resource.body, "disabled_alerts")?;
            let categories = source.literal_sequence(field.value)?;
            let disabled = !categories.is_empty()
                && categories.into_iter().all(|category| {
                    source
                        .string(category)
                        .is_some_and(|name| !name.trim().is_empty())
                });
            disabled.then_some((
                field.site,
                "disabled_alerts",
                "Keep all threat alert categories enabled for this SQL server policy.",
            ))
        }
        _ => None,
    }
}

fn missing_sql_recipients<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    match source.field(resource.body, "email_addresses") {
        Some(field) if source.is_null(field.value) => Some(field.site),
        Some(field) => source
            .literal_sequence(field.value)?
            .into_iter()
            .all(|value| {
                source
                    .string(value)
                    .is_some_and(|address| address.trim().is_empty())
            })
            .then_some(field.site),
        None if !source.has_field(resource.body, "email_addresses") => Some(resource.name),
        None => None,
    }
}
