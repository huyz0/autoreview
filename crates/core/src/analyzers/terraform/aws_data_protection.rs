use autoreview_schema::AgentFinding;

use super::{
    resource_finding,
    syntax::{Resource, Source},
    Rule, TOOL,
};

pub(in crate::analyzers) const CLOUDWATCH_RETENTION_UNBOUNDED: Rule = Rule {
    id: "terraform-aws-cloudwatch-log-group-retention-unbounded",
    category: "security",
    subcategory: "data-protection.retention",
    tool: TOOL,
    title: "CloudWatch log group configuration retains logs indefinitely",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_log_group#retention_in_days",
    enabled_by: "Terraform AWS CloudWatch log groups with a known log group class",
};

pub(in crate::analyzers) const DYNAMODB_PITR_DISABLED: Rule = Rule {
    id: "terraform-aws-dynamodb-point-in-time-recovery-disabled",
    category: "security",
    subcategory: "data-protection.recovery",
    tool: TOOL,
    title: "DynamoDB table configuration leaves point-in-time recovery disabled",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/dynamodb_table#point_in_time_recovery",
    enabled_by: "Terraform AWS DynamoDB table resources",
};

pub(super) fn cloudwatch_retention(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let body = resource.body;
    match source.field(body, "log_group_class") {
        None if !source.has_field(body, "log_group_class") => {}
        Some(field)
            if matches!(
                source.string(field.value).as_deref(),
                Some("STANDARD" | "INFREQUENT_ACCESS")
            ) => {}
        // Delivery has a fixed retention period. Unresolved settings may
        // select that class.
        _ => return None,
    }
    let (site, snippet) = match source.field(body, "retention_in_days") {
        Some(field) if source.unsigned_integer(field.value) == Some(0) => {
            (field.site, "retention_in_days = 0")
        }
        None if !source.has_field(body, "retention_in_days") => {
            (resource.kind, "retention_in_days is omitted")
        }
        _ => return None,
    };
    Some(resource_finding(
        &CLOUDWATCH_RETENTION_UNBOUNDED,
        path,
        resource,
        site,
        snippet,
        "CloudWatch retains log events indefinitely with this configuration. Set a finite retention period if these logs should expire.",
    ))
}

pub(super) fn dynamodb_restorability(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let blocks = source.complete_blocks(resource.body, "point_in_time_recovery")?;
    let (site, snippet) = match blocks.as_slice() {
        [] => (resource.kind, "point_in_time_recovery is omitted"),
        [block] => {
            let enabled = source.field(*block, "enabled")?;
            if source.boolean(enabled.value) != Some(false) {
                return None;
            }
            (enabled.site, "point_in_time_recovery.enabled = false")
        }
        _ => return None,
    };
    Some(resource_finding(
        &DYNAMODB_PITR_DISABLED,
        path,
        resource,
        site,
        snippet,
        "Enable point-in-time recovery when this table needs continuous recovery from accidental changes or deletions.",
    ))
}
