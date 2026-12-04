use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Format, Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

const ISSUER: &str = "token.actions.githubusercontent.com";
const SUBJECT: &str = "token.actions.githubusercontent.com:sub";
const AUDIENCE: &str = "token.actions.githubusercontent.com:aud";

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-aws-github-oidc-unrestricted-subject",
    category: "security",
    subcategory: "access-control.authorization",
    tool: TOOL,
    title: "GitHub OIDC trust statement lacks a repository subject restriction",
    reference: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html",
    enabled_by: "Terraform AWS IAM policy documents with a GitHub OIDC federated principal",
};

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    document: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    if [
        "source_policy_documents",
        "override_policy_documents",
        "source_json",
        "override_json",
    ]
    .into_iter()
    .any(|name| source.has_field(document.body, name))
    {
        return;
    }
    let Some(statements) = source.complete_blocks(document.body, "statement") else {
        return;
    };
    for statement in statements {
        let Some(principal) = unrestricted_github_subject(source, statement) else {
            continue;
        };
        let anchor = match source.format {
            Format::Hcl => statement.parent().unwrap_or(statement),
            Format::Json => statement,
        };
        let mut finding = resource_finding(
            &RULE,
            path,
            document,
            anchor,
            "GitHub OIDC trust statement",
            "Restrict the GitHub OIDC subject to the repositories and deployment contexts that should assume this role.",
        );
        if let Some(related) = &mut finding.related_locations {
            related.push(location(path, principal, "GitHub OIDC federated principal"));
        }
        findings.push(finding);
    }
}

fn unrestricted_github_subject<'tree>(
    source: &Source<'_>,
    statement: Node<'tree>,
) -> Option<Node<'tree>> {
    if !source.field(statement, "effect").map_or_else(
        || !source.has_field(statement, "effect"),
        |effect| source.string(effect.value).as_deref() == Some("Allow"),
    ) || source.has_field(statement, "not_actions")
        || !source
            .complete_blocks(statement, "not_principals")?
            .is_empty()
    {
        return None;
    }
    if !literal_list(source, statement, "actions")?
        .iter()
        .any(|action| action.eq_ignore_ascii_case("sts:AssumeRoleWithWebIdentity"))
    {
        return None;
    }
    let principal = source
        .complete_blocks(statement, "principals")?
        .into_iter()
        .find_map(|principal| {
            (literal_field(source, principal, "type")?.as_str() == "Federated").then_some(())?;
            let identifiers = source.field(principal, "identifiers")?;
            source
                .sequence(identifiers.value)?
                .into_iter()
                .find(|identifier| is_github_provider(source, *identifier))
        })?;
    for condition in source.complete_blocks(statement, "condition")? {
        let key = literal_field(source, condition, "variable")?;
        let operator = literal_field(source, condition, "test")?;
        let values = literal_list(source, condition, "values")?;
        // Literal audiences constrain the recipient, while an unrestricted subject still
        // allows any repository for that recipient. Other conditions need separate proof.
        let unrestrictive = match key.as_str() {
            AUDIENCE => {
                matches!(operator.as_str(), "StringEquals" | "StringLike")
                    && !values.is_empty()
                    && values.iter().all(|value| {
                        matches!(value.as_str(), "sts.amazonaws.com" | "sts.amazonaws.com.cn")
                    })
            }
            SUBJECT => {
                operator == "StringLike"
                    && values
                        .iter()
                        .any(|value| matches!(value.as_str(), "*" | "repo:*" | "repo:*/*:*"))
            }
            _ => false,
        };
        if !unrestrictive {
            return None;
        }
    }
    Some(principal)
}

fn literal_field(source: &Source<'_>, block: Node<'_>, field: &str) -> Option<String> {
    source.string(source.field(block, field)?.value)
}

fn literal_list(source: &Source<'_>, block: Node<'_>, field: &str) -> Option<Vec<String>> {
    source
        .sequence(source.field(block, field)?.value)?
        .into_iter()
        .map(|value| source.string(value))
        .collect()
}

fn is_github_provider(source: &Source<'_>, identifier: Node<'_>) -> bool {
    let Some(arn) = source.template_text(identifier) else {
        return false;
    };
    let mut parts = arn.splitn(6, ':');
    if !matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (
            Some("arn"),
            Some("aws" | "aws-cn" | "aws-us-gov"),
            Some("iam"),
            Some("")
        )
    ) {
        return false;
    }
    let (Some(account), Some(provider)) = (parts.next(), parts.next()) else {
        return false;
    };
    provider.strip_prefix("oidc-provider/") == Some(ISSUER)
        && (account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit())
            || caller_account_template(account))
}

fn caller_account_template(account: &str) -> bool {
    account
        .strip_prefix("${data.aws_caller_identity.")
        .and_then(|value| value.strip_suffix(".account_id}"))
        .is_some_and(|name| {
            let mut bytes = name.bytes();
            bytes
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
}
