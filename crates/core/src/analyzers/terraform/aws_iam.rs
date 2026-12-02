use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use serde::Deserialize;
use tree_sitter::Node;

use super::syntax::{Field, Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

pub(in crate::analyzers) const AWS_IAM_UNRESTRICTED_ALLOW: Rule = Rule {
    id: "terraform-aws-iam-unrestricted-allow",
    category: "security",
    subcategory: "access-control.authorization",
    tool: TOOL,
    title: "IAM Allow statement uses wildcard actions and resources",
    reference:
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html",
    enabled_by: "Terraform AWS IAM and Identity Center identity policies and policy documents",
};

pub(in crate::analyzers) const AWS_IAM_WILDCARD_ACTION: Rule = Rule {
    id: "terraform-aws-iam-wildcard-action",
    title: "IAM Allow statement grants all actions",
    ..AWS_IAM_UNRESTRICTED_ALLOW
};

pub(in crate::analyzers) const AWS_SQS_WILDCARD_ACTION: Rule = Rule {
    id: "terraform-aws-sqs-policy-wildcard-action",
    title: "SQS queue policy Allow uses a wildcard action",
    reference: "https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-security-best-practices.html",
    enabled_by: "Terraform AWS SQS queue resource policies",
    ..AWS_IAM_WILDCARD_ACTION
};

pub(in crate::analyzers) const AWS_SQS_WILDCARD_PRINCIPAL: Rule = Rule {
    id: "terraform-aws-sqs-policy-wildcard-principal",
    title: "SQS queue policy Allow uses a wildcard principal",
    ..AWS_SQS_WILDCARD_ACTION
};

pub(super) fn policy_document(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    for block in source.blocks(resource.body, "statement") {
        let fields = source.fields(block).collect::<Vec<_>>();
        if let Some(statement) = statement(source, &fields, block, Shape::Data) {
            findings.push(statement.finding(path, resource));
        }
    }
}

pub(super) fn resource_policy(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    if kind == "aws_iam_role" {
        for block in source.blocks(resource.body, "inline_policy") {
            if let Some(policy) = source.field(block, "policy") {
                inspect_policy(path, source, resource, policy, findings);
            }
        }
    } else {
        let key = if kind == "aws_ssoadmin_permission_set_inline_policy" {
            "inline_policy"
        } else {
            "policy"
        };
        if let Some(policy) = source.field(resource.body, key) {
            inspect_policy(path, source, resource, policy, findings);
        }
    }
}

fn inspect_policy(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    policy: Field<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    if let Some(document) = source.call_argument(policy.value, "jsonencode") {
        for entry in encoded_statements(source, &source.map_fields(document)) {
            let fields = source.map_fields(entry);
            if let Some(statement) = statement(source, &fields, entry, Shape::Json) {
                findings.push(statement.finding(path, resource));
            }
        }
    } else if let Some(text) = source.static_document_text(policy.value) {
        let Ok(document) = serde_json::from_str::<LiteralPolicy<LiteralStatement>>(&text) else {
            return;
        };
        for entry in document.statement.into_vec() {
            if entry.effect.as_deref() == Some("Allow")
                && entry.action.as_ref().is_some_and(Values::contains_wildcard)
                && entry.not_action.is_none()
                && (entry.resource.is_some() ^ entry.not_resource.is_some())
                && !entry
                    .not_resource
                    .as_ref()
                    .is_some_and(Values::contains_wildcard)
            {
                findings.push(
                    Statement {
                        site: policy.site,
                        action: policy.site,
                        effect: None,
                        all_resources: entry
                            .resource
                            .filter(Values::contains_wildcard)
                            .map(|_| policy.site),
                        condition: None,
                    }
                    .finding(path, resource),
                );
            }
        }
    }
}

fn encoded_statements<'tree>(source: &Source<'_>, fields: &[Field<'tree>]) -> Vec<Node<'tree>> {
    let Some(value) = unique_field(source, fields, "Statement") else {
        return Vec::new();
    };
    if source.is_object(value.value) {
        vec![value.value]
    } else {
        source.sequence(value.value).unwrap_or_default()
    }
}

pub(super) fn sqs_policy(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(policy) = source.field(resource.body, "policy") else {
        return;
    };
    if let Some(document) = source.call_argument(policy.value, "jsonencode") {
        let fields = source.map_fields(document);
        if !has_direct_unique_fields(source, &fields) {
            return;
        }
        for entry in encoded_statements(source, &fields) {
            let fields = source.map_fields(entry);
            if !has_direct_unique_fields(source, &fields) {
                continue;
            }
            let field = |name| unique_field(source, &fields, name);
            if field("Effect")
                .and_then(|effect| source.string(effect.value))
                .as_deref()
                != Some("Allow")
                || ["Condition", "NotAction", "NotPrincipal"]
                    .iter()
                    .any(|name| field(name).is_some())
            {
                continue;
            }
            let (Some(action), Some(principal)) = (field("Action"), field("Principal")) else {
                continue;
            };
            let (Some(actions), Some(principal_wildcard)) = (
                literal_hcl_values(source, action.value),
                literal_hcl_principal(source, principal.value),
            ) else {
                continue;
            };
            if actions.contains(is_sqs_wildcard_action) {
                findings.push(sqs_finding(
                    path,
                    resource,
                    action.site,
                    &AWS_SQS_WILDCARD_ACTION,
                ));
            }
            if principal_wildcard && actions.contains(is_sqs_action) {
                findings.push(sqs_finding(
                    path,
                    resource,
                    principal.site,
                    &AWS_SQS_WILDCARD_PRINCIPAL,
                ));
            }
        }
    } else if let Some(text) = source.static_document_text(policy.value) {
        let Ok(document) = serde_json::from_str::<LiteralPolicy<SqsStatement>>(&text) else {
            return;
        };
        let mut action = false;
        let mut principal = false;
        for entry in document.statement.into_vec() {
            let SqsStatement::Valid(entry) = entry else {
                continue;
            };
            if entry.effect.as_deref() != Some("Allow")
                || entry.condition
                || entry.not_action
                || entry.not_principal
            {
                continue;
            }
            let (Some(actions), Some(principals)) = (entry.action, entry.principal) else {
                continue;
            };
            let Some(principal_wildcard) = principals.wildcard() else {
                continue;
            };
            if !actions.valid_literals() {
                continue;
            }
            action |= actions.contains(is_sqs_wildcard_action);
            principal |= principal_wildcard && actions.contains(is_sqs_action);
        }
        for (hit, rule) in [
            (action, &AWS_SQS_WILDCARD_ACTION),
            (principal, &AWS_SQS_WILDCARD_PRINCIPAL),
        ] {
            if hit {
                findings.push(sqs_finding(path, resource, policy.site, rule));
            }
        }
    }
}

fn literal_hcl_values(source: &Source<'_>, node: Node<'_>) -> Option<Values> {
    let values = if let Some(value) = source.string(node) {
        Values::One(value)
    } else {
        Values::Many(
            source
                .sequence(node)?
                .into_iter()
                .map(|item| source.string(item))
                .collect::<Option<_>>()?,
        )
    };
    values.valid_literals().then_some(values)
}

fn literal_hcl_principal(source: &Source<'_>, node: Node<'_>) -> Option<bool> {
    if let Some(value) = source.string(node) {
        return (!value.is_empty()).then_some(value == "*");
    }
    let fields = source.map_fields(node);
    if fields.is_empty() || !has_direct_unique_fields(source, &fields) {
        return None;
    }
    let mut wildcard = false;
    for field in fields {
        let name = source.key_name(field.key)?;
        if !matches!(
            name.as_str(),
            "AWS" | "Service" | "Federated" | "CanonicalUser"
        ) {
            return None;
        }
        let values = literal_hcl_values(source, field.value)?;
        wildcard |= name == "AWS" && values.contains_wildcard();
    }
    Some(wildcard)
}

fn has_direct_unique_fields(source: &Source<'_>, fields: &[Field<'_>]) -> bool {
    let mut keys = HashSet::new();
    fields.iter().all(|field| {
        source
            .key_name(field.key)
            .is_some_and(|key| keys.insert(key))
    })
}

fn is_sqs_wildcard_action(action: &str) -> bool {
    action == "*" || action.eq_ignore_ascii_case("sqs:*")
}

fn is_sqs_action(action: &str) -> bool {
    action == "*"
        || action.split_once(':').is_some_and(|(service, operation)| {
            service.eq_ignore_ascii_case("sqs") && !operation.is_empty()
        })
}

fn sqs_finding(path: &str, resource: &Resource<'_>, site: Node<'_>, rule: &Rule) -> AgentFinding {
    let (snippet, message) = if rule.id == AWS_SQS_WILDCARD_ACTION.id {
        (
            "SQS statement action",
            "List the SQS actions required by this queue policy.",
        )
    } else {
        (
            "SQS statement principal",
            "Name the AWS accounts, roles, or services that need this queue access.",
        )
    };
    resource_finding(rule, path, resource, site, snippet, message)
}

#[derive(Clone, Copy)]
enum Shape {
    Data,
    Json,
}

fn statement<'tree>(
    source: &Source<'_>,
    fields: &[Field<'tree>],
    site: Node<'tree>,
    shape: Shape,
) -> Option<Statement<'tree>> {
    let (effect, action, not_action, resources, not_resources) = match shape {
        Shape::Data => (
            "effect",
            "actions",
            "not_actions",
            "resources",
            "not_resources",
        ),
        Shape::Json => ("Effect", "Action", "NotAction", "Resource", "NotResource"),
    };
    let field = |name| unique_field(source, fields, name);
    let has_field = |name| {
        fields
            .iter()
            .any(|field| source.key_name(field.key).as_deref() == Some(name))
    };
    let effect_field = field(effect);
    let allowed = match effect_field {
        Some(value) => {
            source.string(value.value).as_deref() == Some("Allow")
                || (matches!(shape, Shape::Data) && source.is_null(value.value))
        }
        None => matches!(shape, Shape::Data) && !has_field(effect),
    };
    if !allowed || has_field(not_action) {
        return None;
    }
    let action = field(action).filter(|value| wildcard(source, value.value))?;
    let resource = field(resources).filter(|value| !source.is_null(value.value));
    let not_resource = field(not_resources).filter(|value| !source.is_null(value.value));
    if !(resource.is_some() ^ not_resource.is_some())
        || (has_field(resources) && has_field(not_resources))
        || not_resource.is_some_and(|value| wildcard(source, value.value))
    {
        return None;
    }
    let (site, condition) = match shape {
        Shape::Data => (
            site.parent()
                .filter(|parent| parent.kind() == "block")
                .unwrap_or(site),
            source.blocks(site, "condition").into_iter().next(),
        ),
        Shape::Json => (site, field("Condition").map(|value| value.site)),
    };
    Some(Statement {
        site,
        action: action.site,
        effect: effect_field.map(|value| value.site),
        all_resources: resource
            .filter(|value| wildcard(source, value.value))
            .map(|value| value.site),
        condition,
    })
}

fn unique_field<'tree>(
    source: &Source<'_>,
    fields: &[Field<'tree>],
    name: &str,
) -> Option<Field<'tree>> {
    let mut matches = fields
        .iter()
        .copied()
        .filter(|field| source.key_name(field.key).as_deref() == Some(name));
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn wildcard(source: &Source<'_>, value: Node<'_>) -> bool {
    contains_literal(source, value, |value| value == "*")
}

fn contains_literal(
    source: &Source<'_>,
    value: Node<'_>,
    predicate: impl Fn(&str) -> bool,
) -> bool {
    source.string(value).as_deref().is_some_and(&predicate)
        || source.sequence(value).is_some_and(|values| {
            values
                .iter()
                .any(|node| source.string(*node).as_deref().is_some_and(&predicate))
        })
}

struct Statement<'tree> {
    site: Node<'tree>,
    action: Node<'tree>,
    effect: Option<Node<'tree>>,
    all_resources: Option<Node<'tree>>,
    condition: Option<Node<'tree>>,
}

impl Statement<'_> {
    fn finding(&self, path: &str, resource: &Resource<'_>) -> AgentFinding {
        let (rule, message) = if self.all_resources.is_some() {
            (&AWS_IAM_UNRESTRICTED_ALLOW, "This statement uses wildcards for both actions and resources. Select the required actions and resources. Conditions and other policies can constrain effective permissions.")
        } else {
            (&AWS_IAM_WILDCARD_ACTION, "This statement uses a wildcard for actions within its resource scope. List the actions that the identity needs.")
        };
        let mut finding = resource_finding(
            rule,
            path,
            resource,
            self.action,
            "IAM statement Action = *",
            message,
        );
        let related = finding.related_locations.get_or_insert_default();
        for (site, label) in [
            (Some(self.site), "IAM statement"),
            (self.effect, "Allow effect"),
            (self.all_resources, "Wildcard resources"),
            (self.condition, "Statement condition"),
        ] {
            if let Some(site) = site.filter(|site| *site != self.action) {
                related.push(location(path, site, label));
            }
        }
        finding
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LiteralPolicy<T> {
    statement: Statements<T>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Statements<T> {
    Many(Vec<T>),
    One(T),
}

impl<T> Statements<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(statement) => vec![statement],
            Self::Many(statements) => statements,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LiteralStatement {
    effect: Option<String>,
    action: Option<Values>,
    not_action: Option<Values>,
    resource: Option<Values>,
    not_resource: Option<Values>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SqsStatement {
    Valid(LiteralSqsStatement),
    Invalid(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LiteralSqsStatement {
    effect: Option<String>,
    action: Option<Values>,
    principal: Option<LiteralPrincipal>,
    #[serde(default, deserialize_with = "present")]
    condition: bool,
    #[serde(default, deserialize_with = "present")]
    not_action: bool,
    #[serde(default, deserialize_with = "present")]
    not_principal: bool,
}

fn present<'de, D: serde::Deserializer<'de>>(value: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(value)?;
    Ok(true)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LiteralPrincipal {
    Named(String),
    Scoped(PrincipalMembers),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalMembers {
    #[serde(rename = "AWS", default, deserialize_with = "literal_members")]
    aws: Option<Values>,
    #[serde(rename = "Service", default, deserialize_with = "literal_members")]
    service: Option<Values>,
    #[serde(rename = "Federated", default, deserialize_with = "literal_members")]
    federated: Option<Values>,
    #[serde(
        rename = "CanonicalUser",
        default,
        deserialize_with = "literal_members"
    )]
    canonical_user: Option<Values>,
}

fn literal_members<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<Values>, D::Error> {
    Values::deserialize(value).map(Some)
}

impl LiteralPrincipal {
    fn wildcard(&self) -> Option<bool> {
        match self {
            Self::Named(value) => (!value.is_empty()).then_some(value == "*"),
            Self::Scoped(members) => {
                let mut values = [
                    &members.aws,
                    &members.service,
                    &members.federated,
                    &members.canonical_user,
                ]
                .into_iter()
                .filter_map(Option::as_ref)
                .peekable();
                if values.peek().is_none() || !values.all(Values::valid_literals) {
                    return None;
                }
                Some(members.aws.as_ref().is_some_and(Values::contains_wildcard))
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Values {
    One(String),
    Many(Vec<String>),
}

impl Values {
    fn valid_literals(&self) -> bool {
        match self {
            Self::One(value) => !value.is_empty(),
            Self::Many(values) => {
                !values.is_empty() && values.iter().all(|value| !value.is_empty())
            }
        }
    }
    fn contains_wildcard(&self) -> bool {
        self.contains(|value| value == "*")
    }

    fn contains(&self, predicate: impl Fn(&str) -> bool) -> bool {
        match self {
            Self::One(value) => predicate(value),
            Self::Many(values) => values.iter().any(|value| predicate(value)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::{run, Review};

    fn review(path: &str, source: &str) -> Review {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(path), source).unwrap();
        run(dir.path(), &[path.into()], |_| true).unwrap()
    }

    fn ids(report: &Review) -> Vec<&str> {
        assert!(report.coverage.is_empty(), "{:?}", report.coverage);
        report
            .findings
            .iter()
            .map(|item| item.source.rule_id.as_deref().unwrap())
            .collect()
    }

    #[test]
    fn checks_identity_center_permissions_through_iam_policy_normalization() {
        let result = review(
            "sso.tf",
            r#"resource "aws_ssoadmin_permission_set_inline_policy" "broad" {
  inline_policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
resource "aws_ssoadmin_permission_set_inline_policy" "scoped" {
  inline_policy = jsonencode({
    Statement = [
      { Effect = "Deny", Action = "*", Resource = "*" },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "*" },
    ]
  })
}
resource "aws_ssoadmin_permission_set_inline_policy" "external" {
  inline_policy = var.permission_policy
}"#,
        );
        assert_eq!(ids(&result), [AWS_IAM_UNRESTRICTED_ALLOW.id]);
        assert_eq!(result.findings[0].location.range.start_line, 3);
    }

    #[test]
    fn matches_wildcards_in_one_allow_statement() {
        let report = review(
            "iam.tf",
            r#"resource "aws_iam_policy" "fixture" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Deny", Action = "*", Resource = "*" },
      { Effect = "Allow", Action = "s3:*", Resource = "*" },
      { Effect = "Allow", Action = ["*", "s3:GetObject"], Resource = var.selected },
      { Effect = "Allow",
        Action = "*",
        Resource = ["*"],
        Condition = var.guard
      },
      { Effect = var.effect, Action = "*", Resource = "*" },
      { Action = "*", Resource = "*" },
      { Effect = "Allow", NotAction = "*", Resource = "*" },
      { Effect = "Allow", Action = "*", NotResource = "*" },
    ]
  })
}
resource "aws_iam_role" "fixture" {
  assume_role_policy = jsonencode({Statement = {Effect = "Allow", Action = "*", Resource = "*"}})
  inline_policy {
    policy = jsonencode({Statement = {Effect = "Allow", Action = "*", Resource = var.scope}})
  }
}
"#,
        );
        assert_eq!(
            ids(&report),
            [
                AWS_IAM_WILDCARD_ACTION.id,
                AWS_IAM_UNRESTRICTED_ALLOW.id,
                AWS_IAM_WILDCARD_ACTION.id,
            ]
        );
        let evidence = report.findings[1].related_locations.as_ref().unwrap();
        assert!(evidence
            .iter()
            .any(|item| item.range.start_line == 10 && item.snippet == "Wildcard resources"));
        assert!(evidence
            .iter()
            .any(|item| item.range.start_line == 11 && item.snippet == "Statement condition"));
    }

    #[test]
    fn reads_provider_default_effect_and_literal_heredocs() {
        let report = review(
            "iam.tf",
            r#"data "aws_iam_policy_document" "generated" {
  statement {
    actions = ["*"]
    resources = ["*"]
  }
  statement {
    actions = ["*"]
    resources = ["*"]
    effect = "Deny"
  }
  statement {
    actions = ["ec2:Describe*"]
    resources = ["*"]
  }
}
resource "aws_iam_group_policy" "literal" {
  policy = <<-POLICY
    {"Statement":[
      {"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::fixture/*"},
      {"Effect":"Deny","Action":["*"],"Resource":"*"}
    ]}
  POLICY
}
"#,
        );
        assert_eq!(
            ids(&report),
            [AWS_IAM_WILDCARD_ACTION.id, AWS_IAM_UNRESTRICTED_ALLOW.id]
        );
    }

    #[test]
    fn inspects_literal_terraform_json_in_both_policy_forms() {
        let source = serde_json::json!({
            "resource": {
                "aws_iam_policy": {
                    "all": {"policy": r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#},
                    "invalid": {"policy": r#"{"Statement":{"Action":"*","Resource":"*"}}"#}
                }
            },
            "data": {
                "aws_iam_policy_document": {
                    "scoped": {"statement": [{"actions":["*"],"resources":["arn:aws:s3:::fixture/*"]}]}
                }
            }
        });
        let report = review("iam.tf.json", &source.to_string());
        assert_eq!(
            ids(&report),
            [AWS_IAM_UNRESTRICTED_ALLOW.id, AWS_IAM_WILDCARD_ACTION.id]
        );
    }

    #[test]
    fn checks_only_unconditional_sqs_queue_policy_grants() {
        let report = review(
            "queues.tf",
            r#"resource "aws_sqs_queue_policy" "inline" {
  queue_url = aws_sqs_queue.jobs.id
  policy = jsonencode({Statement = [
    {Effect = "Allow", Action = ["sqs:SendMessage", "SQS:*"], Principal = {Service = "sns.amazonaws.com"}},
    {Effect = "Allow", Action = "sqs:ReceiveMessage", Principal = {AWS = ["111122223333", "*"]}},
    {Effect = "Allow", Action = "*", Principal = "*", Condition = var.restrictions},
    {Effect = "Allow", Action = "sqs:SendMessage", Principal = {AWS = "111122223333"}},
    {Effect = "Deny", Action = "*", Principal = "*"},
    {Effect = "Allow", Action = "*", Principal = "*", NotPrincipal = {AWS = "111122223333"}},
    {Effect = "Allow", Action = "sqs:Get*", Principal = {Service = "sns.amazonaws.com"}},
    {Effect = "Allow", Action = "sns:Publish", Principal = "*"},
    {Effect = "Allow", Action = "*", Principal = []},
    {Effect = "Allow", Action = null, Principal = "*"},
    {Effect = "Allow", Action = [42, "*"], Principal = "*"},
  ]})
}
resource "aws_sqs_queue" "literal" {
  policy = <<-POLICY
    {"Statement":[
      {"Effect":"Allow","Action":"*","Principal":[]},
      {"Effect":"Allow","Action":[42,"*"],"Principal":"*"},
      {"Effect":"Allow","Action":"sqs:SendMessage","Principal":{"AWS":"*","Service":null}},
      {"Effect":"Allow","Action":"sns:Publish","Principal":"*"},
      {"Effect":"Allow","Action":["*"],"Principal":"*"},
      {"Effect":"Allow","Action":"*","Principal":"*","Condition":null}
    ]}
  POLICY
}
resource "aws_sqs_queue_policy" "restricted" {
  policy = <<-POLICY
    {"Statement":{"Effect":"Allow","Action":"sqs:*","Principal":{"AWS":"*"},
      "Condition":{"StringEquals":{"aws:SourceAccount":"111122223333"}}}}
  POLICY
}
resource "aws_sqs_queue_policy" "ambiguous" {
  policy = jsonencode({Statement = {Effect = "Allow", Action = "*", Principal = "*", (var.key) = var.value}})
}
"#,
        );
        assert!(report.coverage.is_empty(), "{:?}", report.coverage);
        let anchors: Vec<_> = report
            .findings
            .iter()
            .map(|hit| {
                (
                    hit.source.rule_id.as_deref().unwrap(),
                    hit.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            anchors,
            [
                (AWS_SQS_WILDCARD_ACTION.id, 4),
                (AWS_SQS_WILDCARD_PRINCIPAL.id, 5),
                (AWS_SQS_WILDCARD_ACTION.id, 18),
                (AWS_SQS_WILDCARD_PRINCIPAL.id, 18),
            ]
        );
    }
}
