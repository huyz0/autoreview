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
        let fields = source.map_fields(document);
        let Some(value) = unique_field(source, &fields, "Statement") else {
            return;
        };
        let statements = if source.is_object(value.value) {
            vec![value.value]
        } else {
            source.sequence(value.value).unwrap_or_default()
        };
        for entry in statements {
            let fields = source.map_fields(entry);
            if let Some(statement) = statement(source, &fields, entry, Shape::Json) {
                findings.push(statement.finding(path, resource));
            }
        }
    } else if let Some(text) = source.static_document_text(policy.value) {
        let Ok(document) = serde_json::from_str::<LiteralPolicy>(&text) else {
            return;
        };
        let statements = match document.statement {
            Statements::One(statement) => vec![statement],
            Statements::Many(statements) => statements,
        };
        for entry in statements {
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
    source.string(value).as_deref() == Some("*")
        || source.sequence(value).is_some_and(|values| {
            values
                .iter()
                .any(|node| source.string(*node).as_deref() == Some("*"))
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
struct LiteralPolicy {
    statement: Statements,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Statements {
    One(LiteralStatement),
    Many(Vec<LiteralStatement>),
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
enum Values {
    One(String),
    Many(Vec<String>),
}

impl Values {
    fn contains_wildcard(&self) -> bool {
        match self {
            Self::One(value) => value == "*",
            Self::Many(values) => values.iter().any(|value| value == "*"),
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
}
