use tree_sitter::Node;

use super::syntax::{Field, Resource, Source};
use super::{location, range, resource_finding, Review, Rule, TOOL};

pub(in crate::analyzers) const AWS_PROVIDER_LITERAL_SECRET: Rule = Rule {
    id: "terraform-aws-provider-literal-secret-key",
    category: "security",
    subcategory: "secrets.hardcoded",
    tool: TOOL,
    title: "Terraform AWS provider contains a literal secret key",
    reference: "https://registry.terraform.io/providers/hashicorp/aws/latest/docs#authentication-and-configuration",
    enabled_by: "Terraform AWS provider configurations",
};

pub(in crate::analyzers) const AWS_LAMBDA_LITERAL_SECRET: Rule = Rule {
    id: "terraform-aws-lambda-literal-secret-key",
    title: "Terraform Lambda configuration contains an AWS secret key literal",
    reference: "https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html",
    enabled_by: "Terraform AWS Lambda environment configurations",
    ..AWS_PROVIDER_LITERAL_SECRET
};

pub(super) fn providers(
    path: &str,
    source: &Source<'_>,
    root: Node<'_>,
    security: bool,
    review: &mut Review,
) {
    for body in source.provider_bodies(root, "aws") {
        for field in source.fields(body) {
            if source
                .key_name(field.key)
                .as_deref()
                .is_some_and(|name| matches!(name, "access_key" | "secret_key" | "token"))
                && !source.is_null(field.value)
            {
                review.sensitive.add(path, range(field.site));
            }
        }
        if !security {
            continue;
        }
        let Some(secret) = source.field(body, "secret_key").filter(|field| {
            source
                .string(field.value)
                .is_some_and(|value| !placeholder(&value))
        }) else {
            continue;
        };
        review.findings.push(AWS_PROVIDER_LITERAL_SECRET.finding(
            path, range(secret.site), "AWS provider secret_key",
            "Remove the literal secret key from the provider configuration. Use workload identity or the AWS credential chain. If the key was valid, rotate it and review its use.".into(),
        ));
    }
}

pub(super) fn lambda(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    security: bool,
    review: &mut Review,
) {
    for environment in source.blocks(resource.body, "environment") {
        let Some(variables) = source.field(environment, "variables") else {
            continue;
        };
        let fields = source.map_fields(variables.value);
        for field in &fields {
            if source.key_name(field.key).as_deref().is_some_and(|key| {
                matches!(
                    key,
                    "AWS_ACCESS_KEY_ID"
                        | "AWS_ACCESS_KEY"
                        | "AWS_SECRET_ACCESS_KEY"
                        | "AWS_SESSION_TOKEN"
                )
            }) && !source.is_null(field.value)
            {
                review.sensitive.add(path, range(field.site));
            }
        }
        if !security {
            continue;
        }
        let secret = unique_key(source, &fields, "AWS_SECRET_ACCESS_KEY").filter(|field| {
            source
                .string(field.value)
                .is_some_and(|value| aws_secret_shape(&value))
        });
        let Some(secret) = secret else {
            continue;
        };
        let mut finding = resource_finding(
            &AWS_LAMBDA_LITERAL_SECRET, path, resource, secret.site, "AWS_SECRET_ACCESS_KEY",
            "Remove the literal key from the Lambda environment. Use the function's execution role for AWS access. If the key was valid, rotate it and review its use.",
        );
        if let Some(access_id) = unique_key(source, &fields, "AWS_ACCESS_KEY_ID").filter(|field| {
            source
                .string(field.value)
                .is_some_and(|value| aws_access_id_shape(&value))
        }) {
            finding
                .related_locations
                .get_or_insert_default()
                .push(location(
                    path,
                    access_id.site,
                    "Related AWS access key identifier",
                ));
        }
        review.findings.push(finding);
    }
}

fn unique_key<'t>(source: &Source<'_>, fields: &[Field<'t>], key: &str) -> Option<Field<'t>> {
    let mut matches = fields
        .iter()
        .copied()
        .filter(|field| source.key_name(field.key).as_deref() == Some(key));
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn placeholder(value: &str) -> bool {
    let value = value.trim();
    value.is_empty()
        || [
            "example",
            "changeme",
            "replace-me",
            "dummy",
            "YOUR_SECRET_ACCESS_KEY",
        ]
        .iter()
        .any(|known| value.eq_ignore_ascii_case(known))
        || (value.starts_with('<') && value.ends_with('>'))
}

fn aws_secret_shape(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'+' | b'='))
}

fn aws_access_id_shape(value: &str) -> bool {
    value.len() == 20
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_redacts_only_bound_literal_credential_settings() {
        let dir = tempfile::tempdir().unwrap();
        let provider_secret = "synthetic-provider-fixture";
        let lambda_secret = "Zk2/a".repeat(8);
        let id = "AB12".repeat(5);
        let source = format!(
            r#"provider "aws" {{
  alias = "literal"
  secret_key = "{provider_secret}"
}}
provider "aws" {{
  alias = "dynamic"
  secret_key = var.key
}}
provider "aws" {{
  alias = "placeholder"
  secret_key = "replace-me"
}}
provider "example" {{
  secret_key = "unrelated"
}}
resource "aws_lambda_function" "pair" {{
  environment {{
    variables = {{
      AWS_ACCESS_KEY_ID = "{id}"
      AWS_SECRET_ACCESS_KEY = "{lambda_secret}"
    }}
  }}
}}
resource "aws_lambda_function" "id_only" {{
  environment {{
    variables = {{
      AWS_ACCESS_KEY_ID = "{id}"
      AWS_SECRET_ACCESS_KEY = var.key
    }}
  }}
}}
"#
        );
        let json_secret = "synthetic-json-provider-fixture";
        let json = serde_json::json!({"provider":{"aws":[
            {"alias":"literal","secret_key":json_secret},
            {"alias":"id_only","access_key":id}
        ]}});
        std::fs::write(dir.path().join("aws.tf"), source).unwrap();
        std::fs::write(dir.path().join("provider.tf.json"), json.to_string()).unwrap();
        let paths = ["aws.tf".into(), "provider.tf.json".into()];
        let review = super::super::run(dir.path(), &paths, |_| true).unwrap();
        assert!(review.coverage.is_empty());
        let findings = review
            .findings
            .iter()
            .filter_map(|item| item.source.rule_id.as_deref());
        let findings: Vec<_> = findings
            .filter(|id| {
                [AWS_PROVIDER_LITERAL_SECRET.id, AWS_LAMBDA_LITERAL_SECRET.id].contains(id)
            })
            .collect();
        assert_eq!(
            findings,
            [
                AWS_PROVIDER_LITERAL_SECRET.id,
                AWS_LAMBDA_LITERAL_SECRET.id,
                AWS_PROVIDER_LITERAL_SECRET.id,
            ]
        );

        let mut report = review.findings.clone();
        let mut overlapping = report[0].clone();
        overlapping.location.snippet = provider_secret.into();
        overlapping.related_locations = Some(vec![overlapping.location.clone()]);
        report.push(overlapping);
        review.redact_excerpts(&mut report);
        let serialized = serde_json::to_string(&report).unwrap();
        for literal in [
            provider_secret,
            lambda_secret.as_str(),
            id.as_str(),
            json_secret,
        ] {
            assert!(!serialized.contains(literal));
        }
    }
}
