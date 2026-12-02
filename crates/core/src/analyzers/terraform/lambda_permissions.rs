use std::path::Path;

use autoreview_schema::{AgentFinding, Location};
use semver::Version;
use tree_sitter::Node;

use super::syntax::{Format, Resource, Source};
use super::{location, resource_finding, TOOL};
use crate::analyzers::artifact_policy::Rule;

pub(in crate::analyzers) const LAMBDA_SERVICE_INVOKE_SOURCE_UNRESTRICTED: Rule = Rule {
    id: "terraform-aws-lambda-service-invoke-source-unrestricted",
    category: "security",
    subcategory: "deployment.lambda",
    tool: TOOL,
    title: "Lambda service invocation permission omits a source restriction",
    reference: "https://docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html",
    enabled_by: "Terraform AWS Lambda permission resources",
};

pub(in crate::analyzers) const LAMBDA_LOGS_SOURCE_MISSING_STREAM_WILDCARD: Rule = Rule {
    id: "terraform-aws-lambda-logs-source-missing-stream-wildcard",
    category: "correctness",
    title: "Lambda permission for CloudWatch Logs omits the log-group ARN suffix",
    reference: "https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/SubscriptionFilters.html",
    ..LAMBDA_SERVICE_INVOKE_SOURCE_UNRESTRICTED
};

pub(super) struct LockedAwsProvider {
    major: u64,
    evidence: Location,
}

pub(super) fn locked_aws_provider(root: &Path, module: &Path) -> Option<LockedAwsProvider> {
    let relative = module.join(".terraform.lock.hcl");
    let text = crate::analyzers::artifact_policy::read_snapshot_file(root, &relative)?;
    let format = Format::Hcl;
    let tree = format.parser().ok()?.parse(&text, None)?;
    let source = Source {
        format,
        text: &text,
    };
    let root = tree.root_node();
    if !source.valid_document(root) {
        return None;
    }
    let body = source.labeled_hcl_block(root, "provider", "registry.terraform.io/hashicorp/aws")?;
    let attribute = source.field(body, "version")?;
    let version = Version::parse(&source.string(attribute.value)?).ok()?;
    if !version.pre.is_empty() {
        return None;
    }
    let path = relative.to_str()?.replace(char::from(92), "/");
    Some(LockedAwsProvider {
        major: version.major,
        evidence: location(&path, attribute.site, &format!("AWS provider {version}")),
    })
}

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    security: bool,
    correctness: bool,
    aws_provider: Option<&LockedAwsProvider>,
    findings: &mut Vec<AgentFinding>,
) {
    let body = resource.body;
    let Some(action) = source
        .field(body, "action")
        .filter(|field| source.string(field.value).as_deref() == Some("lambda:InvokeFunction"))
    else {
        return;
    };
    let Some(principal) = source.field(body, "principal") else {
        return;
    };
    let Some(service) = source.string(principal.value) else {
        return;
    };
    if source
        .field(body, "function_name")
        .is_none_or(|field| source.is_null(field.value))
    {
        return;
    }

    let logs = logs_principal(&service);
    if security
        && (logs
            || matches!(
                service.as_str(),
                "sns.amazonaws.com"
                    | "events.amazonaws.com"
                    | "apigateway.amazonaws.com"
                    | "s3.amazonaws.com"
                    | "ses.amazonaws.com"
            ))
        && [
            "source_arn",
            "source_account",
            "principal_org_id",
            "function_url_auth_type",
            "invoked_via_function_url",
            "event_source_token",
        ]
        .into_iter()
        .all(|key| absent_or_null(source, body, key))
    {
        let mut finding = resource_finding(
            &LAMBDA_SERVICE_INVOKE_SOURCE_UNRESTRICTED,
            path, resource, principal.site, &service,
            "Restrict the service invocation permission to the intended source ARN or source account. Without a source restriction, resources in another account may be able to invoke the function.",
        );
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, action.site, "lambda:InvokeFunction"));
        findings.push(finding);
    }

    let logs_arn = source.field(body, "source_arn").and_then(|field| {
        if !correctness
            || !logs
            || !absent_or_null(source, body, "function_url_auth_type")
            || !absent_or_null(source, body, "invoked_via_function_url")
        {
            return None;
        }
        if let Some(literal) = source.string(field.value) {
            return bare_log_group_arn(&literal, &service).then_some((field, None));
        }
        let provider = aws_provider?;
        bare_log_group_reference(&source.reference_text(field.value)?, provider.major)
            .then_some((field, Some(&provider.evidence)))
    });
    if let Some((arn, provider)) = logs_arn {
        let mut finding = resource_finding(
            &LAMBDA_LOGS_SOURCE_MISSING_STREAM_WILDCARD,
            path, resource, arn.site, "source_arn names a log group without :*",
            "Append :* to the log-group ARN for the CloudWatch Logs subscription permission. This keeps it scoped to the log group while matching its log streams.",
        );
        let related = finding.related_locations.get_or_insert_default();
        related.push(location(path, action.site, "lambda:InvokeFunction"));
        related.push(location(
            path,
            principal.site,
            "CloudWatch Logs service principal",
        ));
        related.extend(provider.cloned());
        findings.push(finding);
    }
}

fn absent_or_null(source: &Source<'_>, body: Node<'_>, key: &str) -> bool {
    match source.field(body, key) {
        Some(field) => source.is_null(field.value),
        None => !source.has_field(body, key),
    }
}

pub(super) fn logs_principal(service: &str) -> bool {
    if service == "logs.amazonaws.com" {
        return true;
    }
    service
        .strip_prefix("logs.")
        .and_then(|name| {
            name.strip_suffix(".amazonaws.com")
                .or_else(|| name.strip_suffix(".amazonaws.com.cn"))
        })
        .is_some_and(is_region)
}

fn is_region(region: &str) -> bool {
    let Some((name, index)) = region.rsplit_once('-') else {
        return false;
    };
    name.contains('-')
        && name
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase()))
        && !index.is_empty()
        && index.bytes().all(|byte| byte.is_ascii_digit())
}

fn bare_log_group_arn(arn: &str, service: &str) -> bool {
    let parts: Vec<_> = arn.split(':').collect();
    let ["arn", partition, "logs", region, account, "log-group", group] = parts.as_slice() else {
        return false;
    };
    let matches_partition = match *partition {
        "aws-cn" => {
            region.starts_with("cn-") && service == format!("logs.{region}.amazonaws.com.cn")
        }
        "aws-us-gov" => {
            region.starts_with("us-gov-")
                && (service == "logs.amazonaws.com"
                    || service == format!("logs.{region}.amazonaws.com"))
        }
        "aws" => {
            !region.starts_with("cn-")
                && !region.starts_with("us-gov-")
                && (service == "logs.amazonaws.com"
                    || service == format!("logs.{region}.amazonaws.com"))
        }
        _ => false,
    };
    matches_partition
        && is_region(region)
        && account.len() == 12
        && account.bytes().all(|byte| byte.is_ascii_digit())
        && !group.is_empty()
        && group.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/' | b'#')
        })
}

fn bare_log_group_reference(raw: &str, provider_major: u64) -> bool {
    let decoded = serde_json::from_str::<String>(raw).ok();
    let reference = decoded.as_deref().unwrap_or(raw);
    let traversal = reference
        .strip_prefix(concat!("$", "{"))
        .and_then(|inner| inner.strip_suffix('}'))
        .unwrap_or(reference);
    let parts: Vec<_> = traversal.trim().split('.').map(str::trim).collect();
    let name = match parts.as_slice() {
        ["aws_cloudwatch_log_group", name, "arn"] if provider_major >= 3 => name,
        ["data", "aws_cloudwatch_log_group", name, "arn"] if provider_major >= 5 => name,
        _ => return false,
    };
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn lambda_permissions_track_service_scope_and_cloudwatch_log_group_arns() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "aws_lambda_permission" "missing_source" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "sns.amazonaws.com" # unrestricted
}
resource "aws_lambda_permission" "source_account" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "s3.amazonaws.com"
  source_account = "123456789012"
}
resource "aws_lambda_permission" "dynamic_source" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "events.amazonaws.com"
  source_arn = var.event_arn
}
resource "aws_lambda_permission" "non_service" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "arn:aws:iam::123456789012:role/topic"
}
resource "aws_lambda_permission" "logs_literal" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "logs.us-west-2.amazonaws.com"
  source_arn = "arn:aws:logs:us-west-2:123456789012:log-group:/app/worker" # suffix
}
resource "aws_lambda_permission" "logs_bare_resource" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "logs.amazonaws.com"
  source_arn = aws_cloudwatch_log_group.app.arn # suffix
}
resource "aws_lambda_permission" "logs_bare_data" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "logs.amazonaws.com"
  source_arn = "${data.aws_cloudwatch_log_group.app.arn}" # suffix
}
resource "aws_lambda_permission" "logs_suffixed" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "logs.amazonaws.com"
  source_arn = "${aws_cloudwatch_log_group.app.arn}:*"
}
resource "aws_lambda_permission" "logs_specific_stream" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "logs.amazonaws.com"
  source_arn = "arn:aws:logs:us-west-2:123456789012:log-group:/app/worker:log-stream:stage"
}
resource "aws_lambda_permission" "logs_wrong_region" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "logs.eu-west-1.amazonaws.com"
  source_arn = "arn:aws:logs:us-west-2:123456789012:log-group:/app/worker"
}
resource "aws_lambda_permission" "logs_unknown_group" {
  action = "lambda:InvokeFunction"
  function_name = "fn"
  principal = "logs.amazonaws.com"
  source_arn = "arn:aws:logs:us-west-2:123456789012:log-group:${var.name}"
}
"#;
        let json = r#"{
  "resource": {"aws_lambda_permission": {"logs_group": {
    "action": "lambda:InvokeFunction",
    "function_name": "fn",
    "principal": "logs.amazonaws.com",
    "source_arn": "${aws_cloudwatch_log_group.app.arn}"
  }, "unrestricted": {
    "action": "lambda:InvokeFunction",
    "function_name": "fn",
    "principal": "apigateway.amazonaws.com",
    "source_arn": null,
    "source_account": null
  }}}
}"#;
        std::fs::write(directory.path().join("permissions.tf"), hcl).unwrap();
        std::fs::write(directory.path().join("permissions.tf.json"), json).unwrap();
        let lock = directory.path().join(".terraform.lock.hcl");
        let write_lock = |version: &str| {
            std::fs::write(
                &lock,
                format!("provider \"registry.terraform.io/hashicorp/aws\" {{\n  version = \"{version}\"\n}}\n"),
            ).unwrap();
        };
        write_lock("6.41.0");
        let report = run(
            directory.path(),
            &["permissions.tf".into(), "permissions.tf.json".into()],
            |_| true,
        )
        .unwrap();
        let mut actual: Vec<_> = report
            .findings
            .iter()
            .filter_map(|finding| {
                let rule = finding.source.rule_id.as_deref()?;
                [
                    LAMBDA_SERVICE_INVOKE_SOURCE_UNRESTRICTED.id,
                    LAMBDA_LOGS_SOURCE_MISSING_STREAM_WILDCARD.id,
                ]
                .contains(&rule)
                .then_some((
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    rule,
                ))
            })
            .collect();
        actual.sort_unstable();
        let mut expected: Vec<_> = hcl
            .lines()
            .enumerate()
            .filter_map(|(offset, line)| {
                let id = if line.ends_with("# unrestricted") {
                    LAMBDA_SERVICE_INVOKE_SOURCE_UNRESTRICTED.id
                } else if line.ends_with("# suffix") {
                    LAMBDA_LOGS_SOURCE_MISSING_STREAM_WILDCARD.id
                } else {
                    return None;
                };
                Some(("permissions.tf", offset as u32 + 1, id))
            })
            .collect();
        expected.extend([
            (
                "permissions.tf.json",
                6,
                LAMBDA_LOGS_SOURCE_MISSING_STREAM_WILDCARD.id,
            ),
            (
                "permissions.tf.json",
                10,
                LAMBDA_SERVICE_INVOKE_SOURCE_UNRESTRICTED.id,
            ),
        ]);
        expected.sort_unstable();
        assert_eq!(actual, expected);
        let version_bound =
            report
                .findings
                .iter()
                .filter(|finding| {
                    finding.related_locations.iter().flatten().any(|site| {
                        site.path == ".terraform.lock.hcl" && site.range.start_line == 2
                    })
                })
                .count();
        assert_eq!(version_bound, 3);
        write_lock("2.70.0");
        let old_provider = run(
            directory.path(),
            &["permissions.tf".into(), "permissions.tf.json".into()],
            |_| true,
        )
        .unwrap();
        let old_log_hits = old_provider
            .findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref()
                    == Some(LAMBDA_LOGS_SOURCE_MISSING_STREAM_WILDCARD.id)
            })
            .count();
        assert_eq!(old_log_hits, 1);
    }
}
