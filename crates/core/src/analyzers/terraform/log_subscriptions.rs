use std::collections::BTreeMap;

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::lambda_permissions::logs_principal;
use super::module_context::direct_reference;
use super::resource_dependencies::{identifier, Address, Graph};
use super::syntax::{Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

const FILTER: &str = "aws_cloudwatch_log_subscription_filter";
const FUNCTION: &str = "aws_lambda_function";
const GROUP: &str = "aws_cloudwatch_log_group";
const PERMISSION: &str = "aws_lambda_permission";

pub(in crate::analyzers) const LOG_SUBSCRIPTION_PERMISSION_ORDER: Rule = Rule {
    id: "terraform-aws-logs-subscription-missing-permission-dependency",
    category: "correctness",
    subcategory: "deployment.lambda",
    tool: TOOL,
    title: "CloudWatch subscription can be created before its Lambda permission",
    reference: "https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/SubscriptionFilters.html",
    enabled_by: "Terraform-managed CloudWatch Logs subscriptions and Lambda permissions",
};

#[derive(Default)]
pub(super) struct Module {
    graph: Graph,
    endpoints: BTreeMap<Address, Option<ProviderScope>>,
    subscriptions: BTreeMap<Address, Option<Subscription>>,
    permissions: BTreeMap<Address, Option<Permission>>,
    possible_permissions: BTreeMap<Address, Option<PermissionHint>>,
}

#[derive(PartialEq, Eq)]
struct ProviderScope {
    provider: String,
    region: Option<String>,
}

struct Target {
    lambda: Address,
    group: Address,
    scope: ProviderScope,
    selected: bool,
}

struct Subscription {
    target: Target,
    finding: AgentFinding,
}

struct Permission {
    target: Target,
    declaration: Location,
}

struct PermissionHint {
    lambda: Option<Address>,
    group: Option<Address>,
    invokes_from_logs: bool,
}

impl PermissionHint {
    fn may_bind(&self, target: &Target) -> bool {
        self.invokes_from_logs
            && self
                .lambda
                .as_ref()
                .is_none_or(|lambda| lambda == &target.lambda)
            && self
                .group
                .as_ref()
                .is_none_or(|group| group == &target.group)
    }
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        selected: bool,
    ) {
        let Some(label) = source.key_name(resource.name) else {
            return;
        };
        let address = (kind.to_owned(), label);
        self.graph.observe(address.clone(), source, resource.body);
        match kind {
            FILTER => remember(
                &mut self.subscriptions,
                address,
                subscription(path, source, resource, selected),
            ),
            PERMISSION => {
                remember(
                    &mut self.possible_permissions,
                    address.clone(),
                    Some(permission_hint(source, resource.body)),
                );
                remember(
                    &mut self.permissions,
                    address,
                    permission(path, source, resource, selected),
                );
            }
            FUNCTION | GROUP => remember(
                &mut self.endpoints,
                address,
                singleton_scope(source, resource.body),
            ),
            _ => {}
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        self.subscriptions
            .values()
            .flatten()
            .any(|entry| entry.target.selected)
            || self
                .permissions
                .values()
                .flatten()
                .any(|entry| entry.target.selected)
    }

    pub(super) fn findings(self) -> Vec<AgentFinding> {
        let mut results = Vec::new();
        for (address, entry) in self.subscriptions {
            let Some(mut filter) = entry else { continue };
            let target = &filter.target;
            if [&target.lambda, &target.group]
                .into_iter()
                .any(|key| self.endpoints.get(key).and_then(Option::as_ref) != Some(&target.scope))
            {
                continue;
            }
            let matching: Vec<_> = self
                .permissions
                .iter()
                .filter_map(|(key, value)| {
                    let permission = value.as_ref()?;
                    (permission.target.lambda == target.lambda
                        && permission.target.group == target.group
                        && permission.target.scope == target.scope)
                        .then_some((key, permission))
                })
                .collect();
            if matching.is_empty()
                || !target.selected && !matching.iter().any(|(_, p)| p.target.selected)
                || matching
                    .iter()
                    .any(|(key, _)| self.graph.reaches(&address, key) != Some(false))
                || self.possible_permissions.iter().any(|(key, hint)| {
                    hint.as_ref().is_none_or(|hint| hint.may_bind(target))
                        && self.graph.reaches(&address, key) == Some(true)
                })
            {
                continue;
            }
            // A reverse dependency would turn the suggested ordering edge into a cycle.
            let Some((_, permission)) = matching
                .into_iter()
                .find(|(key, _)| self.graph.reaches(key, &address) == Some(false))
            else {
                continue;
            };
            filter
                .finding
                .related_locations
                .get_or_insert_default()
                .push(permission.declaration.clone());
            results.push(filter.finding);
        }
        results
    }
}

fn remember<T>(entries: &mut BTreeMap<Address, Option<T>>, key: Address, value: Option<T>) {
    entries
        .entry(key)
        .and_modify(|old| *old = None)
        .or_insert(value);
}

fn subscription(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    selected: bool,
) -> Option<Subscription> {
    let destination = source.field(resource.body, "destination_arn")?;
    let lambda = target_reference(
        &source.reference_text(destination.value)?,
        FUNCTION,
        &["arn"],
    )?;
    let group = source.field(resource.body, "log_group_name")?;
    let group = target_reference(&source.reference_text(group.value)?, GROUP, &["name"])?;
    let scope = singleton_scope(source, resource.body)?;
    let finding = resource_finding(
        &LOG_SUBSCRIPTION_PERMISSION_ORDER, path, resource, destination.site,
        "CloudWatch Logs Lambda destination",
        "Make the subscription depend on its matching Lambda permission so Terraform creates the permission first.",
    );
    Some(Subscription {
        target: Target {
            lambda,
            group,
            scope,
            selected,
        },
        finding,
    })
}

fn permission(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    selected: bool,
) -> Option<Permission> {
    let body = resource.body;
    let scope = singleton_scope(source, body)?;
    for option in [
        "qualifier",
        "source_account",
        "principal_org_id",
        "function_url_auth_type",
        "invoked_via_function_url",
        "event_source_token",
    ] {
        if source.has_field(body, option)
            && !source
                .field(body, option)
                .is_some_and(|field| source.is_null(field.value))
        {
            return None;
        }
    }
    if source
        .string(source.field(body, "action")?.value)
        .as_deref()
        != Some("lambda:InvokeFunction")
    {
        return None;
    }
    let principal = source.string(source.field(body, "principal")?.value)?;
    let regional_service = scope.region.as_deref().is_some_and(|region| {
        let dns = if region.starts_with("cn-") {
            "amazonaws.com.cn"
        } else {
            "amazonaws.com"
        };
        principal == format!("logs.{region}.{dns}")
    });
    let global_service = principal == "logs.amazonaws.com"
        && scope
            .region
            .as_deref()
            .is_none_or(|region| !region.starts_with("cn-"));
    if !global_service && !regional_service {
        return None;
    }
    let lambda = permission_lambda(source, body)?;
    let arn = source.field(body, "source_arn")?;
    let group = permission_group(source, arn.value)?;
    Some(Permission {
        target: Target {
            lambda,
            group,
            scope,
            selected,
        },
        declaration: location(
            path,
            arn.site,
            "CloudWatch Logs invoke permission for this log group",
        ),
    })
}

fn permission_hint(source: &Source<'_>, body: Node<'_>) -> PermissionHint {
    let literal = |key| {
        source
            .field(body, key)
            .and_then(|field| source.string(field.value))
    };
    PermissionHint {
        lambda: permission_lambda(source, body),
        group: source
            .field(body, "source_arn")
            .and_then(|field| permission_group(source, field.value)),
        invokes_from_logs: literal("action").is_none_or(|value| {
            value.eq_ignore_ascii_case("lambda:InvokeFunction") || value.contains('*')
        }) && literal("principal")
            .is_none_or(|value| logs_principal(&value) || value == "*"),
    }
}

fn permission_lambda(source: &Source<'_>, body: Node<'_>) -> Option<Address> {
    target_reference(
        &source.reference_text(source.field(body, "function_name")?.value)?,
        FUNCTION,
        &["function_name", "arn"],
    )
}

fn permission_group(source: &Source<'_>, arn: Node<'_>) -> Option<Address> {
    let template = source.template_text(arn)?;
    target_reference(
        template
            .strip_prefix(concat!("$", "{"))?
            .strip_suffix("}:*")?,
        GROUP,
        &["arn"],
    )
}

fn target_reference(reference: &str, resource: &str, allowed: &[&str]) -> Option<Address> {
    let (kind, name, field) = direct_reference(reference)?;
    (kind == resource && allowed.contains(&field)).then(|| (kind.to_owned(), name.to_owned()))
}

fn singleton_scope(source: &Source<'_>, body: Node<'_>) -> Option<ProviderScope> {
    if ["count", "for_each"]
        .iter()
        .any(|key| source.has_field(body, key))
    {
        return None;
    }
    let provider = match source.field(body, "provider") {
        Some(field) => {
            let provider = source
                .string(field.value)
                .or_else(|| source.reference_text(field.value))?;
            let provider = provider.trim().to_owned();
            if provider != "aws" && !provider.strip_prefix("aws.").is_some_and(identifier) {
                return None;
            }
            provider
        }
        None if !source.has_field(body, "provider") => "aws".into(),
        _ => return None,
    };
    let region = match source.field(body, "region") {
        Some(field) => Some(source.string(field.value)?),
        None if !source.has_field(body, "region") => None,
        _ => return None,
    };
    Some(ProviderScope { provider, region })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn checks_only_proven_missing_permission_order_across_module_files() {
        let directory = tempfile::tempdir().unwrap();
        let endpoints = r#"resource "aws_cloudwatch_log_group" "selected" {
  name = "/audit/selected"
}
resource "aws_lambda_function" "collector" {
  function_name = "audit-collector"
  package_type = "Image"
  role = aws_iam_role.collector.arn
  image_uri = var.image
}
resource "aws_iam_role" "collector" {
  assume_role_policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}
resource "aws_lambda_permission" "collector" {
  action = "lambda:InvokeFunction"
  function_name = aws_lambda_function.collector.function_name
  principal = "logs.amazonaws.com"
  source_arn = "${aws_cloudwatch_log_group.selected.arn}:*"
}
resource "terraform_data" "ready" {
  input = aws_lambda_permission.collector.statement_id
}
resource "aws_lambda_permission" "with_account" {
  action = "lambda:InvokeFunction"
  function_name = aws_lambda_function.collector.function_name
  principal = "logs.amazonaws.com"
  source_arn = "${aws_cloudwatch_log_group.selected.arn}:*"
  source_account = "111122223333"
}
resource "terraform_data" "opaque" {
  input = local.unresolved
}
"#;
        let json_filter = |dependency: Option<&str>| {
            let mut body = serde_json::json!({
                "name": "test",
                "destination_arn": concat!("$", "{aws_lambda_function.collector.arn}"),
                "log_group_name": concat!("$", "{aws_cloudwatch_log_group.selected.name}"),
                "filter_pattern": "",
            });
            if let Some(dependency) = dependency {
                body["depends_on"] = serde_json::json!([dependency]);
            }
            body
        };
        let filters = serde_json::json!({"resource":{FILTER:{
            "missing": json_filter(None),
            "direct": json_filter(Some("aws_lambda_permission.collector")),
            "transitive": json_filter(Some("terraform_data.ready")),
            "alternate": json_filter(Some("aws_lambda_permission.with_account")),
            "opaque": json_filter(Some("terraform_data.opaque")),
        }}});
        let path = directory.path();
        std::fs::write(path.join("dependencies.tf"), &endpoints).unwrap();
        std::fs::write(
            path.join("filters.tf.json"),
            serde_json::to_string_pretty(&filters).unwrap(),
        )
        .unwrap();
        let run_filter = || {
            let review = run(path, &["filters.tf.json".into()], |category| {
                category == "correctness"
            })
            .unwrap();
            assert!(review.coverage.is_empty(), "{:?}", review.coverage);
            review
                .findings
                .into_iter()
                .filter(|hit| {
                    hit.source.rule_id.as_deref() == Some(LOG_SUBSCRIPTION_PERMISSION_ORDER.id)
                })
                .collect::<Vec<_>>()
        };
        let hits = run_filter();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].location.path, "filters.tf.json");
        assert!(hits[0]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|site| site.path == "dependencies.tf"));

        let reverse = endpoints.replace(
            "function_name = aws_lambda_function.collector.function_name",
            "function_name = aws_lambda_function.collector.function_name\n  depends_on = [aws_cloudwatch_log_subscription_filter.missing]",
        );
        std::fs::write(path.join("dependencies.tf"), reverse).unwrap();
        assert!(run_filter().is_empty());
    }
}
