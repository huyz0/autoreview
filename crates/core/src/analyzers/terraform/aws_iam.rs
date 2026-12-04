use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use serde::Deserialize;
use tree_sitter::Node;

use super::syntax::{Field, Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

pub(super) mod sensitive_actions;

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

pub(in crate::analyzers) const AWS_IAM_PASSROLE_WILDCARD_RESOURCE: Rule = Rule {
    id: "terraform-aws-iam-passrole-wildcard-resource",
    title: "IAM statement allows PassRole on all roles",
    reference: "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html#access-analyzer-reference-policy-checks-security-warning-pass-role-with-star-in-resource",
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

pub(in crate::analyzers) const AWS_ECR_WILDCARD_PRINCIPAL: Rule = Rule {
    id: "terraform-aws-ecr-repository-policy-wildcard-principal",
    title: "Private ECR repository policy Allow uses a wildcard principal",
    reference: "https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-policies.html",
    enabled_by: "Terraform private ECR repository policies",
    ..AWS_SQS_WILDCARD_PRINCIPAL
};

pub(in crate::analyzers) const AWS_GLACIER_WILDCARD_PRINCIPAL: Rule = Rule {
    id: "terraform-aws-glacier-vault-policy-wildcard-principal",
    title: "Glacier vault policy Allow uses a wildcard principal",
    reference: "https://docs.aws.amazon.com/amazonglacier/latest/dev/vault-access-policy.html",
    enabled_by: "Terraform Amazon Glacier vault access policies",
    ..AWS_SQS_WILDCARD_PRINCIPAL
};

pub(in crate::analyzers) const AWS_KMS_WILDCARD_PRINCIPAL: Rule = Rule {
    id: "terraform-aws-kms-key-policy-wildcard-principal",
    title: "KMS key policy grants all key actions to a wildcard principal",
    reference: "https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html",
    enabled_by: "Terraform AWS KMS key and key policy resources",
    ..AWS_SQS_WILDCARD_PRINCIPAL
};

pub(in crate::analyzers) const AWS_TRUST_WILDCARD_PRINCIPAL: Rule = Rule {
    id: "terraform-aws-iam-role-trust-wildcard-principal",
    title: "IAM role trust policy allows AssumeRole for a wildcard AWS principal",
    reference: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html",
    enabled_by: "Terraform AWS IAM role trust policies",
    ..AWS_SQS_WILDCARD_PRINCIPAL
};

pub(super) fn policy_document(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let identity_document = is_local_identity_document(source, resource);
    for block in source.blocks(resource.body, "statement") {
        let fields = source.fields(block).collect::<Vec<_>>();
        if let Some(statement) = statement(source, &fields, block, Shape::Data) {
            findings.push(statement.finding(path, resource));
        }
        if identity_document {
            if let Some((action, scope)) = passrole_fields(source, &fields, block, Shape::Data) {
                findings.push(passrole_finding(path, resource, action, scope));
            }
        }
    }
}

fn is_local_identity_document(source: &Source<'_>, resource: &Resource<'_>) -> bool {
    [
        "source_policy_documents",
        "override_policy_documents",
        "source_json",
        "override_json",
    ]
    .iter()
    .all(|key| !source.has_field(resource.body, key))
        && source
            .complete_blocks(resource.body, "statement")
            .is_some_and(|blocks| {
                blocks.iter().all(|block| {
                    ["principals", "not_principals"].iter().all(|key| {
                        source
                            .complete_blocks(*block, key)
                            .is_some_and(|members| members.is_empty())
                    })
                })
            })
}

pub(super) fn resource_policy(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    for policy in identity_policies(source, kind, resource) {
        inspect_policy(path, source, resource, policy, findings);
    }
}

fn identity_policies<'tree>(
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'tree>,
) -> Vec<Field<'tree>> {
    match kind {
        "aws_iam_role" => source.blocks(resource.body, "inline_policy").into_iter()
            .filter_map(|block| source.field(block, "policy")).collect(),
        "aws_ssoadmin_permission_set_inline_policy" => {
            source.field(resource.body, "inline_policy").into_iter().collect()
        }
        "aws_iam_policy" | "aws_iam_role_policy" | "aws_iam_group_policy" | "aws_iam_user_policy" => {
            source.field(resource.body, "policy").into_iter().collect()
        }
        _ => Vec::new(),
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
        let document = source.map_fields(document);
        let unique = has_direct_unique_fields(source, &document);
        for entry in encoded_statements(source, &document) {
            let fields = source.map_fields(entry);
            if let Some(statement) = statement(source, &fields, entry, Shape::Json) {
                findings.push(statement.finding(path, resource));
            }
            if unique {
                if let Some((action, scope)) = passrole_fields(source, &fields, entry, Shape::Json)
                {
                    findings.push(passrole_finding(path, resource, action, scope));
                }
            }
        }
    } else if let Some(text) = source.static_document_text(policy.value) {
        if serde_json::from_str::<LiteralPolicy<LiteralPassRole>>(&text).is_ok_and(|document| {
            document
                .statement
                .into_vec()
                .iter()
                .any(LiteralPassRole::matches)
        }) {
            findings.push(passrole_finding(path, resource, policy.site, policy.site));
        }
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

fn passrole_fields<'t>(
    source: &Source<'_>,
    fields: &[Field<'t>],
    block: Node<'t>,
    shape: Shape,
) -> Option<(Node<'t>, Node<'t>)> {
    unrestricted_identity_fields(source, fields, block, shape, |action| {
        action.eq_ignore_ascii_case("iam:PassRole")
    })
}

fn unrestricted_identity_fields<'t>(
    source: &Source<'_>,
    fields: &[Field<'t>],
    block: Node<'t>,
    shape: Shape,
    selected: impl Fn(&str) -> bool,
) -> Option<(Node<'t>, Node<'t>)> {
    if !has_direct_unique_fields(source, fields) {
        return None;
    }
    let field = |name| unique_field(source, fields, name);
    let (effect, actions, resources) = match shape {
        Shape::Data => {
            for key in ["condition", "principals", "not_principals"] {
                if !source.complete_blocks(block, key)?.is_empty() {
                    return None;
                }
            }
            if ["not_actions", "not_resources"]
                .iter()
                .any(|key| field(key).is_some())
            {
                return None;
            }
            ("effect", "actions", "resources")
        }
        Shape::Json => {
            if [
                "Condition",
                "Principal",
                "NotPrincipal",
                "NotAction",
                "NotResource",
            ]
            .iter()
            .any(|key| field(key).is_some())
            {
                return None;
            }
            ("Effect", "Action", "Resource")
        }
    };
    let allow = match shape {
        Shape::Data => field(effect).is_none_or(|setting| {
            source.is_null(setting.value)
                || source.string(setting.value).as_deref() == Some("Allow")
        }),
        Shape::Json => {
            field(effect)
                .and_then(|setting| source.string(setting.value))
                .as_deref()
                == Some("Allow")
        }
    };
    if !allow {
        return None;
    }
    let action = field(actions)?;
    let resource = field(resources)?;
    let action_values = literal_hcl_values(source, action.value)?;
    let resource_values = literal_hcl_values(source, resource.value)?;
    explicit_unrestricted_action(&action_values, &resource_values, selected)
        .then_some((action.site, resource.site))
}

fn explicit_passrole(actions: &Values, resources: &Values) -> bool {
    explicit_unrestricted_action(actions, resources, |action| {
        action.eq_ignore_ascii_case("iam:PassRole")
    })
}

fn explicit_unrestricted_action(
    actions: &Values,
    resources: &Values,
    selected: impl Fn(&str) -> bool,
) -> bool {
    actions.valid_literals()
        && resources.valid_literals()
        && !actions.contains_wildcard()
        && actions.contains(selected)
        && resources.contains_wildcard()
}

fn passrole_finding(
    path: &str,
    resource: &Resource<'_>,
    action: Node<'_>,
    scope: Node<'_>,
) -> AgentFinding {
    let mut finding = resource_finding(
        &AWS_IAM_PASSROLE_WILDCARD_RESOURCE, path, resource, action, "iam:PassRole",
        "Limit iam:PassRole to the roles this identity needs to pass. Where appropriate, restrict the destination service with iam:PassedToService.",
    );
    if action != scope {
        finding
            .related_locations
            .get_or_insert_default()
            .push(location(path, scope, "Resource = *"));
    }
    finding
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
            if principal_wildcard.is_wildcard() && actions.contains(is_sqs_action) {
                findings.push(sqs_finding(
                    path,
                    resource,
                    principal.site,
                    &AWS_SQS_WILDCARD_PRINCIPAL,
                ));
            }
        }
    } else if let Some(text) = source.static_document_text(policy.value) {
        let Ok(document) = serde_json::from_str::<LiteralPolicy<ResourcePolicyStatement>>(&text)
        else {
            return;
        };
        let mut action = false;
        let mut principal = false;
        for entry in document.statement.into_vec() {
            let ResourcePolicyStatement::Valid(entry) = entry else {
                continue;
            };
            let entry = *entry;
            if entry.effect.as_deref() != Some("Allow")
                || entry.condition != Condition::Absent
                || entry.not_action
                || entry.not_principal
            {
                continue;
            }
            let (Some(actions), Some(principals)) = (entry.action, entry.principal) else {
                continue;
            };
            let Some(principal_wildcard) = principals.scope() else {
                continue;
            };
            if !actions.valid_literals() {
                continue;
            }
            action |= actions.contains(is_sqs_wildcard_action);
            principal |= principal_wildcard.is_wildcard() && actions.contains(is_sqs_action);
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

enum ResourcePolicy<'a> {
    Ecr(Option<String>),
    Glacier(&'a str),
    Kms,
    RoleTrust,
}

impl ResourcePolicy<'_> {
    fn rule(&self) -> &'static Rule {
        match self {
            Self::Ecr(_) => &AWS_ECR_WILDCARD_PRINCIPAL,
            Self::Glacier(_) => &AWS_GLACIER_WILDCARD_PRINCIPAL,
            Self::Kms => &AWS_KMS_WILDCARD_PRINCIPAL,
            Self::RoleTrust => &AWS_TRUST_WILDCARD_PRINCIPAL,
        }
    }

    fn allows_condition(&self, condition: Condition) -> bool {
        condition == Condition::Absent
            || (matches!(self, Self::RoleTrust) && condition == Condition::Empty)
    }

    fn matches(
        &self,
        principal: PrincipalScope,
        actions: &Values,
        resources: Option<&Values>,
    ) -> bool {
        if !principal.is_wildcard() || !actions.valid_literals() {
            return false;
        }
        match self {
            Self::Ecr(repository) => {
                actions.contains(|action| service_action(action, "ecr", ECR_REPOSITORY_ACTIONS))
                    && resources.is_none_or(|values| {
                        values.contains(|arn| {
                            arn == "*"
                                || repository.as_deref().is_some_and(|name| {
                                    service_resource_name(arn, "ecr", "repository/") == Some(name)
                                })
                        })
                    })
            }
            Self::Glacier(vault) => {
                actions.contains(|action| service_action(action, "glacier", GLACIER_VAULT_ACTIONS))
                    && resources.is_some_and(|values| {
                        values.contains(|arn| {
                            service_resource_name(arn, "glacier", "vaults/") == Some(vault)
                        })
                    })
            }
            Self::Kms => {
                actions.contains(|value| value == "*" || value.eq_ignore_ascii_case("kms:*"))
                    && resources.is_some_and(Values::contains_wildcard)
            }
            Self::RoleTrust => {
                principal == PrincipalScope::AllAws
                    && resources.is_none()
                    && actions.all(|value| value.eq_ignore_ascii_case("sts:AssumeRole"))
            }
        }
    }
}

pub(super) fn wildcard_resource_principal(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let vault_name;
    let target = match kind {
        "aws_ecr_repository_policy" => ResourcePolicy::Ecr(
            source
                .field(resource.body, "repository")
                .and_then(|field| source.string(field.value)),
        ),
        "aws_glacier_vault" => {
            let Some(name) = source
                .field(resource.body, "name")
                .and_then(|field| source.string(field.value))
            else {
                return;
            };
            vault_name = name;
            ResourcePolicy::Glacier(&vault_name)
        }
        "aws_kms_key" | "aws_kms_key_policy" => ResourcePolicy::Kms,
        "aws_iam_role" => ResourcePolicy::RoleTrust,
        _ => return,
    };
    let attribute = match &target {
        ResourcePolicy::Glacier(_) => "access_policy",
        ResourcePolicy::RoleTrust => "assume_role_policy",
        _ => "policy",
    };
    let Some(policy) = source.field(resource.body, attribute) else {
        return;
    };
    let locations: Vec<_> = if let Some(document) = source.call_argument(policy.value, "jsonencode")
    {
        let fields = source.map_fields(document);
        if !has_direct_unique_fields(source, &fields) {
            return;
        }
        encoded_statements(source, &fields)
            .into_iter()
            .filter_map(|entry| encoded_wildcard_resource_principal(source, entry, &target))
            .collect()
    } else if let Some(text) = source.static_document_text(policy.value) {
        let Ok(document) = serde_json::from_str::<LiteralPolicy<ResourcePolicyStatement>>(&text)
        else {
            return;
        };
        document
            .statement
            .into_vec()
            .iter()
            .any(|entry| {
                let ResourcePolicyStatement::Valid(entry) = entry else {
                    return false;
                };
                if entry.effect.as_deref() != Some("Allow")
                    || !target.allows_condition(entry.condition)
                    || entry.not_action
                    || entry.not_principal
                    || entry.not_resource
                {
                    return false;
                }
                let (Some(actions), Some(principal)) = (
                    &entry.action,
                    entry.principal.as_ref().and_then(LiteralPrincipal::scope),
                ) else {
                    return false;
                };
                let resources = match &entry.resource {
                    Some(value) => match serde_json::from_value::<Values>(value.clone()) {
                        Ok(values) if values.valid_literals() => Some(values),
                        _ => return false,
                    },
                    None => None,
                };
                target.matches(principal, actions, resources.as_ref())
            })
            .then_some(policy.site)
            .into_iter()
            .collect()
    } else {
        return;
    };
    let message = if matches!(target, ResourcePolicy::RoleTrust) {
        "Name the accounts or roles that need to assume this role and apply conditions appropriate to the trust relationship."
    } else {
        "Name the intended AWS accounts, roles, or services. Review any other policies that affect access to this resource."
    };
    for site in locations {
        findings.push(resource_finding(
            target.rule(),
            path,
            resource,
            site,
            "wildcard principal",
            message,
        ));
    }
}

fn encoded_wildcard_resource_principal<'t>(
    source: &Source<'_>,
    entry: Node<'t>,
    target: &ResourcePolicy<'_>,
) -> Option<Node<'t>> {
    let fields = source.map_fields(entry);
    if !has_direct_unique_fields(source, &fields) {
        return None;
    }
    let field = |name| unique_field(source, &fields, name);
    if field("Effect")
        .and_then(|effect| source.string(effect.value))
        .as_deref()
        != Some("Allow")
        || ["NotAction", "NotPrincipal", "NotResource"]
            .iter()
            .any(|name| field(name).is_some())
    {
        return None;
    }
    let condition = match field("Condition") {
        None => Condition::Absent,
        Some(field)
            if source.is_object(field.value) && source.map_fields(field.value).is_empty() =>
        {
            Condition::Empty
        }
        _ => Condition::Other,
    };
    if !target.allows_condition(condition) {
        return None;
    }
    let action = literal_hcl_values(source, field("Action")?.value)?;
    let principal = field("Principal")?;
    let scope = literal_hcl_principal(source, principal.value)?;
    let resources = match field("Resource") {
        Some(field) => Some(literal_hcl_values(source, field.value)?),
        None => None,
    };
    target
        .matches(scope, &action, resources.as_ref())
        .then_some(principal.site)
}

const ECR_REPOSITORY_ACTIONS: &[&str] = &[
    "BatchCheckLayerAvailability",
    "BatchDeleteImage",
    "BatchGetImage",
    "CompleteLayerUpload",
    "DeleteLifecyclePolicy",
    "DeleteRepository",
    "DeleteRepositoryPolicy",
    "DescribeImageScanFindings",
    "DescribeImages",
    "DescribeRepositories",
    "GetDownloadUrlForLayer",
    "GetLifecyclePolicy",
    "GetLifecyclePolicyPreview",
    "GetRepositoryPolicy",
    "InitiateLayerUpload",
    "ListImages",
    "ListTagsForResource",
    "PutImage",
    "PutImageScanningConfiguration",
    "PutImageTagMutability",
    "PutLifecyclePolicy",
    "SetRepositoryPolicy",
    "StartImageScan",
    "StartLifecyclePolicyPreview",
    "TagResource",
    "UntagResource",
    "UploadLayerPart",
];

const GLACIER_VAULT_ACTIONS: &[&str] = &[
    "AbortMultipartUpload",
    "AbortVaultLock",
    "AddTagsToVault",
    "CompleteMultipartUpload",
    "CompleteVaultLock",
    "DeleteArchive",
    "DeleteVault",
    "DeleteVaultAccessPolicy",
    "DeleteVaultNotifications",
    "DescribeJob",
    "DescribeVault",
    "GetJobOutput",
    "GetVaultAccessPolicy",
    "GetVaultLock",
    "GetVaultNotifications",
    "InitiateJob",
    "InitiateMultipartUpload",
    "InitiateVaultLock",
    "ListJobs",
    "ListMultipartUploads",
    "ListParts",
    "ListTagsForVault",
    "RemoveTagsFromVault",
    "SetVaultAccessPolicy",
    "SetVaultNotifications",
    "UploadArchive",
    "UploadMultipartPart",
];

fn service_action(action: &str, expected_service: &str, resource_actions: &[&str]) -> bool {
    action == "*"
        || action.split_once(':').is_some_and(|(service, operation)| {
            service.eq_ignore_ascii_case(expected_service)
                && (operation == "*"
                    || resource_actions
                        .iter()
                        .any(|value| value.eq_ignore_ascii_case(operation)))
        })
}

fn service_resource_name<'a>(arn: &'a str, service: &str, prefix: &str) -> Option<&'a str> {
    let mut arn = arn.splitn(6, ':');
    let valid = matches!(arn.next(), Some("arn"))
        && matches!(arn.next(), Some("aws" | "aws-us-gov" | "aws-cn"))
        && arn.next() == Some(service)
        && arn
            .next()
            .is_some_and(|region| !region.is_empty() && !region.contains('*'))
        && arn.next().is_some_and(|account| {
            account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit())
        });
    valid.then(|| arn.next()?.strip_prefix(prefix)).flatten()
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrincipalScope {
    Restricted,
    All,
    AllAws,
    AllAwsMixed,
}

impl PrincipalScope {
    fn is_wildcard(self) -> bool {
        self != Self::Restricted
    }
}

fn literal_hcl_principal(source: &Source<'_>, node: Node<'_>) -> Option<PrincipalScope> {
    if let Some(value) = source.string(node) {
        return principal_string(&value);
    }
    let fields = source.map_fields(node);
    if fields.is_empty() || !has_direct_unique_fields(source, &fields) {
        return None;
    }
    let mut wildcard = false;
    let aws_only = fields.len() == 1;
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
    Some(if wildcard && aws_only {
        PrincipalScope::AllAws
    } else if wildcard {
        PrincipalScope::AllAwsMixed
    } else {
        PrincipalScope::Restricted
    })
}

fn principal_string(value: &str) -> Option<PrincipalScope> {
    (!value.is_empty()).then_some(if value == "*" {
        PrincipalScope::All
    } else {
        PrincipalScope::Restricted
    })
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
#[serde(rename_all = "PascalCase")]
struct LiteralPassRole {
    effect: Option<String>,
    action: Option<Values>,
    resource: Option<Values>,
    #[serde(default, deserialize_with = "present")]
    condition: bool,
    #[serde(default, deserialize_with = "present")]
    principal: bool,
    #[serde(default, deserialize_with = "present")]
    not_principal: bool,
    #[serde(default, deserialize_with = "present")]
    not_action: bool,
    #[serde(default, deserialize_with = "present")]
    not_resource: bool,
}

impl LiteralPassRole {
    fn matches(&self) -> bool {
        self.effect.as_deref() == Some("Allow")
            && !self.condition
            && !self.principal
            && !self.not_principal
            && !self.not_action
            && !self.not_resource
            && self
                .action
                .as_ref()
                .zip(self.resource.as_ref())
                .is_some_and(|(action, resources)| explicit_passrole(action, resources))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ResourcePolicyStatement {
    Valid(Box<LiteralResourcePolicyFields>),
    Invalid(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LiteralResourcePolicyFields {
    effect: Option<String>,
    action: Option<Values>,
    principal: Option<LiteralPrincipal>,
    #[serde(default, deserialize_with = "literal_condition")]
    condition: Condition,
    #[serde(default, deserialize_with = "present")]
    not_action: bool,
    #[serde(default, deserialize_with = "present")]
    not_principal: bool,
    #[serde(default, deserialize_with = "literal_value")]
    resource: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    not_resource: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Condition {
    #[default]
    Absent,
    Empty,
    Other,
}

fn literal_condition<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Condition, D::Error> {
    let value = serde_json::Value::deserialize(value)?;
    Ok(match value {
        serde_json::Value::Object(map) if map.is_empty() => Condition::Empty,
        _ => Condition::Other,
    })
}

fn literal_value<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(value).map(Some)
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
    fn scope(&self) -> Option<PrincipalScope> {
        match self {
            Self::Named(value) => principal_string(value),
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
                Some(
                    if members.aws.as_ref().is_some_and(Values::contains_wildcard) {
                        if members.service.is_none()
                            && members.federated.is_none()
                            && members.canonical_user.is_none()
                        {
                            PrincipalScope::AllAws
                        } else {
                            PrincipalScope::AllAwsMixed
                        }
                    } else {
                        PrincipalScope::Restricted
                    },
                )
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

    fn all(&self, predicate: impl Fn(&str) -> bool) -> bool {
        match self {
            Self::One(value) => predicate(value),
            Self::Many(values) => values.iter().all(|value| predicate(value)),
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
    fn reports_explicit_passrole_only_with_global_identity_scope() {
        let report = review(
            "passrole.tf",
            r#"data "aws_iam_policy_document" "broad" {
  statement {
    actions = ["iam:PassRole"]
    resources = ["*"]
  }
  statement {
    effect = "Deny"
    actions = ["iam:PassRole"]
    resources = ["*"]
  }
}
data "aws_iam_policy_document" "overrides" {
  override_policy_documents = [var.overrides]
  statement {
    sid = "Replaceable"
    actions = ["iam:PassRole"]
    resources = ["*"]
  }
}
data "aws_iam_policy_document" "mixed" {
  statement {
    actions = ["iam:PassRole"]
    resources = ["*"]
  }
  statement {
    actions = ["s3:GetObject"]
    resources = ["*"]
    principals {
      type = "AWS"
      identifiers = ["arn:aws:iam::123456789012:role/reader"]
    }
  }
}
resource "aws_iam_role_policy" "bound" {
  role = aws_iam_role.example.id
  policy = jsonencode({Statement = [
    {Effect = "Allow", Action = "iam:PassRole", Resource = "*"},
    {Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::123456789012:role/selected"},
    {Effect = "Allow", Action = "iam:PassRole", Resource = "*", Condition = {StringEquals = {"iam:PassedToService" = "ec2.amazonaws.com"}}}
  ]})
}
resource "aws_iam_policy" "literal" {
  policy = <<POLICY
{"Statement":[
  {"Effect":"Allow","Action":"iam:PassRole","Resource":"*"},
  {"Effect":"Allow","Action":"iam:PassRole","Resource":"*","Principal":"*"},
  {"Effect":"Allow","Action":"iam:PassRole","Resource":"*","NotResource":null}
]}
POLICY
}
"#,
        );
        assert_eq!(ids(&report), [AWS_IAM_PASSROLE_WILDCARD_RESOURCE.id; 3]);
    }

    #[test]
    fn checks_wildcard_principal_in_the_attached_policy_statement() {
        let report = review(
            "policies.tf",
            r#"resource "aws_ecr_repository_policy" "wide" {
  repository = "app"
  policy = jsonencode({Statement = [
    {Effect = "Deny", Action = "ecr:*", Principal = "*"},
    {Effect = "Allow", Action = "ecr:*", Principal = ["*"]},
    {Effect = "Allow", Action = "ecr:GetAuthorizationToken", Principal = "*"},
    {Effect = "Allow", Action = "ecr:DescribeRegistry", Principal = "*"},
    {Effect = "Allow", Action = "ecr:BatchGetImage", Principal = "*", Resource = "arn:aws:ecr:us-east-1:123456789012:repository/other"},
    {Effect = "Allow", Action = "ecr:BatchGetImage", Principal = {AWS = "*"}}
  ]})
}
resource "aws_glacier_vault" "vault" {
  name = "Archive"
  access_policy = jsonencode({Statement = [
    {Effect = "Allow", Action = "glacier:*", Principal = "*", Resource = "arn:aws:glacier:us-east-1:123456789012:vaults/Other"},
    {Effect = "Allow", Action = "glacier:ListVaults", Principal = "*", Resource = "arn:aws:glacier:us-east-1:123456789012:vaults/Archive"},
    {Effect = "Allow", Action = "glacier:GetJobOutput", Principal = "*", Resource = "arn:aws:glacier:us-east-1:123456789012:vaults/Archive"}
  ]})
}
resource "aws_kms_key_policy" "wide" {
  key_id = aws_kms_key.key.id
  policy = <<POLICY
{"Statement":[
  {"Effect":"Allow","Action":"kms:*","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Resource":"*"},
  {"Effect":"Allow","Action":"kms:*","Principal":"*","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-example"}}},
  {"Effect":"Allow","Action":"kms:*","Principal":"*","Resource":"*"}
]}
POLICY
}
resource "aws_iam_role" "trust" {
  assume_role_policy = jsonencode({Statement = [
    {Effect = "Allow", Action = "sts:AssumeRole", Principal = "*"},
    {Effect = "Allow", Action = ["sts:AssumeRole", "s3:GetObject"], Principal = {AWS = "*"}},
    {Effect = "Allow", Action = "sts:AssumeRole", Principal = {AWS = "*", Federated = "accounts.example.com"}},
    {Effect = "Allow", Action = "sts:AssumeRole", Principal = {AWS = "*"}, Resource = "*"},
    {Effect = "Allow", Action = "sts:AssumeRole", Principal = {AWS = "*"}, Condition = {}}
  ]})
}
resource "aws_iam_role" "conditional" {
  assume_role_policy = <<TRUST
{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"*"},"Condition":{"ArnEquals":{"aws:PrincipalArn":"arn:aws:iam::123456789012:role/app"}}}}
TRUST
}
"#,
        );
        assert_eq!(
            ids(&report),
            [
                AWS_ECR_WILDCARD_PRINCIPAL.id,
                AWS_GLACIER_WILDCARD_PRINCIPAL.id,
                AWS_KMS_WILDCARD_PRINCIPAL.id,
                AWS_TRUST_WILDCARD_PRINCIPAL.id,
            ]
        );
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
