use std::collections::BTreeSet;

use autoreview_schema::{
    artifact_config::{AwsIamSensitiveAction, TerraformIamSensitiveActionScope},
    AgentFinding, AnalysisCoverageIssue,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::{
    encoded_statements, has_direct_unique_fields, identity_policies, is_local_identity_document,
    unrestricted_identity_fields, Shape, AWS_IAM_UNRESTRICTED_ALLOW,
};
use crate::analyzers::{
    artifact_policy::{match_policy_paths, Rule},
    terraform::{
        location, resource_finding,
        syntax::{Field, Resource, Source},
    },
};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-aws-iam-sensitive-action-unrestricted",
    title: "IAM declaration allows a selected sensitive action on all resources",
    reference: "https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html",
    enabled_by: "artifactChecks.terraformPolicies.awsIamSensitiveActions",
    ..AWS_IAM_UNRESTRICTED_ALLOW
};

#[derive(Default)]
pub(in crate::analyzers::terraform) struct Policies(
    Vec<(GlobSet, BTreeSet<AwsIamSensitiveAction>)>,
);

impl Policies {
    pub(in crate::analyzers::terraform) fn compile(
        scopes: &[TerraformIamSensitiveActionScope],
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self(
            scopes
                .iter()
                .map(|scope| {
                    (
                        match_policy_paths(&scope.paths, &RULE, coverage),
                        scope.actions.iter().copied().collect(),
                    )
                })
                .collect(),
        )
    }

    pub(in crate::analyzers::terraform) fn for_path(
        &self,
        path: &str,
    ) -> BTreeSet<AwsIamSensitiveAction> {
        self.0
            .iter()
            .filter(|(paths, _)| paths.is_match(path))
            .flat_map(|(_, actions)| actions.iter().copied())
            .collect()
    }
}

pub(in crate::analyzers::terraform) fn inspect_resource(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    selected: &BTreeSet<AwsIamSensitiveAction>,
    findings: &mut Vec<AgentFinding>,
) {
    for policy in identity_policies(source, kind, resource) {
        let Some(document) = source.call_argument(policy.value, "jsonencode") else {
            continue;
        };
        let fields = source.map_fields(document);
        if !has_direct_unique_fields(source, &fields) {
            continue;
        }
        for statement in encoded_statements(source, &fields) {
            if let Some(finding) = inspect_statement(
                path,
                source,
                resource,
                statement,
                &source.map_fields(statement),
                Shape::Json,
                selected,
            ) {
                findings.push(finding);
            }
        }
    }
}

pub(in crate::analyzers::terraform) fn inspect_data(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    selected: &BTreeSet<AwsIamSensitiveAction>,
    findings: &mut Vec<AgentFinding>,
) {
    if !is_local_identity_document(source, resource) {
        return;
    }
    for statement in source.blocks(resource.body, "statement") {
        let fields = source.fields(statement).collect::<Vec<_>>();
        if let Some(finding) = inspect_statement(
            path,
            source,
            resource,
            statement,
            &fields,
            Shape::Data,
            selected,
        ) {
            findings.push(finding);
        }
    }
}

fn inspect_statement<'tree>(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'tree>,
    statement: Node<'tree>,
    fields: &[Field<'tree>],
    shape: Shape,
    selected: &BTreeSet<AwsIamSensitiveAction>,
) -> Option<AgentFinding> {
    let (action, scope) =
        unrestricted_identity_fields(source, fields, statement, shape, |candidate| {
            selected.iter().any(|action| {
                let name = match action {
                    AwsIamSensitiveAction::Ec2GetPasswordData => "ec2:GetPasswordData",
                    AwsIamSensitiveAction::SecretsManagerGetSecretValue => {
                        "secretsmanager:GetSecretValue"
                    }
                };
                candidate.eq_ignore_ascii_case(name)
            })
        })?;
    let mut result = resource_finding(
        &RULE, path, resource, action, "Selected IAM action",
        "Limit the selected sensitive action to the resources this policy needs. Review conditions and other policies when evaluating effective access.",
    );
    result
        .related_locations
        .get_or_insert_default()
        .push(location(path, scope, "Wildcard resources"));
    Some(result)
}
