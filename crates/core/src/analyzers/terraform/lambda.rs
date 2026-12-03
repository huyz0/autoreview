use autoreview_schema::AgentFinding;

use super::syntax::{Resource, Source};
use super::{location, range, TOOL};
use crate::analyzers::artifact_policy::Rule;

pub(in crate::analyzers) const LAMBDA_IMAGE_FIELDS: Rule = Rule {
    id: "terraform-aws-lambda-image-zip-fields",
    category: "correctness",
    subcategory: "deployment.lambda",
    tool: TOOL,
    title: "Image-packaged Lambda sets a ZIP packaging field",
    reference: "https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunction.html",
    enabled_by: "Terraform AWS Lambda function resources",
};

pub(in crate::analyzers) const LAMBDA_RESERVED_ENV: Rule = Rule {
    id: "terraform-aws-lambda-reserved-environment-variable",
    category: "correctness",
    subcategory: "deployment.lambda",
    tool: TOOL,
    title: "Lambda configuration sets a reserved environment variable",
    reference: "https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html#configuration-envvars-runtime",
    enabled_by: "Terraform AWS Lambda function resources",
};

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let resource_location = location(path, resource.kind, "aws_lambda_function");
    if let Some(package) = source
        .field(resource.body, "package_type")
        .filter(|field| source.string(field.value).as_deref() == Some("Image"))
    {
        for key in ["handler", "runtime"] {
            let Some(field) = source.field(resource.body, key).filter(|field| {
                source
                    .string(field.value)
                    .is_some_and(|value| !value.is_empty())
            }) else {
                continue;
            };
            let mut finding = LAMBDA_IMAGE_FIELDS.finding(
                    path,
                    range(field.site),
                    key,
                    format!("An image-packaged Lambda gets its runtime and handler from the image. Remove the ZIP-specific {key} setting and use the image configuration for overrides."),
                );
            finding.related_locations = Some(vec![
                location(path, package.site, "package_type = Image"),
                resource_location.clone(),
            ]);
            findings.push(finding);
        }
    }
    for environment in source.blocks(resource.body, "environment") {
        let Some(variables) = source.field(environment, "variables") else {
            continue;
        };
        for field in source.map_fields(variables.value) {
            let Some(key) = source.key_name(field.key).filter(|key| reserved(key)) else {
                continue;
            };
            let mut finding = LAMBDA_RESERVED_ENV.finding(
                    path,
                    range(field.key),
                    &key,
                    format!("Lambda sets the reserved variable {key}. Use a different name for application configuration."),
                );
            finding.related_locations = Some(vec![resource_location.clone()]);
            findings.push(finding);
        }
    }
}

fn reserved(key: &str) -> bool {
    // The AWS Lambda runtime documentation separates reserved keys from
    // runtime defaults a function can override, such as PATH and LANG.
    matches!(
        key,
        "_HANDLER"
            | "_X_AMZN_TRACE_ID"
            | "AWS_DEFAULT_REGION"
            | "AWS_REGION"
            | "AWS_EXECUTION_ENV"
            | "AWS_LAMBDA_FUNCTION_NAME"
            | "AWS_LAMBDA_FUNCTION_MEMORY_SIZE"
            | "AWS_LAMBDA_FUNCTION_VERSION"
            | "AWS_LAMBDA_INITIALIZATION_TYPE"
            | "AWS_LAMBDA_LOG_GROUP_NAME"
            | "AWS_LAMBDA_LOG_STREAM_NAME"
            | "AWS_ACCESS_KEY"
            | "AWS_ACCESS_KEY_ID"
            | "AWS_SECRET_ACCESS_KEY"
            | "AWS_SESSION_TOKEN"
            | "AWS_LAMBDA_RUNTIME_API"
            | "LAMBDA_TASK_ROOT"
            | "LAMBDA_RUNTIME_DIR"
            | "AWS_LAMBDA_MAX_CONCURRENCY"
            | "AWS_LAMBDA_METADATA_API"
            | "AWS_LAMBDA_METADATA_TOKEN"
    )
}
