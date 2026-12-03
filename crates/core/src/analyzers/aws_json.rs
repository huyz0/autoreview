use std::path::Path;

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::{
    artifact_policy::{read_snapshot_file, Rule},
    marked_yaml::{document, Node},
};

const S3_BLOCK: Rule = Rule {
    id: "cloudformation-s3-public-access-block-option-disabled",
    category: "security",
    subcategory: "access-control.network",
    tool: "autoreview-aws-json",
    title: "CloudFormation S3 bucket disables a Block Public Access option",
    reference: "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-publicaccessblockconfiguration.html",
    enabled_by: "AWS CloudFormation JSON resources",
};

const S3_POLICY: Rule = Rule {
    id: "aws-json-s3-policy-unrestricted-principal",
    subcategory: "access-control.authorization",
    title: "S3 policy grants access to an unrestricted principal",
    reference: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html",
    enabled_by: "AWS JSON resource policies and CloudFormation S3 BucketPolicy",
    ..S3_BLOCK
};

const ROLE_TRUST: Rule = Rule {
    id: "aws-json-role-trust-unrestricted-principal",
    title: "AWS role trust allows an unrestricted principal to assume the role",
    enabled_by: "AWS JSON role trust policies and CloudFormation IAM Roles",
    ..S3_POLICY
};

pub(super) const RULES: [&Rule; 3] = [&S3_BLOCK, &S3_POLICY, &ROLE_TRUST];

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let mut candidates = paths
        .iter()
        .filter(|path| path.ends_with(".json"))
        .peekable();
    if candidates.peek().is_none() {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    candidates
        .filter_map(|path| read_snapshot_file(&root, Path::new(path)).map(|source| (path, source)))
        .flat_map(|(path, source)| inspect(path, &source))
        .collect()
}

fn inspect(path: &str, source: &str) -> Vec<AgentFinding> {
    if !source.contains("\"Resources\"") && !source.contains("\"Statement\"") {
        return Vec::new();
    }
    if serde_json::from_str::<serde::de::IgnoredAny>(source).is_err() {
        return Vec::new();
    }
    let Some(root) = document(source).filter(Node::has_unique_direct_fields) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if let Some((_, resources)) = root.field("Resources") {
        if resources.has_unique_direct_fields()
            && root
                .field("AWSTemplateFormatVersion")
                .is_none_or(|(_, version)| version.string_text() == Some("2010-09-09"))
        {
            inspect_resources(path, resources, &mut findings);
        }
    } else {
        inspect_policy(path, &root, None, &mut findings);
    }
    findings
}

fn inspect_resources(path: &str, resources: &Node, findings: &mut Vec<AgentFinding>) {
    for (_, resource) in resources.fields() {
        if !resource.has_unique_direct_fields() {
            continue;
        }
        let Some((kind_key, kind)) = resource.field("Type") else {
            continue;
        };
        let Some((_, properties)) = resource.field("Properties") else {
            continue;
        };
        if !properties.has_unique_direct_fields() {
            continue;
        }
        match kind.string_text() {
            Some("AWS::S3::Bucket") => inspect_block(path, properties, kind_key, findings),
            Some("AWS::S3::BucketPolicy") => {
                let Some(bucket) = properties
                    .field("Bucket")
                    .and_then(|(_, bucket)| bucket.string_text())
                    .filter(|bucket| valid_bucket(bucket))
                else {
                    continue;
                };
                if let Some((_, policy)) = properties.field("PolicyDocument") {
                    inspect_policy(path, policy, Some(PolicyKind::S3(Some(bucket))), findings);
                }
            }
            Some("AWS::IAM::Role") => {
                if let Some((_, policy)) = properties.field("AssumeRolePolicyDocument") {
                    inspect_policy(path, policy, Some(PolicyKind::Trust), findings);
                }
            }
            _ => {}
        }
    }
}

fn inspect_block(path: &str, properties: &Node, kind: &Node, findings: &mut Vec<AgentFinding>) {
    let Some((_, config)) = properties.field("PublicAccessBlockConfiguration") else {
        return;
    };
    if !config.has_unique_direct_fields() {
        return;
    }
    for name in [
        "BlockPublicAcls",
        "BlockPublicPolicy",
        "IgnorePublicAcls",
        "RestrictPublicBuckets",
    ] {
        if let Some((key, value)) = config.field(name) {
            if value.boolean() == Some(false) {
                let mut finding = S3_BLOCK.finding(
                    path,
                    range(key),
                    name,
                    "Keep this option enabled unless the bucket intentionally requires a public policy or ACL. Check the account and organization settings for the effective policy.".into(),
                );
                finding.related_locations =
                    Some(vec![location(path, kind, "AWS::S3::Bucket resource type")]);
                findings.push(finding);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum PolicyKind<'source> {
    S3(Option<&'source str>),
    Trust,
}

fn inspect_policy(
    path: &str,
    policy: &Node,
    owner: Option<PolicyKind<'_>>,
    findings: &mut Vec<AgentFinding>,
) {
    if !policy.has_unique_direct_fields()
        || !policy
            .fields()
            .iter()
            .all(|(key, _)| matches!(key.text(), Some("Version" | "Id" | "Statement")))
        || !policy.field("Version").is_some_and(|(_, version)| {
            matches!(version.string_text(), Some("2012-10-17" | "2008-10-17"))
        })
    {
        return;
    }
    let Some((_, statements)) = policy.field("Statement") else {
        return;
    };
    let statements = if statements.is_mapping() {
        std::slice::from_ref(statements)
    } else {
        statements.sequence()
    };
    let owner = match owner {
        Some(owner) => owner,
        None => {
            let specifies_resource = |statement: &Node| {
                statement.field("Resource").is_some() || statement.field("NotResource").is_some()
            };
            if statements.iter().all(specifies_resource) {
                PolicyKind::S3(None)
            } else if statements
                .iter()
                .all(|statement| !specifies_resource(statement))
            {
                PolicyKind::Trust
            } else {
                return;
            }
        }
    };
    for statement in statements {
        if let Some(hit) = inspect_statement(path, statement, owner) {
            findings.push(hit);
        }
    }
}

fn inspect_statement(path: &str, statement: &Node, owner: PolicyKind<'_>) -> Option<AgentFinding> {
    if !statement.has_unique_direct_fields()
        || !statement.fields().iter().all(|(key, _)| {
            matches!(
                key.text(),
                Some("Sid" | "Effect" | "Principal" | "Action" | "Resource")
            )
        })
        || statement.field("Effect")?.1.string_text() != Some("Allow")
    {
        return None;
    }
    let (principal_key, principal) = statement.field("Principal")?;
    if !unrestricted_principal(principal) {
        return None;
    }
    let (action_key, action) = statement.field("Action")?;
    let actions = literals(action)?;
    let (rule, message, resource) = match (owner, statement.field("Resource")) {
        (PolicyKind::S3(bucket), Some((key, value))) => {
            let resources = literals(value)?;
            if !resources.iter().filter_map(|arn| s3_resource(arn)).any(|(name, object)| {
                bucket.is_none_or(|bucket| bucket == name)
                    && actions.iter().any(|action| s3_action(action, object))
            }) {
                return None;
            }
            (&S3_POLICY, "Replace the wildcard with the accounts, roles, or services that need these S3 permissions.", Some(key))
        }
        (PolicyKind::Trust, None)
            if actions.iter().any(|action| action.eq_ignore_ascii_case("sts:AssumeRole"))
                && actions.iter().all(|action| {
                    ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity", "sts:SetContext"]
                        .iter().any(|allowed| action.eq_ignore_ascii_case(allowed))
                }) =>
        {
            (&ROLE_TRUST, "Name the principals allowed to assume this role and constrain cross-account delegation where appropriate.", None)
        }
        _ => return None,
    };
    let mut finding = rule.finding(
        path,
        range(principal_key),
        "wildcard Principal",
        message.into(),
    );
    let mut evidence = vec![location(path, action_key, "Allowed action")];
    if let Some(resource) = resource {
        evidence.push(location(path, resource, "Literal S3 resource"));
    }
    finding.related_locations = Some(evidence);
    Some(finding)
}

fn unrestricted_principal(principal: &Node) -> bool {
    principal.string_text() == Some("*")
        || (principal.has_unique_direct_fields()
            && principal.fields().iter().all(|(key, value)| {
                matches!(
                    key.text(),
                    Some("AWS" | "Service" | "Federated" | "CanonicalUser")
                ) && literals(value).is_some()
            })
            && principal
                .field("AWS")
                .and_then(|(_, value)| literals(value))
                .is_some_and(|aws| aws.contains(&"*")))
}

fn literals(value: &Node) -> Option<Vec<&str>> {
    if let Some(value) = value.string_text().filter(|value| !value.is_empty()) {
        return Some(vec![value]);
    }
    if !value.is_sequence() || value.sequence().is_empty() {
        return None;
    }
    value
        .sequence()
        .iter()
        .map(|node| node.string_text().filter(|value| !value.is_empty()))
        .collect()
}

fn s3_resource(arn: &str) -> Option<(&str, bool)> {
    let (scope, name) = arn.strip_prefix("arn:")?.split_once(":::")?;
    if !matches!(
        scope,
        "aws:s3" | "aws-us-gov:s3" | "aws-cn:s3" | "aws-eusc:s3"
    ) {
        return None;
    }
    let (bucket, object) = name
        .split_once('/')
        .map_or((name, None), |(bucket, key)| (bucket, Some(key)));
    if !valid_bucket(bucket) || object.is_some_and(|key| key.is_empty() || key.contains("${")) {
        return None;
    }
    Some((bucket, object.is_some()))
}

fn valid_bucket(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    let alnum = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (3..=63).contains(&bytes.len())
        && bytes.first().is_some_and(alnum)
        && bytes.last().is_some_and(alnum)
        && bytes
            .iter()
            .all(|byte| alnum(byte) || matches!(byte, b'.' | b'-'))
        && !bucket.contains("..")
        && !(bucket.split('.').count() == 4
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_digit() || *byte == b'.'))
        && !["xn--", "sthree-", "amzn-s3-demo-"]
            .iter()
            .any(|prefix| bucket.starts_with(prefix))
        && ![
            "-s3alias",
            "--ol-s3",
            ".mrap",
            "--x-s3",
            "--table-s3",
            "-an",
        ]
        .iter()
        .any(|suffix| bucket.ends_with(suffix))
}

fn s3_action(action: &str, object: bool) -> bool {
    if action == "*" || action.eq_ignore_ascii_case("s3:*") {
        return true;
    }
    let allowed: &[&str] = if object {
        &[
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:PutObject",
            "s3:DeleteObject",
            "s3:GetObjectAcl",
            "s3:PutObjectAcl",
        ]
    } else {
        &[
            "s3:ListBucket",
            "s3:ListBucketVersions",
            "s3:GetBucketLocation",
            "s3:GetBucketAcl",
            "s3:PutBucketAcl",
            "s3:GetBucketPolicy",
            "s3:PutBucketPolicy",
        ]
    };
    allowed
        .iter()
        .any(|known| action.eq_ignore_ascii_case(known))
}

fn range(key: &Node) -> LocationRange {
    LocationRange {
        start_line: key.line,
        end_line: Some(key.line),
        ..LocationRange::default()
    }
}

fn location(path: &str, key: &Node, snippet: &str) -> Location {
    Location {
        path: path.into(),
        range: range(key),
        snippet: snippet.into(),
        side: Side::New,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_literal_and_unrestricted_policy_statement() {
        let source = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::fixture-bucket/*"
    }
  ]
}"#;
        let trust = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "*" },
      "Action": "sts:AssumeRole"
    }
  ]
}"#;
        let hits = inspect("policy.json", source);
        let results: Vec<_> = hits
            .iter()
            .map(|hit| {
                (
                    hit.location.range.start_line,
                    hit.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(results, [(6, S3_POLICY.id)]);
        let trust_hits = inspect("trust.json", trust);
        assert_eq!(trust_hits.len(), 1);
        assert_eq!(trust_hits[0].source.rule_id.as_deref(), Some(ROLE_TRUST.id));
        assert_eq!(hits[0].related_locations.as_ref().unwrap().len(), 2);
        assert!(inspect(
            "policy.json",
            &source.replace(
                "\"Effect\": \"Allow\",",
                "\"Effect\": \"Allow\", \"Condition\": {},"
            )
        )
        .is_empty());
        assert!(inspect(
            "policy.json",
            &source.replace(
                "\"Principal\":",
                "\"Principal\": \"restricted\", \"Principal\":"
            )
        )
        .is_empty());
        assert!(inspect("policy.json", &format!("// commented fixture\n{source}")).is_empty());
        for bucket in [".invalid", "invalid..name", "192.168.5.4", "fixture--x-s3"] {
            assert!(inspect("policy.json", &source.replace("fixture-bucket", bucket)).is_empty());
        }
        assert!(inspect(
            "policy.json",
            &source.replace("fixture-bucket/*", "fixture-bucket")
        )
        .is_empty());
        assert_eq!(
            inspect(
                "trust.json",
                &trust.replace(
                    "\"AWS\": \"*\"",
                    "\"AWS\": \"*\", \"Service\": \"lambda.amazonaws.com\""
                )
            )
            .len(),
            1,
        );
    }

    #[test]
    fn reports_a_bucket_option_only_on_its_cloudformation_resource() {
        let source = r#"{
  "Resources": {
    "Example": {
      "Type": "AWS::S3::Bucket",
      "Properties": {
        "PublicAccessBlockConfiguration": {
          "IgnorePublicAcls": false,
          "BlockPublicPolicy": true
        }
      }
    }
  }
}"#;
        let hits = inspect("template.json", source);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location.range.start_line, 7);
        assert_eq!(hits[0].source.rule_id.as_deref(), Some(S3_BLOCK.id));
        assert!(inspect(
            "template.json",
            &source.replace("AWS::S3::Bucket", "Custom::Bucket")
        )
        .is_empty());
        assert!(inspect("template.json", &source.replace("false", "\"false\"")).is_empty());
    }
}
