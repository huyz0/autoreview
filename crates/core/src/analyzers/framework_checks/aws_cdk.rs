use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::web::node_calls::{literal_property, BindingWrites, NodeCalls};
use super::{children, descendants, location, Rule};

const ROOT: &str = "aws-cdk-lib";
const MODULES: &[&str] = &[
    ROOT,
    "@aws-cdk/aws-sqs",
    "@aws-cdk/aws-s3",
    "@aws-cdk/aws-codebuild",
    "aws-cdk-lib/aws-sqs",
    "aws-cdk-lib/aws-s3",
    "aws-cdk-lib/aws-codebuild",
];

const UNENCRYPTED: Rule = Rule {
    id: "aws-cdk-sqs-explicit-unencrypted",
    category: "security",
    subcategories: &["data-protection.encryption-at-rest"],
    title: "AWS CDK queue explicitly disables encryption",
    message: "Enable SQS-managed encryption or select a KMS key for this queue.",
    reference: "https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_sqs.QueueProps.html",
};

const PUBLIC_BUILDS: Rule = Rule {
    id: "aws-cdk-codebuild-public-builds",
    category: "security",
    subcategories: &["access-control.network"],
    title: "AWS CDK CodeBuild project makes build information public",
    message: "Use private build visibility when logs and build information are intended for project members.",
    reference: "https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_codebuild.ProjectVisibility.html",
};

const PUBLIC_GRANT: Rule = Rule {
    id: "aws-cdk-s3-public-grant-request",
    category: "security",
    subcategories: &["access-control.network"],
    title: "AWS CDK bucket requests public access",
    message: "Remove the public grant when only trusted principals need access and grant those principals the required operations.",
    reference: "https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_s3.Bucket.html#grantpublicaccesskeyprefix-allowedactions",
};

const SSL_DISABLED: Rule = Rule {
    id: "aws-cdk-s3-explicit-ssl-enforcement-disabled",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "AWS CDK bucket explicitly disables its HTTPS enforcement option",
    message:
        "Enable enforceSSL when this construct should add HTTPS enforcement to the bucket policy.",
    reference: "https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_s3.BucketProps.html",
};

pub(super) const EXPLICIT_BUCKET_ENCRYPTION_SETTING: &str =
    "artifactChecks.awsCdkBucketExplicitEncryptionPaths";
pub(super) const CODEBUILD_BADGE_SETTING: &str = "artifactChecks.awsCdkCodebuildNoBadgePaths";

pub(super) const EXPLICIT_BUCKET_ENCRYPTION: Rule = Rule {
    id: "aws-cdk-s3-explicit-encryption-required",
    category: "security",
    subcategories: &["data-protection.encryption-at-rest"],
    title: "AWS CDK bucket is missing the required explicit encryption",
    message: "Select an encryption mode or supply a KMS key to satisfy the repository's bucket encryption policy.",
    reference: "https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_s3.BucketProps.html",
};

pub(super) const CODEBUILD_BADGE: Rule = Rule {
    id: "aws-cdk-codebuild-badge-disallowed",
    category: "security",
    subcategories: &["access-control.network"],
    title: "AWS CDK CodeBuild project enables a disallowed build badge",
    message: "Disable the build badge where repository policy restricts publishing build status.",
    reference:
        "https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_codebuild.ProjectProps.html",
};

pub(super) const RULES: [&Rule; 6] = [
    &UNENCRYPTED,
    &PUBLIC_BUILDS,
    &PUBLIC_GRANT,
    &SSL_DISABLED,
    &EXPLICIT_BUCKET_ENCRYPTION,
    &CODEBUILD_BADGE,
];

#[derive(Clone, Copy, Eq, PartialEq)]
enum Service {
    Sqs,
    S3,
    CodeBuild,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Generation {
    V1,
    V2,
}

impl Service {
    fn modules(self, generation: Generation) -> (&'static str, &'static str) {
        match (self, generation) {
            (Self::Sqs, Generation::V1) => ("@aws-cdk/aws-sqs", "aws_sqs"),
            (Self::Sqs, Generation::V2) => ("aws-cdk-lib/aws-sqs", "aws_sqs"),
            (Self::S3, Generation::V1) => ("@aws-cdk/aws-s3", "aws_s3"),
            (Self::S3, Generation::V2) => ("aws-cdk-lib/aws-s3", "aws_s3"),
            (Self::CodeBuild, Generation::V1) => ("@aws-cdk/aws-codebuild", "aws_codebuild"),
            (Self::CodeBuild, Generation::V2) => ("aws-cdk-lib/aws-codebuild", "aws_codebuild"),
        }
    }
}

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("aws-cdk")
        || ![
            "UNENCRYPTED",
            "PUBLIC_READ",
            "grantPublicAccess",
            "enforceSSL",
        ]
        .iter()
        .any(|name| source.contains(name))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    descendants(root)
        .filter_map(|site| {
            let (rule, anchor, related) = match site.kind() {
                "new_expression" => constructor_finding(site, source, &calls, &writes)?,
                "call_expression" => grant_finding(site, &calls, &writes)?,
                _ => return None,
            };
            let mut finding = rule.finding(
                location(path, anchor, source),
                vec![location(path, related, source)],
            );
            if rule.id == SSL_DISABLED.id {
                finding.severity = Severity::Info;
            }
            Some(finding)
        })
        .collect()
}

pub(super) fn inspect_policy(
    path: &str,
    source: &str,
    root: Node<'_>,
    explicit_encryption: bool,
    no_build_badge: bool,
) -> Vec<AgentFinding> {
    if !source.contains("aws-cdk")
        || !(explicit_encryption || no_build_badge && source.contains("badge"))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    descendants(root)
        .filter(|site| site.kind() == "new_expression" && !site.has_error())
        .filter_map(|site| {
            let constructor = site.child_by_field_name("constructor")?;
            let (service, generation, name) = cdk_export(constructor, &calls, &writes)?;
            let rule = match (service, name) {
                (Service::S3, "Bucket") if explicit_encryption => &EXPLICIT_BUCKET_ENCRYPTION,
                (Service::CodeBuild, "Project" | "PipelineProject") if no_build_badge => {
                    &CODEBUILD_BADGE
                }
                _ => return None,
            };
            let mut arguments = children(site.child_by_field_name("arguments")?)
                .filter(|argument| !argument.is_extra());
            if arguments.next()?.kind() == "spread_element"
                || arguments.next()?.kind() == "spread_element"
            {
                return None;
            }
            let properties = arguments.next();
            if arguments.next().is_some() {
                return None;
            }
            let anchor = match (service, properties) {
                (Service::S3, None) => site,
                (Service::S3, Some(properties)) => {
                    let object = calls.options_object(properties, site)?;
                    match literal_property(object, "encryption", source)? {
                        Some(value)
                            if enum_member(value, &calls, &writes)
                                == Some((
                                    service,
                                    generation,
                                    "BucketEncryption",
                                    "UNENCRYPTED",
                                )) =>
                        {
                            value
                        }
                        None if literal_property(object, "encryptionKey", source)?.is_none() => {
                            site
                        }
                        _ => return None,
                    }
                }
                (Service::CodeBuild, Some(properties)) => {
                    let object = calls.options_object(properties, site)?;
                    let value = literal_property(object, "badge", source)??;
                    (value.kind() == "true").then_some(value)?
                }
                _ => return None,
            };
            Some(rule.finding(
                location(path, anchor, source),
                vec![location(path, constructor, source)],
            ))
        })
        .collect()
}

fn constructor_finding<'tree>(
    site: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(&'static Rule, Node<'tree>, Node<'tree>)> {
    let constructor = site.child_by_field_name("constructor")?;
    let (service, generation, name) = cdk_export(constructor, calls, writes)?;
    let (property, rule) = match (service, generation, name) {
        (Service::Sqs, _, "Queue") => ("encryption", &UNENCRYPTED),
        (Service::CodeBuild, Generation::V2, "Project" | "PipelineProject") => {
            ("visibility", &PUBLIC_BUILDS)
        }
        (Service::S3, _, "Bucket") => ("enforceSSL", &SSL_DISABLED),
        _ => return None,
    };
    let arguments: Vec<_> = children(site.child_by_field_name("arguments")?)
        .filter(|argument| !argument.is_extra())
        .collect();
    let [scope, id, properties] = arguments.as_slice() else {
        return None;
    };
    if scope.kind() == "spread_element" || id.kind() == "spread_element" {
        return None;
    }
    let object = calls.options_object(*properties, site)?;
    let value = literal_property(object, property, source)??;
    let recognized = match service {
        Service::Sqs => {
            enum_member(value, calls, writes)
                == Some((service, generation, "QueueEncryption", "UNENCRYPTED"))
        }
        Service::CodeBuild => {
            enum_member(value, calls, writes)
                == Some((service, generation, "ProjectVisibility", "PUBLIC_READ"))
        }
        Service::S3 => value.kind() == "false",
    };
    recognized.then_some((rule, value, constructor))
}

fn grant_finding<'tree>(
    site: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(&'static Rule, Node<'tree>, Node<'tree>)> {
    let function = site.child_by_field_name("function")?;
    let (receiver, method) = calls.member(function)?;
    if method != "grantPublicAccess" {
        return None;
    }
    let binding = calls.unique_reference_binding(receiver)?;
    if writes.member_changed(binding, |name| name == method) {
        return None;
    }
    let bucket = calls.stable_initializer(receiver, writes)?;
    if bucket.kind() != "new_expression" {
        return None;
    }
    let constructor = bucket.child_by_field_name("constructor")?;
    let (Service::S3, generation, "Bucket") = cdk_export(constructor, calls, writes)? else {
        return None;
    };
    let (module, _) = Service::S3.modules(generation);
    (!writes.export_member_changed(&[module], "Bucket", |name| name == "prototype")).then_some((
        &PUBLIC_GRANT,
        site,
        constructor,
    ))
}

fn enum_member<'tree, 'source>(
    value: Node<'tree>,
    calls: &NodeCalls<'tree, 'source>,
    writes: &BindingWrites<'_>,
) -> Option<(Service, Generation, &'source str, &'source str)> {
    let (receiver, member) = calls.member(value)?;
    if calls
        .unique_reference_binding(receiver)
        .is_some_and(|binding| writes.member_changed(binding, |name| name == member))
    {
        return None;
    }
    let (service, generation, export) = cdk_export(receiver, calls, writes)?;
    let (module, _) = service.modules(generation);
    (!writes.export_member_changed(&[module], export, |name| name == member))
        .then_some((service, generation, export, member))
}

fn cdk_export<'tree, 'source>(
    expression: Node<'tree>,
    calls: &NodeCalls<'tree, 'source>,
    writes: &BindingWrites<'_>,
) -> Option<(Service, Generation, &'source str)> {
    let (service, generation, export) =
        if let Some((module, export)) = calls.stable_api_reference(expression, MODULES, writes) {
            let (service, generation) = match module {
                "@aws-cdk/aws-sqs" => (Service::Sqs, Generation::V1),
                "aws-cdk-lib/aws-sqs" => (Service::Sqs, Generation::V2),
                "@aws-cdk/aws-s3" => (Service::S3, Generation::V1),
                "aws-cdk-lib/aws-s3" => (Service::S3, Generation::V2),
                "@aws-cdk/aws-codebuild" => (Service::CodeBuild, Generation::V1),
                "aws-cdk-lib/aws-codebuild" => (Service::CodeBuild, Generation::V2),
                _ => return None,
            };
            (service, generation, export)
        } else {
            let (ROOT, namespace, export) =
                calls.stable_api_export_member(expression, MODULES, writes)?
            else {
                return None;
            };
            let service = match namespace {
                "aws_sqs" => Service::Sqs,
                "aws_s3" => Service::S3,
                "aws_codebuild" => Service::CodeBuild,
                _ => return None,
            };
            (service, Generation::V2, export)
        };
    let (module, namespace) = service.modules(generation);
    // CDK v2 exposes the same service through the root package and service subpath.
    // The write tracker records nested writes at the first known export.
    let subpath_write = writes.namespace_member_changed(&[module], |name| name == export);
    let root_write = generation == Generation::V2
        && (writes.namespace_member_changed(&[ROOT], |name| name == namespace)
            || writes.export_member_changed(&[ROOT], namespace, |name| name == export));
    (!subpath_write && !root_write).then_some((service, generation, export))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    fn findings(source: &str) -> Vec<AgentFinding> {
        let tree = parser_for(Language::TypeScript)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        inspect("stack.ts", source, tree.root_node())
    }

    #[test]
    fn reports_only_resolved_cdk_declarations_and_grants() {
        let source = r#"import * as cdk from "aws-cdk-lib";
import { aws_codebuild as build } from "aws-cdk-lib";
import { Bucket as Storage } from "aws-cdk-lib/aws-s3";
import { Queue as LegacyQueue, QueueEncryption as LegacyEncryption } from "@aws-cdk/aws-sqs";
new cdk.aws_sqs.Queue(scope, "Disabled", { encryption: cdk.aws_sqs.QueueEncryption.UNENCRYPTED });
new LegacyQueue(scope, "Legacy", { encryption: LegacyEncryption.UNENCRYPTED });
new LegacyQueue(scope, "Default");
new LegacyQueue(scope, "ForeignEnum", { encryption: cdk.aws_sqs.QueueEncryption.UNENCRYPTED });
new build.PipelineProject(scope, "Public", { visibility: build.ProjectVisibility.PUBLIC_READ });
new build.PipelineProject(scope, "Badge", { badge: true });
const verified = new Storage(scope, "Direct", { enforceSSL: false });
verified.grantPublicAccess();
const imported = Storage.fromBucketName(scope, "Imported", "other");
imported.grantPublicAccess();
const changed = new Storage(scope, "Changed");
const alias = changed;
alias.grantPublicAccess = () => {};
changed.grantPublicAccess();
const overrideProps = { enforceSSL: false, ...externalProps };
new Storage(scope, "Opaque", overrideProps);
"#;
        let findings = findings(source);
        let results: Vec<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            results,
            [
                (5, UNENCRYPTED.id),
                (6, UNENCRYPTED.id),
                (9, PUBLIC_BUILDS.id),
                (11, SSL_DISABLED.id),
                (12, PUBLIC_GRANT.id),
            ]
        );
    }

    #[test]
    fn policy_requires_resolved_options_and_distinguishes_build_badges() {
        let source = r#"import { Bucket as Store, BucketEncryption } from "aws-cdk-lib/aws-s3";
import { aws_codebuild as build } from "aws-cdk-lib";
new Store(scope, "Missing");
new Store(scope, "Named", { versioned: true });
new Store(scope, "Disabled", { encryption: BucketEncryption.UNENCRYPTED });
new Store(scope, "Managed", { encryption: BucketEncryption.S3_MANAGED });
new Store(scope, "Key", { encryptionKey: managedKey });
new Store(scope, "External", props);
new Store(scope, "Spread", { ...props });
new build.Project(scope, "Badge", { badge: true });
new build.PipelineProject(scope, "PipelineBadge", { badge: true });
new build.Project(scope, "Private", { badge: false });
function custom(Store: MyBucket) { new Store(scope, "Local"); }
"#;
        let tree = parser_for(Language::TypeScript)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let root = tree.root_node();
        let findings = inspect_policy("stack.ts", source, root, true, true);
        let results: Vec<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            results,
            [
                (3, EXPLICIT_BUCKET_ENCRYPTION.id),
                (4, EXPLICIT_BUCKET_ENCRYPTION.id),
                (5, EXPLICIT_BUCKET_ENCRYPTION.id),
                (10, CODEBUILD_BADGE.id),
                (11, CODEBUILD_BADGE.id),
            ]
        );
        assert!(inspect_policy("stack.ts", source, root, false, false).is_empty());
    }

    #[test]
    fn abstains_for_bucket_prototype_and_cross_package_enum_writes() {
        let source = r#"import { aws_sqs as sqs, aws_codebuild as build } from "aws-cdk-lib";
import { Queue, QueueEncryption } from "aws-cdk-lib/aws-sqs";
import * as buildSubpath from "aws-cdk-lib/aws-codebuild";
import { Bucket } from "aws-cdk-lib/aws-s3";
sqs.QueueEncryption.UNENCRYPTED = sqs.QueueEncryption.SQS_MANAGED;
new Queue(scope, "Unknown", { encryption: QueueEncryption.UNENCRYPTED });
buildSubpath.ProjectVisibility.PUBLIC_READ = buildSubpath.ProjectVisibility.PRIVATE;
new build.Project(scope, "Unknown", { visibility: build.ProjectVisibility.PUBLIC_READ });
Bucket.prototype.grantPublicAccess = () => {};
const storage = new Bucket(scope, "Replaced");
storage.grantPublicAccess();
"#;
        assert!(findings(source).is_empty());
    }
}
