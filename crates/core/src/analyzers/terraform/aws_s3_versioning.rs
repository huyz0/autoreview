use std::collections::BTreeMap;

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::module_context::direct_reference;
use super::syntax::{Resource, Source};
use super::{location, resource_finding, Rule, TOOL};

pub(in crate::analyzers) const S3_VERSIONING_NOT_ENABLED: Rule = Rule {
    id: "terraform-aws-s3-bucket-versioning-not-enabled",
    category: "security",
    subcategory: "data-protection.recovery",
    tool: TOOL,
    title: "S3 configuration declares versioning disabled or suspended",
    reference: "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html",
    enabled_by: "artifactChecks.terraformS3VersioningRequired",
};

#[derive(Default)]
pub(super) struct Module {
    buckets: BTreeMap<String, Bucket>,
    configurations: BTreeMap<String, Option<Versioning>>,
    duplicate_address: bool,
}

struct Bucket {
    name: Option<String>,
    provider_scope: Option<ProviderScope>,
    declaration: Location,
    inline: bool,
    object_lock: bool,
    singleton: bool,
    finding: Option<AgentFinding>,
    selected: bool,
}

struct Versioning {
    target: Target,
    finding: Option<AgentFinding>,
    selected: bool,
}

enum Target {
    Reference(String),
    Name(String, ProviderScope),
}

#[derive(PartialEq, Eq)]
struct ProviderScope {
    provider: String,
    region: Option<String>,
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(kind, "aws_s3_bucket" | "aws_s3_bucket_versioning")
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
        if !relates_to(kind) {
            return;
        }
        let Some(label) = source.key_name(resource.name) else {
            return;
        };
        if kind == "aws_s3_bucket" {
            let bucket = bucket(path, source, resource, selected);
            self.duplicate_address |= self.buckets.insert(label, bucket).is_some();
        } else {
            self.duplicate_address |= self
                .configurations
                .insert(label, configuration(path, source, resource, selected))
                .is_some();
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        !self.duplicate_address
            && (self.buckets.values().any(|bucket| bucket.selected)
                || self
                    .configurations
                    .values()
                    .flatten()
                    .any(|config| config.finding.is_some()))
    }

    pub(super) fn findings(self) -> Vec<AgentFinding> {
        if self.duplicate_address {
            return Vec::new();
        }
        let mut configurations = BTreeMap::<String, Vec<Versioning>>::new();
        for versioning in self.configurations.into_values().flatten() {
            if let Some(label) = bucket_label(&self.buckets, &versioning.target) {
                configurations
                    .entry(label.to_owned())
                    .or_default()
                    .push(versioning);
            }
        }
        let mut findings = Vec::new();
        for (label, bucket) in self.buckets {
            if bucket.object_lock {
                continue;
            }
            match configurations.remove(&label) {
                None if bucket.selected => findings.extend(bucket.finding),
                Some(mut candidates) if !bucket.inline => {
                    if let [candidate] = candidates.as_mut_slice() {
                        if !bucket.selected && !candidate.selected {
                            continue;
                        }
                        if let Some(mut finding) = candidate.finding.take() {
                            finding
                                .related_locations
                                .get_or_insert_default()
                                .push(bucket.declaration);
                            findings.push(finding);
                        }
                    }
                }
                _ => {}
            }
        }
        findings
    }
}

fn bucket(path: &str, source: &Source<'_>, resource: &Resource<'_>, selected: bool) -> Bucket {
    let inline = source.complete_blocks(resource.body, "versioning");
    let object_lock = source.has_field(resource.body, "object_lock_enabled")
        && source
            .field(resource.body, "object_lock_enabled")
            .is_none_or(|lock| {
                !source.is_null(lock.value) && source.coerced_boolean(lock.value) != Some(false)
            });
    let object_lock = object_lock
        || !source
            .complete_blocks(resource.body, "object_lock_configuration")
            .is_some_and(|blocks| blocks.is_empty());
    let singleton =
        !source.has_field(resource.body, "count") && !source.has_field(resource.body, "for_each");
    let finding = if singleton {
        inline.as_deref().and_then(|blocks| match blocks {
            [block] => source.field(*block, "enabled"),
            _ => None,
        }).filter(|field| source.coerced_boolean(field.value) == Some(false)).map(|field| {
            resource_finding(
                &S3_VERSIONING_NOT_ENABLED, path, resource, field.site,
                "versioning.enabled = false",
                "The legacy inline setting declares versioning disabled. Set enabled to true or migrate the inline block to an Enabled aws_s3_bucket_versioning resource.",
            )
        })
    } else {
        None
    };
    Bucket {
        name: source
            .field(resource.body, "bucket")
            .and_then(|field| source.string(field.value)),
        provider_scope: provider_scope(source, resource.body),
        declaration: location(path, resource.site, "Managed S3 bucket"),
        inline: inline.is_none_or(|blocks| !blocks.is_empty()),
        object_lock,
        singleton,
        finding,
        selected,
    }
}

fn configuration(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    selected: bool,
) -> Option<Versioning> {
    let field = source.field(resource.body, "bucket")?;
    let target = if let Some(name) = source.string(field.value) {
        if name.is_empty() {
            return None;
        }
        Target::Name(name, provider_scope(source, resource.body)?)
    } else {
        let expression = source.reference_text(field.value)?;
        let ("aws_s3_bucket", name, "id" | "bucket") = direct_reference(&expression)? else {
            return None;
        };
        Target::Reference(name.into())
    };
    let blocks = source.complete_blocks(resource.body, "versioning_configuration");
    let finding = blocks.as_deref().and_then(|blocks| match blocks {
        [block] => source.field(*block, "status"),
        _ => None,
    }).and_then(|status| {
        let (snippet, message) = match source.string(status.value)?.as_str() {
            "Suspended" => (
                "versioning_configuration.status = Suspended",
                "This setting suspends creation of new S3 object versions. Set status to Enabled to meet the repository's versioning policy.",
            ),
            "Disabled" => (
                "versioning_configuration.status = Disabled",
                "This setting declares the bucket unversioned. Set status to Enabled to meet the repository's versioning policy.",
            ),
            _ => return None,
        };
        if source.has_field(resource.body, "count") || source.has_field(resource.body, "for_each") {
            return None;
        }
        let mut finding = resource_finding(
            &S3_VERSIONING_NOT_ENABLED, path, resource, status.site, snippet, message,
        );
        finding.related_locations.get_or_insert_default()
            .push(location(path, field.site, "Versioning bucket reference"));
        Some(finding)
    });
    Some(Versioning {
        target,
        finding,
        selected,
    })
}

fn bucket_label<'a>(buckets: &'a BTreeMap<String, Bucket>, target: &Target) -> Option<&'a str> {
    if let Target::Reference(label) = target {
        let (key, bucket) = buckets.get_key_value(label)?;
        return bucket.singleton.then_some(key.as_str());
    }
    let Target::Name(name, scope) = target else {
        return None;
    };
    let mut matching = buckets.iter().filter(|(_, bucket)| {
        bucket.name.as_ref() == Some(name) && bucket.provider_scope.as_ref() == Some(scope)
    });
    let (label, bucket) = matching.next()?;
    (matching.next().is_none() && bucket.singleton).then_some(label.as_str())
}

fn provider_scope(source: &Source<'_>, body: Node<'_>) -> Option<ProviderScope> {
    let provider = match source.field(body, "provider") {
        Some(field) => source
            .string(field.value)
            .or_else(|| source.reference_text(field.value))?,
        None if !source.has_field(body, "provider") => "aws".into(),
        None => return None,
    };
    let provider = if provider.trim() == "aws" {
        "aws".into()
    } else {
        let (name, alias) = provider.split_once('.')?;
        let alias = alias.trim();
        if name.trim() != "aws"
            || alias.is_empty()
            || !alias
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
        {
            return None;
        }
        format!("aws.{alias}")
    };
    let region = match source.field(body, "region") {
        Some(field) if source.is_null(field.value) => None,
        Some(field) => Some(source.string(field.value)?),
        None if !source.has_field(body, "region") => None,
        None => return None,
    };
    Some(ProviderScope { provider, region })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::{run, run_with_s3_versioning};

    #[test]
    fn s3_versioning_policy_resolves_unique_bucket_settings_across_files() {
        let hcl = r#"resource "aws_s3_bucket" "legacy" {
  versioning {
    enabled = false # expected
  }
}
resource "aws_s3_bucket" "app" { bucket = "static-app" }
resource "aws_s3_bucket" "logs" { bucket = "static-logs" }
resource "aws_s3_bucket" "enabled" { bucket = "static-enabled" }
resource "aws_s3_bucket" "dynamic" { bucket = "static-dynamic" }
resource "aws_s3_bucket" "competing" { bucket = "static-competing" }
resource "aws_s3_bucket" "orphan" { bucket = "static-unmanaged" }
resource "aws_s3_bucket" "inline_conflict" {
  versioning { enabled = false }
}
resource "aws_s3_bucket" "duplicate_inline" {
  versioning { enabled = false }
  versioning {}
}
resource "aws_s3_bucket" "locked" { object_lock_enabled = true }
resource "aws_s3_bucket" "quoted_lock" { object_lock_enabled = "true" }
resource "aws_s3_bucket" "dynamic_lock" { object_lock_enabled = var.lock }
resource "aws_s3_bucket" "indexed" { count = 0 }
resource "aws_s3_bucket" "other_partition" {
  bucket = "static-other-partition"
  provider = aws.other
}
resource "aws_s3_bucket" "other_region" {
  bucket = "static-other-region"
  region = "cn-north-1"
}
"#;
        let json = r#"{
  "resource": {
    "aws_s3_bucket_versioning": {
      "by_ref": {"bucket":"${aws_s3_bucket.app.id}","versioning_configuration":[{"status":"Suspended"}]},
      "by_name": {"bucket":"static-logs","versioning_configuration":{"status":"Disabled"}},
      "enabled": {"bucket":"${aws_s3_bucket.enabled.bucket}","versioning_configuration":[{"status":"Enabled"}]},
      "dynamic": {"bucket":"${aws_s3_bucket.dynamic.id}","versioning_configuration":[{"status":"${var.status}"}]},
      "first": {"bucket":"${aws_s3_bucket.competing.id}","versioning_configuration":[{"status":"Suspended"}]},
      "second": {"bucket":"static-competing","versioning_configuration":[{"status":"Enabled"}]},
      "external": {"bucket":"external-bucket","versioning_configuration":[{"status":"Suspended"}]},
      "indirect": {"bucket":"${module.bucket.name}","versioning_configuration":[{"status":"Suspended"}]},
      "not_a_bucket_name": {"bucket":"${aws_s3_bucket.orphan.arn}","versioning_configuration":[{"status":"Suspended"}]},
      "bad_array": {"bucket":"${aws_s3_bucket.orphan.id}","versioning_configuration":[{"status":"Suspended"},null]},
      "inline_conflict": {"bucket":"${aws_s3_bucket.inline_conflict.id}","versioning_configuration":[{"status":"Enabled"}]},
      "locked": {"bucket":"${aws_s3_bucket.locked.id}","versioning_configuration":[{"status":"Suspended"}]},
      "indexed": {"bucket":"${aws_s3_bucket.indexed[0].id}","versioning_configuration":[{"status":"Suspended"}]},
      "child_bucket": {"bucket":"${aws_s3_bucket.child.id}","versioning_configuration":[{"status":"Suspended"}]},
      "quoted_lock": {"bucket":"${aws_s3_bucket.quoted_lock.id}","versioning_configuration":[{"status":"Suspended"}]},
      "dynamic_lock": {"bucket":"${aws_s3_bucket.dynamic_lock.id}","versioning_configuration":[{"status":"Disabled"}]},
      "other_partition": {"bucket":"static-other-partition","versioning_configuration":[{"status":"Disabled"}]},
      "other_region": {"bucket":"static-other-region","versioning_configuration":[{"status":"Disabled"}]}
    }
  }
}
"#;
        let child = r#"resource "aws_s3_bucket" "child" { bucket = "static-child" }"#;
        let override_setting = r#"resource "aws_s3_bucket_versioning" "by_ref" {
  versioning_configuration { status = "Enabled" }
}
"#;
        let directory = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("buckets.tf", hcl),
            ("versioning.tf.json", json),
            ("child/buckets.tf", child),
            ("override/buckets.tf", hcl),
            ("override/versioning.tf.json", json),
            ("override/backup_override.tf", override_setting),
        ] {
            let path = directory.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let paths = ["buckets.tf".to_owned(), "versioning.tf.json".to_owned()];
        let summary = |review: super::super::Review| {
            assert!(review.coverage.is_empty(), "{:?}", review.coverage);
            let mut hits = review
                .findings
                .into_iter()
                .filter(|finding| {
                    finding.source.rule_id.as_deref() == Some(S3_VERSIONING_NOT_ENABLED.id)
                })
                .map(|finding| (finding.location.path, finding.location.range.start_line))
                .collect::<Vec<_>>();
            hits.sort_unstable();
            hits
        };
        assert!(summary(run(directory.path(), &paths, |_| true).unwrap()).is_empty());
        assert!(summary(
            run_with_s3_versioning(directory.path(), &paths, |c| c == "correctness", true).unwrap()
        )
        .is_empty());
        let check = |paths: &[String]| {
            summary(
                run_with_s3_versioning(directory.path(), paths, |c| c == "security", true).unwrap(),
            )
        };
        let expected = [
            ("buckets.tf".to_owned(), 3),
            ("versioning.tf.json".to_owned(), 4),
            ("versioning.tf.json".to_owned(), 5),
        ];
        assert_eq!(check(&paths), expected);
        assert_eq!(check(&paths[..1]), expected);
        assert_eq!(check(&paths[1..]), expected[1..]);
        assert!(check(&["override/versioning.tf.json".to_owned()]).is_empty());
    }
}
