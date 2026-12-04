use std::collections::BTreeMap;

use autoreview_schema::{AgentFinding, Location};

use super::{
    aws_bucket_owner::{Owner, Target, BUCKET},
    location,
    resource_policy::manages_key_argument,
    syntax::{Resource, Source},
    Rule, TOOL,
};

const WRITER: &str = "aws_s3_bucket_object_lock_configuration";

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-aws-s3-bucket-object-lock-required",
    category: "security",
    subcategory: "data-protection.recovery",
    tool: TOOL,
    title: "Selected S3 bucket explicitly disables Object Lock",
    reference: "https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html",
    enabled_by: "artifactChecks.terraformPolicies.awsS3ObjectLock",
};

#[derive(Default)]
pub(super) struct Module {
    buckets: BTreeMap<String, Bucket>,
    writers: Vec<Option<Target>>,
    duplicate_bucket: bool,
}

struct Bucket {
    owner: Owner,
    finding: Option<(Location, Location)>,
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(kind, BUCKET | WRITER)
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
        if kind == BUCKET {
            let Some(label) = source.key_name(resource.name) else {
                return;
            };
            let owner = Owner::new(source, resource);
            let finding = if owner.singleton && selected {
                disabled_lock(source, resource).map(|setting| {
                    (
                        location(path, setting, "object_lock_enabled = false"),
                        location(path, resource.name, "Selected S3 bucket"),
                    )
                })
            } else {
                None
            };
            self.duplicate_bucket |= self
                .buckets
                .insert(label, Bucket { owner, finding })
                .is_some();
        } else if kind == WRITER {
            self.writers.push(Target::from_resource(source, resource));
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        !self.duplicate_bucket && self.buckets.values().any(|bucket| bucket.finding.is_some())
    }

    pub(super) fn findings(self) -> Vec<AgentFinding> {
        if self.duplicate_bucket {
            return Vec::new();
        }
        self.buckets
            .into_iter()
            .filter_map(|(label, bucket)| {
                let (setting, declaration) = bucket.finding?;
                if self.writers.iter().any(|writer| {
                    writer.as_ref().is_none_or(|target| target.could_refer_to(&label, &bucket.owner))
                }) {
                    return None;
                }
                let mut finding = RULE.finding(
                    &setting.path,
                    setting.range,
                    &setting.snippet,
                    "Enable Object Lock for this selected S3 bucket. Review versioning and retention settings before applying the change.".into(),
                );
                finding.related_locations = Some(vec![declaration]);
                Some(finding)
            })
            .collect()
    }
}

fn disabled_lock<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<tree_sitter::Node<'tree>> {
    let body = resource.body;
    if !source
        .complete_blocks(body, "object_lock_configuration")?
        .is_empty()
        || !manages_key_argument(source, body, "object_lock_enabled")?
    {
        return None;
    }
    let setting = source.field(body, "object_lock_enabled")?;
    (source.coerced_boolean(setting.value) == Some(false)).then_some(setting.site)
}
