use std::collections::BTreeMap;

use tree_sitter::Node;

use super::module_context::direct_reference;
use super::syntax::{Resource, Source};

pub(super) const BUCKET: &str = "aws_s3_bucket";

pub(super) struct Owner {
    name: Option<String>,
    provider_scope: Option<ProviderScope>,
    pub(super) singleton: bool,
}

#[derive(PartialEq, Eq)]
pub(super) struct ProviderScope {
    provider: String,
    region: Option<String>,
}

pub(super) enum Target {
    Reference(String),
    Name(String, ProviderScope),
}

impl Owner {
    pub(super) fn new(source: &Source<'_>, resource: &Resource<'_>) -> Self {
        Self {
            name: source
                .field(resource.body, "bucket")
                .and_then(|field| source.string(field.value)),
            provider_scope: provider_scope(source, resource.body),
            singleton: !source.has_field(resource.body, "count")
                && !source.has_field(resource.body, "for_each"),
        }
    }
}

impl Target {
    pub(super) fn from_resource(source: &Source<'_>, resource: &Resource<'_>) -> Option<Self> {
        let field = source.field(resource.body, "bucket")?;
        let target = if let Some(name) = source.string(field.value) {
            if name.is_empty() {
                return None;
            }
            Self::Name(name, provider_scope(source, resource.body)?)
        } else {
            let expression = source.reference_text(field.value)?;
            let ("aws_s3_bucket", name, "id" | "bucket") = direct_reference(&expression)? else {
                return None;
            };
            Self::Reference(name.into())
        };
        Some(target)
    }

    pub(super) fn resolve<'a, T>(
        &self,
        buckets: &'a BTreeMap<String, T>,
        owner: impl Fn(&T) -> &Owner,
    ) -> Option<&'a str> {
        match self {
            Self::Reference(label) => {
                let (key, bucket) = buckets.get_key_value(label)?;
                owner(bucket).singleton.then_some(key.as_str())
            }
            Self::Name(name, scope) => {
                let mut matched = buckets.iter().filter(|(_, bucket)| {
                    let bucket = owner(bucket);
                    bucket.name.as_ref() == Some(name)
                        && bucket.provider_scope.as_ref() == Some(scope)
                });
                let (label, first) = matched.next()?;
                (matched.next().is_none() && owner(first).singleton).then_some(label.as_str())
            }
        }
    }

    pub(super) fn could_refer_to(&self, label: &str, owner: &Owner) -> bool {
        match self {
            Self::Reference(target) => target == label,
            Self::Name(target, _) => owner.name.as_ref().is_none_or(|name| name == target),
        }
    }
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
