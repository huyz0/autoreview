use std::collections::{BTreeMap, BTreeSet};

use super::super::{
    inventory::{Id, Inventory, Resource},
    location,
    rules::{HELM_DEFAULT, HELM_NONDETERMINISM, HELM_OVERRIDE},
    Review,
};
use crate::analyzers::artifact_policy::EvidenceSite;
use anyhow::Result;
use autoreview_schema::Side;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::analyzers::kubernetes_release) struct Probe {
    site: EvidenceSite,
    resource: Id,
    field: String,
    observation: Observation,
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Observation {
    Default {
        supplied: Value,
        fallback: Value,
        rendered: Value,
    },
    Override {
        supported: bool,
        schema_accepted: bool,
        toggled_value_digest: String,
        default_field_digest: String,
        overridden_field_digest: String,
    },
    RepeatRender {
        function: String,
        first: RenderSample,
        second: RenderSample,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RenderSample {
    input_digest: String,
    field_digest: String,
}

impl Probe {
    pub fn touches(&self, paths: &BTreeSet<&str>) -> bool {
        std::iter::once(&self.site.at)
            .chain(&self.site.related)
            .any(|span| paths.contains(span.path.as_str()))
    }
}

pub(in crate::analyzers::kubernetes_release) fn validate(probes: &[Probe]) -> Result<()> {
    let mut keys = BTreeSet::new();
    for probe in probes {
        anyhow::ensure!(
            !probe.site.id.trim().is_empty()
                && probe.site.at.valid()
                && probe.site.related.iter().all(|span| span.valid())
                && probe.field.starts_with('/'),
            "invalid Helm evidence probe source or field"
        );
        anyhow::ensure!(
            keys.insert(probe.site.id.as_str()),
            "duplicate Helm evidence probe ID"
        );
        anyhow::ensure!(
            probe.observation.valid(),
            "invalid Helm evidence probe values or digests"
        );
    }
    Ok(())
}

impl Observation {
    fn valid(&self) -> bool {
        match self {
            Self::Default {
                supplied,
                fallback,
                rendered,
            } => [supplied, fallback, rendered]
                .iter()
                .all(|value| !value.is_array() && !value.is_object()),
            Self::Override {
                toggled_value_digest,
                default_field_digest,
                overridden_field_digest,
                ..
            } => [
                toggled_value_digest,
                default_field_digest,
                overridden_field_digest,
            ]
            .iter()
            .all(|digest| fingerprint(digest)),
            Self::RepeatRender {
                function,
                first,
                second,
            } => {
                !function.trim().is_empty()
                    && [first, second].iter().all(|sample| {
                        fingerprint(&sample.input_digest) && fingerprint(&sample.field_digest)
                    })
            }
        }
    }

    fn replaces_default(&self) -> bool {
        matches!(self, Self::Default { supplied, fallback, rendered }
            if (supplied.as_bool() == Some(false) || supplied.as_f64() == Some(0.0))
                && supplied != rendered && fallback == rendered)
    }

    fn accepted_override(&self) -> Option<(&str, bool)> {
        match self {
            Self::Override {
                supported: true,
                schema_accepted: true,
                toggled_value_digest,
                default_field_digest,
                overridden_field_digest,
            } => Some((
                toggled_value_digest,
                default_field_digest != overridden_field_digest,
            )),
            _ => None,
        }
    }

    fn changes_on_repeat(&self) -> bool {
        let Self::RepeatRender {
            function,
            first,
            second,
        } = self
        else {
            return false;
        };
        matches!(
            function.as_str(),
            "now"
                | "randAlphaNum"
                | "randAlpha"
                | "randNumeric"
                | "randAscii"
                | "randBytes"
                | "randInt"
                | "uuidv4"
                | "genCA"
                | "genSelfSignedCert"
                | "genSignedCert"
                | "genPrivateKey"
        ) && first.input_digest == second.input_digest
            && first.field_digest != second.field_digest
    }
}

fn fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|ch| ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch))
}

pub(super) fn compare_probes(
    before: &Inventory<'_>,
    after: &Inventory<'_>,
    review: &mut Review<'_>,
) {
    let scope = review.scope;
    let old = scope
        .before
        .helm_probes
        .iter()
        .map(|probe| (probe.site.id.as_str(), probe))
        .collect::<BTreeMap<_, _>>();
    for probe in &scope.after.helm_probes {
        let Some(resource) = after
            .get(&probe.resource)
            .filter(|resource| resource.managed_by(&scope.release))
        else {
            continue;
        };
        let prior = old
            .get(probe.site.id.as_str())
            .copied()
            .filter(|prior| prior.resource == probe.resource && prior.field == probe.field);
        compare_probe(probe, prior, before.get(&probe.resource), resource, review);
    }
}

fn compare_probe(
    probe: &Probe,
    prior: Option<&Probe>,
    old: Option<&Resource>,
    resource: &Resource,
    review: &mut Review<'_>,
) {
    let observation = &probe.observation;
    let rule = if observation.replaces_default()
        && !prior.is_some_and(|prior| prior.observation.replaces_default())
        && matches!(observation, Observation::Default { rendered, .. } if resource.object.pointer(&probe.field) == Some(rendered))
    {
        (&HELM_DEFAULT, "The supplied false or zero reaches Helm default, which renders its fallback in this field.")
    } else if override_lost(probe, prior) && old.is_some() {
        (&HELM_OVERRIDE, "The same supported override remains accepted, but the rendered field no longer changes when the value is supplied.")
    } else if sensitive_render_field(probe)
        && resource.field(&probe.field).is_string()
        && observation.changes_on_repeat()
        && !prior.is_some_and(|prior| prior.observation.changes_on_repeat())
    {
        (&HELM_NONDETERMINISM, "Two renders with identical inputs produce different fingerprints for this Secret value or pod checksum.")
    } else {
        return;
    };
    let mut related: Vec<_> = probe
        .site
        .related
        .iter()
        .map(|span| location(span, Side::New))
        .collect();
    related.push(resource.site(&probe.field, Side::New));
    if let Some(prior) = prior {
        related.push(location(&prior.site.at, Side::Old));
    }
    review.report(
        rule.0,
        location(&probe.site.at, Side::New),
        related,
        rule.1.into(),
    );
}

fn override_lost(probe: &Probe, prior: Option<&Probe>) -> bool {
    let Some((new_value, false)) = probe.observation.accepted_override() else {
        return false;
    };
    prior.and_then(|prior| prior.observation.accepted_override()) == Some((new_value, true))
}

fn sensitive_render_field(probe: &Probe) -> bool {
    if probe.resource.group.is_empty() && probe.resource.kind == "Secret" {
        return ["/data/", "/stringData/"]
            .iter()
            .any(|prefix| probe.field.starts_with(prefix));
    }
    probe.resource.group == "apps"
        && matches!(
            probe.resource.kind.as_str(),
            "Deployment" | "StatefulSet" | "DaemonSet"
        )
        && probe
            .field
            .starts_with("/spec/template/metadata/annotations/checksum~1")
}
