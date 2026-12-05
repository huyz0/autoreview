use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use autoreview_schema::Side;
use serde::Deserialize;
use serde_json::Value;

use super::{
    configuration::{contains_config, pod_references, Reference},
    inventory::{list, Id, Inventory, Resource},
    location,
    rules::{
        HELM_DEFAULT, HELM_DUPLICATE, HELM_HOOK, HELM_NONDETERMINISM, HELM_OVERRIDE, HELM_STATE,
    },
    Review,
};
use crate::analyzers::artifact_policy::EvidenceSite;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Probe {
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

pub(super) fn validate(probes: &[Probe]) -> Result<()> {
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
        match self {
            Self::Default {
                supplied,
                fallback,
                rendered,
            } => {
                (supplied.as_bool() == Some(false) || supplied.as_f64() == Some(0.0))
                    && supplied != rendered
                    && fallback == rendered
            }
            _ => false,
        }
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
        match self {
            Self::RepeatRender {
                function,
                first,
                second,
            } => {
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
            _ => false,
        }
    }
}

fn fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|ch| ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch))
}

pub(super) fn check(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    compare_probes(before, after, review);
    stateful_replacements(before, after, review);
    hook_dependencies(before, after, review);
    duplicate_identities(before, after, review);
}

fn compare_probes(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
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

fn stateful_replacements(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    let scope = review.scope;
    let old = stateful_by_logical_id(before, &scope.release, true);
    for (key, candidates) in stateful_by_logical_id(after, &scope.release, false) {
        let Some([(old_id, previous)]) = old.get(&key).map(Vec::as_slice) else {
            continue;
        };
        let [(new_id, resource)] = candidates.as_slice() else {
            continue;
        };
        if old_id == new_id
            || !after.candidates(old_id).is_empty()
            || !before.candidates(new_id).is_empty()
        {
            continue;
        }
        review.report(&HELM_STATE, resource.site("/metadata/name", Side::New), vec![previous.site("/metadata/name", Side::Old)], format!("The same chart resource changes {} identity from {}/{} to {}/{}. Verify how the new resource will retain or adopt the existing storage.", old_id.kind, old_id.namespace, old_id.name, new_id.namespace, new_id.name));
    }
}

type StatefulResources<'a> = BTreeMap<(&'a str, &'a str, &'a str), Vec<(&'a Id, &'a Resource)>>;

fn stateful_by_logical_id<'a>(
    inventory: &'a Inventory<'a>,
    release: &str,
    existing: bool,
) -> StatefulResources<'a> {
    let mut resources = BTreeMap::<_, Vec<_>>::new();
    for (id, resource) in inventory.unique() {
        let Some(logical) = &resource.logical_id else {
            continue;
        };
        if resource.managed_by(release) && persistent(id, resource, existing) {
            resources
                .entry((id.group.as_str(), id.kind.as_str(), logical.as_str()))
                .or_default()
                .push((id, resource));
        }
    }
    resources
}

fn persistent(id: &Id, resource: &Resource, existing: bool) -> bool {
    match (id.group.as_str(), id.kind.as_str()) {
        ("", "PersistentVolumeClaim") => {
            !existing
                || resource.field("/status/phase").as_str() == Some("Bound")
                || resource
                    .field("/spec/volumeName")
                    .as_str()
                    .is_some_and(|name| !name.is_empty())
        }
        ("apps", "StatefulSet") => !list(resource.field("/spec/volumeClaimTemplates")).is_empty(),
        _ => false,
    }
}

fn hook_dependencies(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    let scope = review.scope;
    for (id, hook) in after
        .unique()
        .filter(|(_, resource)| resource.managed_by(&scope.release))
    {
        for event in hook
            .hook_events()
            .filter(|event| matches!(*event, "pre-install" | "pre-upgrade"))
        {
            for reference in unique_requirements(hook, id) {
                let Some(config) = after.get(&reference.id) else {
                    continue;
                };
                if !config.managed_by(&scope.release)
                    || config.hook_events().next().is_some()
                    || !contains_config(config, &reference)
                {
                    continue;
                }
                if !scope.contracts.complete_configuration {
                    if hook.touches(review.changed) || config.touches(review.changed) {
                        review.incomplete(
                            &HELM_HOOK,
                            "a hook dependency requires complete preceding configuration and hooks",
                        );
                    }
                    continue;
                }
                if configuration_precedes_hook(before, after, event, &reference, &scope.release)
                    || preexisting_install_dependency(before, id, &reference, event)
                {
                    continue;
                }
                review.report(&HELM_HOOK, hook.site(&reference.field, Side::New), config.proof("/data", Side::New), format!("The {event} hook {} requires configuration from {} {}, which becomes available only when ordinary release manifests are applied.", id.name, reference.id.kind, reference.id.name));
            }
        }
    }
}

fn unique_requirements(hook: &Resource, id: &Id) -> Vec<Reference> {
    let mut seen = BTreeSet::new();
    pod_references(hook, id)
        .into_iter()
        .filter(|reference| seen.insert((reference.id.clone(), reference.key.clone())))
        .collect()
}

fn configuration_precedes_hook(
    before: &Inventory<'_>,
    after: &Inventory<'_>,
    event: &str,
    reference: &Reference,
    release: &str,
) -> bool {
    before.candidates(&reference.id).iter().any(|resource| {
        (event == "pre-upgrade" || !resource.managed_by(release))
            && contains_config(resource, reference)
    }) || after.candidates(&reference.id).iter().any(|resource| {
        // A same-event hook might supply this key. Its success, deletion and
        // relative weight need more proof before diagnosing the consumer.
        resource.hook_events().any(|phase| phase == event) && contains_config(resource, reference)
    })
}

fn preexisting_install_dependency(
    before: &Inventory<'_>,
    id: &Id,
    reference: &Reference,
    event: &str,
) -> bool {
    event == "pre-install"
        && before.get(id).is_some_and(|hook| {
            hook.hook_events().any(|phase| phase == event)
                && unique_requirements(hook, id)
                    .iter()
                    .any(|prior| prior.id == reference.id && prior.key == reference.key)
        })
        && before
            .get(&reference.id)
            .is_some_and(|resource| contains_config(resource, reference))
}

fn duplicate_identities(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    let scope = review.scope;
    for (id, candidates) in after.entries() {
        let same_release = |resource: &&Resource| {
            resource.managed_by(&scope.release) && resource.hook_events().next().is_none()
        };
        if before
            .candidates(id)
            .iter()
            .copied()
            .filter(same_release)
            .count()
            > 1
        {
            continue;
        }
        let candidates: Vec<_> = candidates.iter().copied().filter(same_release).collect();
        let Some((first, rest)) = candidates.split_first() else {
            continue;
        };
        let duplicates: Vec<_> = rest
            .iter()
            .filter(|other| {
                (other.at.path.as_str(), other.at.line) != (first.at.path.as_str(), first.at.line)
            })
            .map(|resource| resource.site("/metadata/name", Side::New))
            .collect();
        if !duplicates.is_empty() {
            review.report(
                &HELM_DUPLICATE,
                first.site("/metadata/name", Side::New),
                duplicates,
                format!(
                    "Multiple chart templates render {} {}/{} in the same release profile.",
                    id.kind, id.namespace, id.name
                ),
            );
        }
    }
}
