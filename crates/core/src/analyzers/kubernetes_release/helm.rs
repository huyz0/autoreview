mod probes;

use std::collections::{BTreeMap, BTreeSet};

use autoreview_schema::Side;

use super::{
    configuration::{contains_config, pod_references, Reference},
    inventory::{list, Id, Inventory, Resource},
    rules::{HELM_DUPLICATE, HELM_HOOK, HELM_STATE},
    Review,
};
pub(super) use probes::{validate, Probe};

pub(super) fn check(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    probes::compare_probes(before, after, review);
    stateful_replacements(before, after, review);
    hook_dependencies(before, after, review);
    duplicate_identities(before, after, review);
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
        let events: Vec<_> = hook
            .hook_events()
            .filter(|event| matches!(*event, "pre-install" | "pre-upgrade"))
            .collect();
        if events.is_empty() {
            continue;
        }
        for reference in unique_requirements(hook, id) {
            for &event in &events {
                compare_hook_dependency((before, after), (id, hook), event, &reference, review);
            }
        }
    }
}

fn compare_hook_dependency(
    (before, after): (&Inventory<'_>, &Inventory<'_>),
    (id, hook): (&Id, &Resource),
    event: &str,
    reference: &Reference,
    review: &mut Review<'_>,
) {
    let scope = review.scope;
    let Some(config) = after.get(&reference.id) else {
        return;
    };
    if !config.managed_by(&scope.release)
        || config.hook_events().next().is_some()
        || !contains_config(config, reference)
    {
        return;
    }
    if !scope.contracts.complete_configuration {
        if hook.touches(review.changed) || config.touches(review.changed) {
            review.incomplete(
                &HELM_HOOK,
                "a hook dependency requires complete preceding configuration and hooks",
            );
        }
        return;
    }
    if configuration_precedes_hook(before, after, event, reference, &scope.release)
        || preexisting_install_dependency(before, id, reference, event)
    {
        return;
    }
    review.report(&HELM_HOOK, hook.site(&reference.field, Side::New), config.proof("/data", Side::New), format!("The {event} hook {} requires configuration from {} {}, which becomes available only when ordinary release manifests are applied.", id.name, reference.id.kind, reference.id.name));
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
