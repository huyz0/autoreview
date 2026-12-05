use autoreview_schema::Side;
use serde_json::Value;

use super::{
    inventory::{
        api_group, list, map_matches, pod_template, selector_matches, Id, Inventory, Resource,
    },
    rules::{BLOCK_DRAIN, FOREIGN_SERVICE, HPA_REPLICAS, HPA_REQUEST},
    Review,
};

pub(super) fn check(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    let scope = review.scope;
    for (hpa_id, hpa) in after
        .unique()
        .filter(|(id, _)| id.group == "autoscaling" && id.kind == "HorizontalPodAutoscaler")
    {
        let Some(target) = scale_target(hpa_id, hpa) else {
            continue;
        };
        let (Some(old), Some(new)) = (before.get(&target), after.get(&target)) else {
            continue;
        };
        if new.managed_by(&scope.release) {
            let previous_hpa = before
                .get(hpa_id)
                .filter(|hpa| scale_target(hpa_id, hpa).as_ref() == Some(&target));
            replica_ownership(previous_hpa, hpa, &target, (old, new), review);
            utilization_requests(previous_hpa, hpa, &target, (old, new), review);
        }
    }
    for id in &scope.contracts.drain_workloads {
        disruption_budget(before, after, id, review);
    }
    service_backends(before, after, review);
}

fn scale_target(id: &Id, hpa: &Resource) -> Option<Id> {
    let target = hpa.field("/spec/scaleTargetRef");
    let (group, version) = api_group(target.get("apiVersion")?.as_str()?);
    let kind = target.get("kind")?.as_str()?;
    if group != "apps" || version != "v1" || !matches!(kind, "Deployment" | "StatefulSet") {
        return None;
    }
    Some(Id::new(
        group,
        kind,
        &id.namespace,
        target.get("name")?.as_str()?,
    ))
}

fn replica_ownership(
    previous_hpa: Option<&Resource>,
    hpa: &Resource,
    target: &Id,
    (before, after): (&Resource, &Resource),
    review: &mut Review<'_>,
) {
    let replicas = after.field("/spec/replicas");
    if replicas.as_u64().is_none()
        || (before.field("/spec/replicas") == replicas && previous_hpa.is_some())
    {
        return;
    }
    if !review.scope.contracts.reapply_replicas {
        review.incomplete(
            &HPA_REPLICAS,
            "whether release application writes spec.replicas has not been established",
        );
        return;
    }
    review.report(&HPA_REPLICAS, after.site("/spec/replicas", Side::New), vec![hpa.site("/spec/scaleTargetRef", Side::New)], format!("This release reapplies spec.replicas for {} {}, which is also the HPA target. Reapplying the release can reset the autoscaled replica count.", target.kind, target.name));
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Metric<'a> {
    resource: &'a str,
    container: Option<&'a str>,
}

fn metrics(hpa: &Resource) -> impl Iterator<Item = (usize, Metric<'_>)> {
    list(hpa.field("/spec/metrics"))
        .iter()
        .enumerate()
        .filter_map(|(index, metric)| {
            let (source, container) = match metric["type"].as_str()? {
                "Resource" => (&metric["resource"], None),
                "ContainerResource" => (
                    &metric["containerResource"],
                    Some(metric["containerResource"]["container"].as_str()?),
                ),
                _ => return None,
            };
            let resource = source["name"].as_str()?;
            (source["target"]["type"].as_str() == Some("Utilization")
                && matches!(resource, "cpu" | "memory"))
            .then_some((
                index,
                Metric {
                    resource,
                    container,
                },
            ))
        })
}

fn utilization_requests(
    previous: Option<&Resource>,
    hpa: &Resource,
    target: &Id,
    (old, new): (&Resource, &Resource),
    review: &mut Review<'_>,
) {
    let Some(previous) = previous else {
        return;
    };
    for (index, metric) in metrics(hpa) {
        if !metrics(previous).any(|(_, before)| before == metric)
            || !missing_requests(old, metric).is_empty()
        {
            continue;
        }
        let missing = missing_requests(new, metric);
        if missing.is_empty() {
            continue;
        }
        if !review.scope.contracts.hpa_requests_are_effective {
            review.incomplete(
                &HPA_REQUEST,
                "effective requests after API defaulting and admission were not supplied",
            );
            continue;
        }
        let site = format!("/spec/metrics/{index}");
        review.report(&HPA_REQUEST, new.site(&missing[0], Side::New), vec![hpa.site(&site, Side::New), old.site(&missing[0], Side::Old)], format!("The {} utilization metric targets {} {}, but the new pod template no longer supplies a positive request for every container measured by that metric.", metric.resource, target.kind, target.name));
    }
}

fn missing_requests(resource: &Resource, metric: Metric<'_>) -> Vec<String> {
    let spec = resource.field("/spec/template/spec");
    if metric.container.is_none()
        && positive_quantity(&spec["resources"]["requests"][metric.resource])
    {
        return Vec::new();
    }
    let mut missing = Vec::new();
    let mut matched = 0;
    for group in ["containers", "initContainers"] {
        for (index, container) in list(&spec[group]).iter().enumerate() {
            if group == "initContainers" && container["restartPolicy"].as_str() != Some("Always") {
                continue;
            }
            if metric
                .container
                .is_some_and(|target| container["name"].as_str() != Some(target))
            {
                continue;
            }
            matched += 1;
            if !positive_quantity(&container["resources"]["requests"][metric.resource]) {
                missing.push(format!(
                    "/spec/template/spec/{group}/{index}/resources/requests/{}",
                    metric.resource
                ));
            }
        }
    }
    if matched == 0 {
        missing.push("/spec/template/spec/containers".into());
    }
    missing
}

fn positive_quantity(value: &Value) -> bool {
    if let Some(number) = value.as_f64() {
        return number > 0.0;
    }
    let Some(value) = value.as_str() else {
        return false;
    };
    if let Ok(number) = value.parse::<f64>() {
        return number > 0.0;
    }
    let magnitude = value.trim_end_matches(|ch: char| ch.is_ascii_alphabetic());
    magnitude.parse::<f64>().is_ok_and(|value| value > 0.0)
}

fn disruption_budget(
    before: &Inventory<'_>,
    after: &Inventory<'_>,
    target: &Id,
    review: &mut Review<'_>,
) {
    if !review.scope.contracts.complete_workloads {
        review.incomplete(
            &BLOCK_DRAIN,
            "the drain requires a complete workload and disruption-budget inventory",
        );
        return;
    }
    let (Some(old), Some(new)) = (before.get(target), after.get(target)) else {
        return;
    };
    let Some((old_pdb, old_count)) = allowed_disruptions(before, target, old) else {
        return;
    };
    let Some((new_pdb, new_count)) = allowed_disruptions(after, target, new) else {
        return;
    };
    if old_count > 0 && new_count == 0 {
        review.report(&BLOCK_DRAIN, new_pdb.site("/spec", Side::New), vec![new.site("/spec/replicas", Side::New), old_pdb.site("/spec", Side::Old)], format!("At the defined minimum replica count for {} {}, this PDB permits zero healthy pod evictions during the planned drain.", target.kind, target.name));
    }
}

fn allowed_disruptions<'a>(
    inventory: &Inventory<'a>,
    target: &Id,
    resource: &Resource,
) -> Option<(&'a Resource, u64)> {
    if target.group != "apps" || !matches!(target.kind.as_str(), "Deployment" | "StatefulSet") {
        return None;
    }
    let labels = resource.field("/spec/template/metadata/labels");
    let mut budgets = inventory.unique().filter(|(id, pdb)| {
        id.namespace == target.namespace
            && id.group == "policy"
            && id.kind == "PodDisruptionBudget"
            && pdb.field("/apiVersion").as_str() == Some("policy/v1")
            && selector_matches(pdb.field("/spec/selector"), labels) == Some(true)
    });
    let (_, budget) = budgets.next()?;
    if budgets.next().is_some() || selects_another_workload(inventory, budget, target) {
        return None;
    }
    let min = minimum_replicas(inventory, target, resource)?;
    if min == 0 {
        return None;
    }
    let allowed = if budget.field("/spec/minAvailable").is_null() {
        count(budget.field("/spec/maxUnavailable"), min)?.min(min)
    } else {
        min.saturating_sub(count(budget.field("/spec/minAvailable"), min)?)
    };
    Some((budget, allowed))
}

fn selects_another_workload(inventory: &Inventory<'_>, budget: &Resource, target: &Id) -> bool {
    inventory.unique().any(|(id, candidate)| {
        if id == target || id.namespace != target.namespace {
            return false;
        }
        let Some(template) = pod_template(id) else {
            return false;
        };
        let labels = candidate.field(&format!("{template}/metadata/labels"));
        selector_matches(budget.field("/spec/selector"), labels) != Some(false)
    })
}

fn minimum_replicas(inventory: &Inventory<'_>, target: &Id, workload: &Resource) -> Option<u64> {
    let mut autoscalers = inventory.unique().filter(|(id, resource)| {
        id.kind == "HorizontalPodAutoscaler"
            && id.group == "autoscaling"
            && scale_target(id, resource).as_ref() == Some(target)
    });
    if let Some((_, hpa)) = autoscalers.next() {
        return autoscalers
            .next()
            .is_none()
            .then(|| hpa.field("/spec/minReplicas").as_u64().unwrap_or(1));
    }
    Some(workload.field("/spec/replicas").as_u64().unwrap_or(1))
}

fn count(value: &Value, replicas: u64) -> Option<u64> {
    if let Some(number) = value.as_u64() {
        return Some(number);
    }
    let percent = value.as_str()?.strip_suffix('%')?.parse::<u64>().ok()?;
    replicas
        .checked_mul(percent)
        .map(|total| total.div_ceil(100))
}

fn service_backends(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    let scope = review.scope;
    for (service_id, service) in after.unique().filter(|(id, resource)| {
        id.group.is_empty() && id.kind == "Service" && resource.managed_by(&scope.release)
    }) {
        if scope.contracts.shared_services.contains(service_id) {
            continue;
        }
        let Some(prior) = before.get(service_id) else {
            continue;
        };
        for (target, workload) in after.unique().filter(|(target, workload)| {
            target.namespace == service_id.namespace
                && workload
                    .owner
                    .as_ref()
                    .is_some_and(|owner| owner != &scope.release)
                && service_selects(service, target, workload)
                && !before.get(target).is_some_and(|old| {
                    old.owner == workload.owner && service_selects(prior, target, old)
                })
        }) {
            if !scope.contracts.complete_workloads {
                review.incomplete(
                    &FOREIGN_SERVICE,
                    "a cross-release backend requires complete before/after workload inventories",
                );
                continue;
            }
            let labels = format!(
                "{}/metadata/labels",
                pod_template(target).unwrap_or_default()
            );
            review.report(
                &FOREIGN_SERVICE,
                service.site("/spec/selector", Side::New),
                vec![
                    workload.site(&labels, Side::New),
                    prior.site("/spec/selector", Side::Old),
                ],
                format!(
                    "This selector newly matches {} {} from release {} in the Service namespace.",
                    target.kind,
                    target.name,
                    workload.owner.as_deref().unwrap_or_default()
                ),
            );
        }
    }
}

fn service_selects(service: &Resource, target: &Id, workload: &Resource) -> bool {
    if workload.field("/spec/replicas").as_u64() == Some(0)
        || workload.field("/spec/suspend").as_bool() == Some(true)
        || workload.hook_events().next().is_some()
    {
        return false;
    }
    let Some(template) = pod_template(target) else {
        return false;
    };
    service
        .field("/spec/selector")
        .as_object()
        .is_some_and(|selector| {
            !selector.is_empty()
                && map_matches(
                    selector,
                    workload.field(&format!("{template}/metadata/labels")),
                )
        })
}
