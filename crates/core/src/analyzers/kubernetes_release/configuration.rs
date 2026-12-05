use autoreview_schema::Side;
use serde_json::Value;

use super::{
    inventory::{list, pod_template, Id, Inventory, Resource},
    rules::STALE_CONFIG,
    Review,
};

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Reference {
    pub id: Id,
    pub key: Option<String>,
    pub field: String,
    refresh_requires_pod: bool,
}

pub(super) fn check(before: &Inventory<'_>, after: &Inventory<'_>, review: &mut Review<'_>) {
    for (id, workload) in after
        .unique()
        .filter(|(_, resource)| resource.managed_by(&review.scope.release))
    {
        let Some(template) = pod_template(id).filter(|template| !template.is_empty()) else {
            continue;
        };
        let Some(prior) = before.get(id) else {
            continue;
        };
        if prior.field(template) != workload.field(template)
            || workload.field("/spec/replicas").as_u64() == Some(0)
        {
            continue;
        }
        for reference in pod_references(workload, id)
            .into_iter()
            .filter(|r| r.refresh_requires_pod)
        {
            let (Some(old_config), Some(new_config), Some(key)) = (
                before.get(&reference.id),
                after.get(&reference.id),
                &reference.key,
            ) else {
                continue;
            };
            let Some(old_value) = config_value(old_config, &reference.id, key) else {
                continue;
            };
            let Some(new_value) = config_value(new_config, &reference.id, key) else {
                continue;
            };
            if old_value != new_value {
                let data_field = config_pointer(new_config, &reference.id, key);
                review.report(&STALE_CONFIG, workload.site(&reference.field, Side::New), vec![
                    new_config.site(&data_field, Side::New), old_config.site(&config_pointer(old_config, &reference.id, key), Side::Old),
                ], format!("{} {} changes a referenced key while {} {} keeps its pod template. Existing pods need a refresh to read the new value.", reference.id.kind, reference.id.name, id.kind, id.name));
            }
        }
    }
}

pub(super) fn contains_config(resource: &Resource, reference: &Reference) -> bool {
    reference
        .key
        .as_deref()
        .is_none_or(|key| config_value(resource, &reference.id, key).is_some())
}

fn config_value<'a>(resource: &'a Resource, id: &Id, key: &str) -> Option<&'a Value> {
    let pointer = config_pointer(resource, id, key);
    resource.object.pointer(&pointer)
}

fn config_pointer(resource: &Resource, id: &Id, key: &str) -> String {
    let field = if id.kind == "Secret" && resource.field("/stringData").get(key).is_some() {
        "stringData"
    } else if id.kind == "ConfigMap" && resource.field("/binaryData").get(key).is_some() {
        "binaryData"
    } else {
        "data"
    };
    format!("/{field}/{}", key.replace('~', "~0").replace('/', "~1"))
}

pub(super) fn pod_references(resource: &Resource, id: &Id) -> Vec<Reference> {
    let Some(template) = pod_template(id) else {
        return Vec::new();
    };
    let root = format!("{template}/spec");
    let spec = resource.field(&root);
    let mut references = Vec::new();
    for group in ["containers", "initContainers"] {
        for (index, container) in list(&spec[group]).iter().enumerate() {
            let container_path = format!("{root}/{group}/{index}");
            references.extend(environment_refs(container, &id.namespace, &container_path));
            references.extend(volume_refs(
                container,
                &spec["volumes"],
                &id.namespace,
                &container_path,
            ));
        }
    }
    references
}

fn environment_refs(container: &Value, namespace: &str, path: &str) -> Vec<Reference> {
    let mut references = Vec::new();
    for (index, variable) in list(&container["env"]).iter().enumerate() {
        for (source, kind) in [("configMapKeyRef", "ConfigMap"), ("secretKeyRef", "Secret")] {
            let input = &variable["valueFrom"][source];
            if let Some(key) = input["key"].as_str() {
                references.extend(make_ref(
                    input,
                    kind,
                    namespace,
                    "name",
                    Some(key),
                    format!("{path}/env/{index}/valueFrom/{source}"),
                    true,
                ));
            }
        }
    }
    for (index, variable) in list(&container["envFrom"]).iter().enumerate() {
        for (source, kind) in [("configMapRef", "ConfigMap"), ("secretRef", "Secret")] {
            references.extend(make_ref(
                &variable[source],
                kind,
                namespace,
                "name",
                None,
                format!("{path}/envFrom/{index}/{source}"),
                false,
            ));
        }
    }
    references
}

fn volume_refs(container: &Value, volumes: &Value, namespace: &str, path: &str) -> Vec<Reference> {
    let mut references = Vec::new();
    for (index, mount) in list(&container["volumeMounts"]).iter().enumerate() {
        let Some(name) = mount["name"].as_str() else {
            continue;
        };
        let Some(volume) = list(volumes)
            .iter()
            .find(|volume| volume["name"].as_str() == Some(name))
        else {
            continue;
        };
        let mount_path = format!("{path}/volumeMounts/{index}");
        for (source, kind, name_field) in [
            ("configMap", "ConfigMap", "name"),
            ("secret", "Secret", "secretName"),
        ] {
            let input = &volume[source];
            if let Some(sub_path) = mount["subPath"].as_str().filter(|item| !item.is_empty()) {
                if let Some(key) = mounted_key(input, sub_path) {
                    references.extend(make_ref(
                        input,
                        kind,
                        namespace,
                        name_field,
                        Some(key),
                        format!("{mount_path}/subPath"),
                        true,
                    ));
                }
            }
            let items = list(&input["items"]);
            if items.is_empty() {
                references.extend(make_ref(
                    input,
                    kind,
                    namespace,
                    name_field,
                    None,
                    mount_path.clone(),
                    false,
                ));
            } else {
                for key in items.iter().filter_map(|item| item["key"].as_str()) {
                    references.extend(make_ref(
                        input,
                        kind,
                        namespace,
                        name_field,
                        Some(key),
                        mount_path.clone(),
                        false,
                    ));
                }
            }
        }
    }
    references
}

fn mounted_key<'a>(input: &'a Value, sub_path: &'a str) -> Option<&'a str> {
    if input.get("items").is_none() {
        return (!sub_path.contains('/')).then_some(sub_path);
    }
    list(&input["items"])
        .iter()
        .find(|item| item["path"].as_str() == Some(sub_path))?["key"]
        .as_str()
}

fn make_ref(
    input: &Value,
    kind: &str,
    namespace: &str,
    name_field: &str,
    key: Option<&str>,
    field: String,
    refresh_requires_pod: bool,
) -> Option<Reference> {
    if input["optional"].as_bool() == Some(true) {
        return None;
    }
    Some(Reference {
        id: Id {
            group: String::new(),
            kind: kind.into(),
            namespace: namespace.into(),
            name: input[name_field].as_str()?.into(),
        },
        key: key.map(str::to_owned),
        field,
        refresh_requires_pod,
    })
}
