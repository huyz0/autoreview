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
    let release = &review.scope.release;
    for (id, workload) in after.unique().filter(|(id, resource)| {
        resource.managed_by(release) && unchanged_template(before, id, resource)
    }) {
        for reference in pod_references(workload, id)
            .into_iter()
            .filter(|r| r.refresh_requires_pod)
        {
            if let Some(related) = changed_config(before, after, &reference) {
                review.report(&STALE_CONFIG, workload.site(&reference.field, Side::New), related, format!("{} {} changes a referenced key while {} {} keeps its pod template. Existing pods need a refresh to read the new value.", reference.id.kind, reference.id.name, id.kind, id.name));
            }
        }
    }
}

fn unchanged_template(before: &Inventory<'_>, id: &Id, workload: &Resource) -> bool {
    let Some(template) = pod_template(id).filter(|template| !template.is_empty()) else {
        return false;
    };
    workload.field("/spec/replicas").as_u64() != Some(0)
        && before
            .get(id)
            .is_some_and(|prior| prior.field(template) == workload.field(template))
}

fn changed_config(
    before: &Inventory<'_>,
    after: &Inventory<'_>,
    reference: &Reference,
) -> Option<Vec<autoreview_schema::Location>> {
    let old = before.get(&reference.id)?;
    let new = after.get(&reference.id)?;
    let key = reference.key.as_deref()?;
    let old_pointer = config_pointer(old, &reference.id, key);
    let new_pointer = config_pointer(new, &reference.id, key);
    (old.object.pointer(&old_pointer)? != new.object.pointer(&new_pointer)?).then(|| {
        vec![
            new.site(&new_pointer, Side::New),
            old.site(&old_pointer, Side::Old),
        ]
    })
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
            if let (Some(key), Some(config)) = (
                input["key"].as_str(),
                ConfigSource::new(input, kind, "name"),
            ) {
                references.push(config.reference(
                    namespace,
                    Some(key),
                    format!("{path}/env/{index}/valueFrom/{source}"),
                    true,
                ));
            }
        }
    }
    for (index, variable) in list(&container["envFrom"]).iter().enumerate() {
        for (source, kind) in [("configMapRef", "ConfigMap"), ("secretRef", "Secret")] {
            if let Some(config) = ConfigSource::new(&variable[source], kind, "name") {
                references.push(config.reference(
                    namespace,
                    None,
                    format!("{path}/envFrom/{index}/{source}"),
                    false,
                ));
            }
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
        let sub_path = mount["subPath"].as_str().filter(|item| !item.is_empty());
        for (source, kind, name_field) in [
            ("configMap", "ConfigMap", "name"),
            ("secret", "Secret", "secretName"),
        ] {
            if let Some(config) = ConfigSource::new(&volume[source], kind, name_field) {
                references.extend(config.mounted_references(namespace, &mount_path, sub_path));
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

struct ConfigSource<'a> {
    object: &'a Value,
    kind: &'static str,
    name: &'a str,
}

impl<'a> ConfigSource<'a> {
    fn new(object: &'a Value, kind: &'static str, name_field: &str) -> Option<Self> {
        let name = object[name_field].as_str()?;
        (object["optional"].as_bool() != Some(true)).then_some(Self { object, kind, name })
    }

    fn reference(
        &self,
        namespace: &str,
        key: Option<&str>,
        field: String,
        refresh_requires_pod: bool,
    ) -> Reference {
        Reference {
            id: Id::new("", self.kind, namespace, self.name),
            key: key.map(str::to_owned),
            field,
            refresh_requires_pod,
        }
    }

    fn mounted_references(
        &self,
        namespace: &str,
        path: &str,
        sub_path: Option<&str>,
    ) -> Vec<Reference> {
        let items = list(&self.object["items"]);
        let mut references = if items.is_empty() {
            vec![self.reference(namespace, None, path.into(), false)]
        } else {
            items
                .iter()
                .filter_map(|item| item["key"].as_str())
                .map(|key| self.reference(namespace, Some(key), path.into(), false))
                .collect()
        };
        if let Some(key) = sub_path.and_then(|sub_path| mounted_key(self.object, sub_path)) {
            references.push(self.reference(namespace, Some(key), format!("{path}/subPath"), true));
        }
        references
    }
}
