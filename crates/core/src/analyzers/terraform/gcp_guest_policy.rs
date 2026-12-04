use std::collections::{BTreeMap, BTreeSet};

use autoreview_schema::{artifact_config::GcpComputeCheck as Check, AgentFinding, Location};
use tree_sitter::Node;

use super::{
    gcp_compute_policy::RULE,
    gcp_hardening::metadata_boolean,
    location, resource_finding,
    syntax::{Field, Resource, Source},
};

const INSTANCE: &str = "google_compute_instance";
const TEMPLATE: &str = "google_compute_instance_template";
const REGIONAL_TEMPLATE: &str = "google_compute_region_instance_template";
const PROJECT: &str = "google_compute_project_metadata";
const PROJECT_ITEM: &str = "google_compute_project_metadata_item";
const OS_LOGIN: &str = "enable-oslogin";
const SERIAL: &str = "serial-port-enable";

pub(super) fn guest_check(check: Check) -> bool {
    matches!(
        check,
        Check::ShieldedSecureBoot
            | Check::ShieldedVtpm
            | Check::InheritedOsLogin
            | Check::InheritedSerialConsole
    )
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(
        kind,
        INSTANCE | TEMPLATE | REGIONAL_TEMPLATE | PROJECT | PROJECT_ITEM
    )
}

#[derive(Default)]
pub(super) struct Module {
    projects: BTreeMap<String, Project>,
    instances: Vec<Instance>,
    shielded: Vec<AgentFinding>,
    seen: BTreeSet<(String, String)>,
    duplicate: bool,
    unresolved_project: bool,
}

#[derive(Default)]
struct Project {
    full: Vec<Option<BTreeMap<String, Setting>>>,
    items: BTreeMap<String, Vec<Option<Setting>>>,
}

struct Instance {
    project: String,
    check: Check,
    site: Location,
}

struct Setting {
    value: bool,
    site: Location,
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        checks: BTreeSet<Check>,
    ) {
        if !relates_to(kind) {
            return;
        }
        let Some(name) = source.key_name(resource.name) else {
            self.duplicate = true;
            return;
        };
        let body = resource.body;
        if source
            .field(body, "count")
            .and_then(|field| source.unsigned_integer(field.value))
            == Some(0)
        {
            return;
        }
        self.duplicate |= !self.seen.insert((kind.into(), name));
        let singleton = !source.has_field(body, "count") && !source.has_field(body, "for_each");
        if matches!(kind, PROJECT | PROJECT_ITEM) {
            let Some(project) = explicit_project(source, body).filter(|_| singleton) else {
                self.unresolved_project = true;
                return;
            };
            let target = self.projects.entry(project).or_default();
            if kind == PROJECT {
                let metadata = metadata_fields(source, body).map(|fields| {
                    fields
                        .into_iter()
                        .filter_map(|(name, field)| Some((name, setting(path, source, field)?)))
                        .collect()
                });
                target.full.push(metadata);
            } else {
                let Some(key) = source
                    .field(body, "key")
                    .and_then(|field| source.string(field.value))
                else {
                    self.unresolved_project = true;
                    return;
                };
                if matches!(key.as_str(), OS_LOGIN | SERIAL) {
                    target.items.entry(key).or_default().push(
                        source
                            .field(body, "value")
                            .and_then(|field| setting(path, source, field)),
                    );
                }
            }
            return;
        }
        if !singleton || checks.is_empty() {
            return;
        }
        let supported_image = known_image(source, body, kind);
        for check in checks {
            match check {
                Check::ShieldedSecureBoot | Check::ShieldedVtpm if supported_image => {
                    self.shielded
                        .extend(shielded(path, source, resource, check));
                }
                Check::InheritedOsLogin if kind == INSTANCE && supported_image => {
                    self.instances
                        .extend(inherited(path, source, resource, OS_LOGIN, check));
                }
                Check::InheritedSerialConsole if kind == INSTANCE => {
                    self.instances
                        .extend(inherited(path, source, resource, SERIAL, check));
                }
                _ => {}
            }
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        !self.duplicate && (!self.instances.is_empty() || !self.shielded.is_empty())
    }

    pub(super) fn findings(mut self) -> Vec<AgentFinding> {
        if self.duplicate {
            return Vec::new();
        }
        if self.unresolved_project {
            return self.shielded;
        }
        for vm in self.instances {
            let (key, unsafe_value, message) = match vm.check {
                Check::InheritedOsLogin => (OS_LOGIN, false, "This instance inherits disabled OS Login from its project declaration. Enable OS Login at the intended scope and verify organization enforcement."),
                Check::InheritedSerialConsole => (SERIAL, true, "This instance inherits enabled interactive serial console access from its project declaration. Disable it at the intended scope and verify organization restrictions."),
                _ => continue,
            };
            let Some(project) = self.projects.get(&vm.project) else {
                continue;
            };
            let entries = project.items.get(key).map_or(&[][..], Vec::as_slice);
            let value = match (project.full.as_slice(), entries) {
                ([Some(full)], []) => full.get(key),
                ([], [Some(value)]) => Some(value),
                _ => None,
            };
            if let Some(value) = value.filter(|value| value.value == unsafe_value) {
                let mut finding = RULE.finding(&vm.site.path, vm.site.range, key, message.into());
                finding.related_locations = Some(vec![value.site.clone()]);
                self.shielded.push(finding);
            }
        }
        self.shielded
    }
}

fn inherited(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    key: &str,
    check: Check,
) -> Option<Instance> {
    let project = explicit_project(source, resource.body)?;
    if metadata_fields(source, resource.body)?.contains_key(key) {
        return None;
    }
    Some(Instance {
        project,
        check,
        site: location(path, resource.kind, "Compute Engine instance"),
    })
}

fn metadata_fields<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
) -> Option<BTreeMap<String, Field<'tree>>> {
    let mut fields = BTreeMap::new();
    if !source.has_field(body, "metadata") {
        return Some(fields);
    }
    let metadata = source.field(body, "metadata")?;
    if !source.is_object(metadata.value) {
        return None;
    }
    for field in source.map_fields(metadata.value) {
        if fields.insert(source.key_name(field.key)?, field).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn explicit_project(source: &Source<'_>, body: Node<'_>) -> Option<String> {
    let project = source.string(source.field(body, "project")?.value)?;
    (!project.trim().is_empty()).then_some(project)
}

fn setting(path: &str, source: &Source<'_>, field: Field<'_>) -> Option<Setting> {
    Some(Setting {
        value: metadata_boolean(source, field.value)?,
        site: location(path, field.site, "Compute Engine project metadata setting"),
    })
}

fn known_image(source: &Source<'_>, body: Node<'_>, kind: &str) -> bool {
    let image = if kind == INSTANCE {
        source
            .block(body, "boot_disk")
            .and_then(|disk| source.block(disk, "initialize_params"))
            .and_then(|params| source.field(params, "image"))
    } else {
        let Some(disks) = source.complete_blocks(body, "disk") else {
            return false;
        };
        let mut boot = disks.into_iter().filter(|disk| {
            source
                .field(*disk, "boot")
                .is_some_and(|boot| source.coerced_boolean(boot.value) == Some(true))
        });
        let Some(disk) = boot.next() else {
            return false;
        };
        if boot.next().is_some() {
            return false;
        }
        source.field(disk, "source_image")
    };
    image
        .and_then(|image| source.string(image.value))
        .is_some_and(|image| {
            matches!(
                image.as_str(),
                "projects/debian-cloud/global/images/family/debian-12" | "debian-cloud/debian-12"
            )
        })
}

fn shielded(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    check: Check,
) -> Option<AgentFinding> {
    let blocks = source.complete_blocks(resource.body, "shielded_instance_config")?;
    let (name, message) = match check {
        Check::ShieldedSecureBoot => ("enable_secure_boot", "Enable Secure Boot for this supported image when required by the repository policy. Verify compatibility with its guest drivers."),
        Check::ShieldedVtpm => ("enable_vtpm", "Enable vTPM for this supported image as required by the repository policy."),
        _ => return None,
    };
    let site = match blocks.as_slice() {
        [] if check == Check::ShieldedSecureBoot => resource.kind,
        [body] => {
            if check == Check::ShieldedVtpm
                && source
                    .field(*body, "enable_integrity_monitoring")
                    .is_some_and(|field| source.coerced_boolean(field.value) == Some(false))
            {
                return None;
            }
            match source.field(*body, name) {
                Some(field) if source.coerced_boolean(field.value) == Some(false) => field.site,
                None if check == Check::ShieldedSecureBoot && !source.has_field(*body, name) => {
                    resource.kind
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(resource_finding(&RULE, path, resource, site, name, message))
}
