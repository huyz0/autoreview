use std::collections::BTreeMap;

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::location;
use super::module_context::direct_reference;
use super::resource_policy::{manages_key_argument, DATABASE_BACKUPS};
use super::syntax::{Resource, Source};

pub(super) const GEO_BACKUP: &str = "geo_redundant_backup_enabled";

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        "azurerm_postgresql_flexible_server" | "azurerm_mysql_flexible_server"
    )
}

#[derive(Default)]
pub(super) struct Module {
    sources: BTreeMap<(String, String), Option<LocalBackup>>,
    restores: Vec<Restore>,
}

struct LocalBackup {
    setting: Location,
    changed: bool,
}

struct Restore {
    source: (String, String),
    target: Location,
    reference: Location,
    changed: bool,
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        selected: bool,
        changed: bool,
    ) {
        let Some(label) = source.key_name(resource.name) else {
            return;
        };
        let body = resource.body;
        let singleton = !source.has_field(body, "count") && !source.has_field(body, "for_each");
        let local_backup = singleton
            .then(|| {
                Some(LocalBackup {
                    setting: location(
                        path,
                        disabled_default(source, resource)?,
                        "Source server is configured with local backup redundancy",
                    ),
                    changed,
                })
            })
            .flatten();
        self.sources
            .entry((kind.to_owned(), label))
            .and_modify(|previous| *previous = None)
            .or_insert(local_backup);
        if singleton && selected {
            if let Some(restore) = restore(source, kind, path, resource, changed) {
                self.restores.push(restore);
            }
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        !self.restores.is_empty() || self.sources.values().flatten().any(|backup| backup.changed)
    }

    pub(super) fn findings(&self) -> Vec<AgentFinding> {
        self.restores
            .iter()
            .filter_map(|restore| {
                let backup = self.sources.get(&restore.source)?.as_ref()?;
                if !restore.changed && !backup.changed {
                    return None;
                }
                let mut finding = DATABASE_BACKUPS.finding(
                    &restore.target.path,
                    restore.target.range,
                    &restore.target.snippet,
                    "This point-in-time restore inherits local backup redundancy from the source server. Select a geo-redundant source when repository policy requires geo-redundant backups.".into(),
                );
                finding.related_locations = Some(vec![restore.reference.clone(), backup.setting.clone()]);
                Some(finding)
            })
            .collect()
    }
}

pub(super) fn disabled_default<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<Node<'tree>> {
    let body = resource.body;
    if mode(source, body)?.as_str() != "Default" || !manages_key_argument(source, body, GEO_BACKUP)?
    {
        return None;
    }
    match source.field(body, GEO_BACKUP) {
        Some(field)
            if source.is_null(field.value) || source.boolean(field.value) == Some(false) =>
        {
            Some(field.site)
        }
        None if !source.has_field(body, GEO_BACKUP) => Some(resource.name),
        _ => None,
    }
}

fn restore(
    source: &Source<'_>,
    kind: &str,
    path: &str,
    resource: &Resource<'_>,
    changed: bool,
) -> Option<Restore> {
    let body = resource.body;
    if mode(source, body)?.as_str() != "PointInTimeRestore"
        || !manages_key_argument(source, body, GEO_BACKUP)?
        || !source.field(body, GEO_BACKUP).map_or_else(
            || !source.has_field(body, GEO_BACKUP),
            |field| source.is_null(field.value),
        )
    {
        return None;
    }
    let field = source.field(body, "source_server_id")?;
    let reference = source.reference_text(field.value)?;
    let (source_kind, name, field_name) = direct_reference(&reference)?;
    if source_kind != kind || field_name != "id" {
        return None;
    }
    Some(Restore {
        source: (source_kind.to_owned(), name.to_owned()),
        target: location(
            path,
            resource.name,
            "Azure Flexible Server point-in-time restore",
        ),
        reference: location(path, field.site, "Point-in-time restore source"),
        changed,
    })
}

fn mode(source: &Source<'_>, body: Node<'_>) -> Option<String> {
    match source.field(body, "create_mode") {
        Some(field) if !source.is_null(field.value) => source.string(field.value),
        Some(_) => Some("Default".into()),
        None if !source.has_field(body, "create_mode") => Some("Default".into()),
        _ => None,
    }
}
