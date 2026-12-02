use std::collections::HashMap;
use std::path::Path;

use autoreview_schema::Location;
use semver::Version;
use toml_edit::{Document, Item};

use crate::analyzers::cargo_review::{dependency_entry, source_location};

pub(super) struct Dependency {
    pub package: String,
    pub version: Version,
    pub explicit_oid: bool,
    pub location: Location,
}

pub(super) struct Manifest {
    dependencies: HashMap<String, Dependency>,
}

impl Manifest {
    pub(super) fn load(root: &Path, package: &Path) -> Option<Self> {
        let manifest = package.join("Cargo.toml");
        let label = manifest
            .strip_prefix(root)
            .ok()?
            .to_str()?
            .replace('\\', "/");
        let document = parse_in_snapshot(root, &manifest)?;
        if !standalone_defaults(&document) || has_overrides(root, package, &document) {
            return None;
        }
        let normal = document.get("dependencies")?.as_table_like()?;
        let mut dependencies = HashMap::new();
        for (alias, entry) in normal.iter() {
            let Some((name, version, explicit_oid)) = direct_registry_dependency(alias, entry)
            else {
                continue;
            };
            let crate_name = crate_name(alias, name);
            if normal.iter().any(|(other, entry)| {
                other != alias
                    && dependency_package(other, entry)
                        .is_some_and(|name| self::crate_name(other, name) == crate_name)
            }) || has_competing_dependency(&document, &crate_name)
            {
                continue;
            }
            let Some((_, span)) = dependency_entry(document.as_item(), alias) else {
                continue;
            };
            let mut location = source_location(&label, document.raw(), span);
            location.snippet = format!("Cargo registry dependency {name} {version}");
            dependencies.insert(
                crate_name,
                Dependency {
                    package: name.to_owned(),
                    version,
                    explicit_oid,
                    location,
                },
            );
        }
        (!dependencies.is_empty()).then_some(Self { dependencies })
    }

    pub(super) fn dependency(&self, root_alias: &str) -> Option<&Dependency> {
        self.dependencies.get(root_alias)
    }
}

pub(super) fn conventional_package(source: &Path) -> Option<&Path> {
    let parent = source.parent()?;
    if parent.file_name()?.to_str()? != "src"
        || !matches!(source.file_name()?.to_str()?, "main.rs" | "lib.rs")
    {
        return None;
    }
    parent.parent()
}

fn standalone_defaults(document: &Document<String>) -> bool {
    let Some(package) = document.get("package").and_then(Item::as_table_like) else {
        return false;
    };
    let edition = package.get("edition").and_then(Item::as_str);
    matches!(edition, Some("2018" | "2021" | "2024"))
        && package
            .get("name")
            .and_then(Item::as_str)
            .is_some_and(|name| !name.is_empty())
        && package.get("workspace").is_none()
        && package
            .get("autolib")
            .is_none_or(|flag| flag.as_bool() == Some(true))
        && package
            .get("autobins")
            .is_none_or(|flag| flag.as_bool() == Some(true))
        && document
            .get("lib")
            .is_none_or(|lib| lib.get("path").is_none())
        && document.get("bin").is_none()
        && document.get("workspace").is_none()
}

fn has_overrides(root: &Path, package: &Path, document: &Document<String>) -> bool {
    if document.get("patch").is_some() || document.get("replace").is_some() {
        return true;
    }
    for ancestor in package
        .ancestors()
        .take_while(|path| path.starts_with(root))
    {
        if ["config", "config.toml"].iter().any(|name| {
            ancestor
                .join(".cargo")
                .join(name)
                .symlink_metadata()
                .is_ok()
        }) {
            return true;
        }
        if ancestor != package {
            let manifest = ancestor.join("Cargo.toml");
            if manifest.symlink_metadata().is_ok()
                && parse_in_snapshot(root, &manifest).is_none_or(|manifest| {
                    ["workspace", "patch", "replace"]
                        .iter()
                        .any(|name| manifest.get(name).is_some())
                })
            {
                return true;
            }
        }
    }
    false
}

fn parse_in_snapshot(root: &Path, path: &Path) -> Option<Document<String>> {
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let resolved = path.canonicalize().ok()?;
    if !resolved.starts_with(root) {
        return None;
    }
    Document::parse(std::fs::read_to_string(resolved).ok()?).ok()
}

fn direct_registry_dependency<'a>(
    alias: &'a str,
    entry: &'a Item,
) -> Option<(&'a str, Version, bool)> {
    let name = dependency_package(alias, entry)?;
    let (requirement, explicit_oid) = if let Some(requirement) = entry.as_str() {
        (requirement, false)
    } else {
        let table = entry.as_table_like()?;
        if table.iter().any(|(key, _)| {
            !matches!(
                key,
                "version" | "features" | "default-features" | "optional" | "package"
            )
        }) || table
            .get("optional")
            .is_some_and(|item| item.as_bool() != Some(false))
            || table
                .get("default-features")
                .is_some_and(|item| item.as_bool().is_none())
        {
            return None;
        }
        let oid = if let Some(features) = table.get("features") {
            let array = features.as_array()?;
            if array.iter().any(|feature| feature.as_str().is_none()) {
                return None;
            }
            array.iter().any(|feature| feature.as_str() == Some("oid"))
        } else {
            false
        };
        (table.get("version")?.as_str()?, oid)
    };
    let version = Version::parse(requirement.trim().strip_prefix('=')?.trim()).ok()?;
    (version.pre.is_empty() && version.build.is_empty()).then_some((name, version, explicit_oid))
}

fn dependency_package<'a>(alias: &'a str, entry: &'a Item) -> Option<&'a str> {
    match entry.get("package") {
        Some(value) => value.as_str(),
        None => Some(alias),
    }
}

fn crate_name(alias: &str, package: &str) -> String {
    if alias == package && package == "md-5" {
        "md5".into()
    } else {
        alias.replace('-', "_")
    }
}

fn has_competing_dependency(document: &Document<String>, crate_name: &str) -> bool {
    let mut tables = std::iter::once((document.as_item(), false)).chain(
        document
            .get("target")
            .and_then(Item::as_table_like)
            .into_iter()
            .flat_map(|targets| targets.iter().map(|(_, target)| (target, true))),
    );
    tables.any(|(section, target)| {
        ["dependencies", "dev-dependencies", "build-dependencies"]
            .into_iter()
            .filter(|kind| target || *kind != "dependencies")
            .filter_map(|kind| section.get(kind).and_then(Item::as_table_like))
            .any(|deps| {
                deps.iter().any(|(alias, entry)| {
                    dependency_package(alias, entry)
                        .is_some_and(|package| self::crate_name(alias, package) == crate_name)
                })
            })
    })
}
