use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use autoreview_schema::{Location, LocationRange, Side};
use serde_yaml::Value;

use crate::analyzers::artifact_policy::read_snapshot_file;

const TRANSFORM: &str = "AWS::Serverless-2016-10-31";

pub(in crate::analyzers::dataflow_check) struct Handler {
    pub function: String,
    pub manifest: Location,
}

#[derive(Default)]
pub(in crate::analyzers::dataflow_check) struct Handlers {
    by_path: BTreeMap<String, Vec<Handler>>,
    changed: BTreeSet<String>,
}

impl Handlers {
    pub(in crate::analyzers::dataflow_check) fn for_path(&self, path: &str) -> &[Handler] {
        self.by_path.get(path).map_or(&[], Vec::as_slice)
    }

    pub(in crate::analyzers::dataflow_check) fn changed_dependencies(
        &self,
    ) -> impl Iterator<Item = &String> {
        self.changed.iter()
    }
}

pub(in crate::analyzers::dataflow_check) fn discover(
    root: &Path,
    paths: &[String],
    conventional: &BTreeSet<PathBuf>,
) -> Handlers {
    let mut result = Handlers::default();
    let Ok(root) = root.canonicalize() else {
        return result;
    };
    let mut candidates: BTreeSet<PathBuf> = paths
        .iter()
        .map(PathBuf::from)
        .filter(|path| {
            matches!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("yaml" | "yml" | "json")
            )
        })
        .collect();
    candidates.extend(
        conventional
            .iter()
            .filter(|file| file.extension().is_some_and(|extension| extension != "py"))
            .cloned(),
    );
    for path in candidates {
        let Some(source) = read_snapshot_file(&root, &path)
            .filter(|source| source.contains("AWS::Serverless::Function"))
        else {
            continue;
        };
        let Ok(document) = serde_yaml::from_str::<Value>(&source) else {
            continue;
        };
        if !uses_sam(&document) {
            continue;
        }
        let Some(resources) = document.get("Resources").and_then(Value::as_mapping) else {
            continue;
        };
        let globals = document
            .get("Globals")
            .and_then(|globals| globals.get("Function"));
        let Some(manifest) = relative_display(&path) else {
            continue;
        };
        let changed = paths.contains(&manifest);
        for (_, resource) in resources {
            let Some((module, function)) = handler(&root, &path, resource, globals) else {
                continue;
            };
            if changed {
                result.changed.insert(module.clone());
            }
            result.by_path.entry(module).or_default().push(Handler {
                function,
                manifest: Location {
                    path: manifest.clone(),
                    range: LocationRange {
                        start_line: 1,
                        end_line: Some(source.lines().count() as u32),
                        ..Default::default()
                    },
                    snippet: "AWS SAM function configuration".into(),
                    side: Side::New,
                },
            });
        }
    }
    result
}

fn uses_sam(document: &Value) -> bool {
    let Some(transform) = document.get("Transform") else {
        return false;
    };
    transform.as_str() == Some(TRANSFORM)
        || transform
            .as_sequence()
            .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(TRANSFORM)))
}

fn handler(
    root: &Path,
    manifest: &Path,
    resource: &Value,
    globals: Option<&Value>,
) -> Option<(String, String)> {
    if resource.get("Type")?.as_str()? != "AWS::Serverless::Function" {
        return None;
    }
    let properties = resource.get("Properties")?;
    let prop = |key: &str| {
        properties
            .get(key)
            .or_else(|| globals.and_then(|defaults| defaults.get(key)))
    };
    if prop("InlineCode").is_some()
        || prop("PackageType").is_some_and(|kind| kind.as_str() != Some("Zip"))
    {
        return None;
    }
    let runtime = prop("Runtime")?.as_str()?;
    let python = versioned_runtime(runtime, "python");
    let ruby = versioned_runtime(runtime, "ruby");
    if !python && !ruby {
        return None;
    }
    let location = Path::new(prop("CodeUri")?.as_str()?);
    if location.as_os_str().is_empty() || location.has_root() {
        return None;
    }
    let directory = root
        .join(manifest.parent()?)
        .join(location)
        .canonicalize()
        .ok()?;
    if !directory.starts_with(root) || !directory.is_dir() {
        return None;
    }
    let configured_handler = prop("Handler")?.as_str()?;
    if ruby {
        return ruby_handler(root, &directory, configured_handler);
    }
    python_handler(root, directory, configured_handler)
}

fn versioned_runtime(runtime: &str, prefix: &str) -> bool {
    runtime
        .strip_prefix(prefix)
        .and_then(|version| version.split_once('.'))
        .is_some_and(|(major, minor)| {
            [major, minor]
                .into_iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

fn python_handler(root: &Path, directory: PathBuf, handler: &str) -> Option<(String, String)> {
    let (module, function) = handler.rsplit_once('.')?;
    if !identifier(function) || !module.split('.').all(identifier) {
        return None;
    }
    let base = module
        .split('.')
        .fold(directory, |directory, part| directory.join(part));
    let candidates = [base.with_extension("py"), base.join("__init__.py")];
    let mut found = candidates.iter().filter_map(|file| source_path(root, file));
    let module_path = found.next()?;
    if found.next().is_some() {
        return None;
    }
    Some((module_path, function.into()))
}

fn ruby_handler(root: &Path, directory: &Path, handler: &str) -> Option<(String, String)> {
    let (file, callable) = handler.split_once('.')?;
    if !file.split('/').all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    }) {
        return None;
    }
    let valid = if let Some((namespace, method)) = callable.split_once('.') {
        namespace
            .split("::")
            .all(|part| identifier(part) && part.as_bytes()[0].is_ascii_uppercase())
            && identifier(method)
    } else {
        identifier(callable)
    };
    if !valid {
        return None;
    }
    Some((
        source_path(root, &directory.join(file).with_extension("rb"))?,
        callable.into(),
    ))
}

fn source_path(root: &Path, path: &Path) -> Option<String> {
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    relative_display(path.canonicalize().ok()?.strip_prefix(root).ok()?)
}

fn identifier(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

fn relative_display(path: &Path) -> Option<String> {
    Some(path.to_str()?.replace('\\', "/"))
}
