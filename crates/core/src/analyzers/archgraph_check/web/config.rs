use std::collections::HashMap;
use std::path::{Path, PathBuf};

use globset::GlobBuilder;
use serde_json::Value;

use super::resolve::{normalize, resolve_base, resolve_next_base};
use crate::analyzers::artifact_policy::read_snapshot_file;

pub(super) struct Project<'a> {
    root: &'a Path,
    next: bool,
    workspaces: Option<HashMap<String, Option<(PathBuf, Value)>>>,
    typescript: HashMap<PathBuf, Option<Value>>,
}

impl<'a> Project<'a> {
    pub(super) fn new(root: &'a Path) -> Self {
        Self {
            root,
            next: false,
            workspaces: None,
            typescript: HashMap::new(),
        }
    }

    pub(super) fn for_next(root: &'a Path) -> Self {
        Self { next: true, ..Self::new(root) }
    }

    fn resolve_base(&self, base: &Path, importer_ext: &str) -> Option<String> {
        if self.next {
            resolve_next_base(self.root, base)
        } else {
            resolve_base(self.root, base, importer_ext)
        }
    }

    pub(super) fn resolve(&mut self, importer: &Path, specifier: &str) -> Option<String> {
        if specifier.contains(['\\', '?', '#', '%', ':']) || specifier.starts_with('/') {
            return None;
        }
        let extension = importer.extension()?.to_str()?;
        if specifier.starts_with("./") || specifier.starts_with("../") {
            let base = normalize(&importer.parent()?.join(specifier))?;
            return self.resolve_base(&base, extension);
        }
        if matches!(extension, "ts" | "tsx" | "mts" | "cts") {
            if let Some(resolved) = self.alias(importer, specifier) {
                return Some(resolved);
            }
        }
        self.workspace(importer, specifier, extension)
    }

    fn alias(&mut self, importer: &Path, specifier: &str) -> Option<String> {
        let directory = importer
            .parent()?
            .ancestors()
            .find(|dir| self.root.join(dir.join("tsconfig.json")).exists())?;
        let path = directory.join("tsconfig.json");
        let config = self
            .typescript
            .entry(path.clone())
            .or_insert_with(|| {
                let source = read_snapshot_file(self.root, &path)?;
                serde_json::from_slice(&strip_jsonc(source.as_bytes())?).ok()
            })
            .as_ref()?;
        // Inheritance can change the origin and interpretation of path mappings.
        if config.get("extends").is_some() {
            return None;
        }
        let options = config.get("compilerOptions")?;
        let paths = options.get("paths")?.as_object()?;
        let (targets, wildcard) = if let Some(exact) = paths.get(specifier) {
            (exact, "")
        } else {
            let (_, targets, wildcard) = paths
                .iter()
                .filter_map(|(key, targets)| {
                    let (prefix, suffix) = key.split_once('*')?;
                    if suffix.contains('*') {
                        return None;
                    }
                    let wildcard = specifier.strip_prefix(prefix)?.strip_suffix(suffix)?;
                    Some((prefix.len(), targets, wildcard))
                })
                .max_by_key(|(prefix_len, _, _)| *prefix_len)?;
            (targets, wildcard)
        };
        let base_url = options
            .get("baseUrl")
            .and_then(Value::as_str)
            .unwrap_or(".");
        let base = directory.join(base_url);
        let next = self.next;
        // Explicit aliases represent extensionless paths even for ESM importers.
        targets
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .find_map(|target| {
                let path = normalize(&base.join(target.replace('*', wildcard)))?;
                if next {
                    resolve_next_base(self.root, &path)
                } else {
                    resolve_base(self.root, &path, "ts")
                }
            })
    }

    fn workspace(&mut self, importer: &Path, specifier: &str, extension: &str) -> Option<String> {
        let (name, subpath) = package_specifier(specifier)?;
        let members = self
            .workspaces
            .get_or_insert_with(|| workspace_members(self.root));
        let (directory, package) = members.get(name)?.as_ref()?;
        let consumer = importer.parent()?.ancestors().find_map(|dir| {
            let path = dir.join("package.json");
            self.root
                .join(&path)
                .exists()
                .then(|| manifest(self.root, &path))
        })??;
        if consumer.get("name").and_then(Value::as_str) != Some(name)
            && !declared_dependency(&consumer, package, name)
        {
            return None;
        }
        let exports = package.get("exports")?;
        let key = subpath.map_or_else(|| ".".into(), |subpath| format!("./{subpath}"));
        let target = if key == "." && exports.is_string() {
            exports.as_str()?
        } else {
            exports.get(key)?.as_str()?
        };
        let target = target.strip_prefix("./")?;
        let base = normalize(&directory.join(target))?;
        (base.starts_with(directory)).then_some(())?;
        self.resolve_base(&base, extension)
    }
}

fn manifest(root: &Path, path: &Path) -> Option<Value> {
    serde_json::from_str(&read_snapshot_file(root, path)?).ok()
}

fn package_specifier(specifier: &str) -> Option<(&str, Option<&str>)> {
    let name_end = if specifier.starts_with('@') {
        let scope_end = specifier.find('/')?;
        specifier[scope_end + 1..]
            .find('/')
            .map(|end| end + scope_end + 1)
    } else {
        specifier.find('/')
    };
    let (name, suffix) = name_end.map_or((specifier, None), |end| {
        (&specifier[..end], Some(&specifier[end + 1..]))
    });
    (!name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@/._-".contains(&byte)))
    .then_some((name, suffix))
}

fn declared_dependency(consumer: &Value, package: &Value, name: &str) -> bool {
    [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .filter_map(|section| consumer.get(section)?.get(name)?.as_str())
    .any(|range| {
        matches!(range, "workspace:*" | "workspace:^" | "workspace:~")
            || package
                .get("version")
                .and_then(Value::as_str)
                .and_then(|version| semver::Version::parse(version).ok())
                .is_some_and(|version| {
                    let range = range.strip_prefix("workspace:").unwrap_or(range);
                    if let Ok(exact) = semver::Version::parse(range) {
                        version == exact
                    } else {
                        (range == "*" || range.starts_with(['^', '~', '=', '<', '>']))
                            && semver::VersionReq::parse(range)
                                .is_ok_and(|range| range.matches(&version))
                    }
                })
    })
}

type WorkspaceMembers = HashMap<String, Option<(PathBuf, Value)>>;

fn workspace_members(root: &Path) -> WorkspaceMembers {
    let mut members = WorkspaceMembers::new();
    let json = manifest(root, Path::new("package.json"));
    let pnpm = read_snapshot_file(root, Path::new("pnpm-workspace.yaml"))
        .and_then(|source| serde_yaml::from_str::<Value>(&source).ok());
    let patterns = if root.join("pnpm-workspace.yaml").exists() {
        pnpm.as_ref().and_then(|value| value.get("packages"))
    } else {
        json.as_ref()
            .and_then(|value| value.get("workspaces"))
            .map(|value| value.get("packages").unwrap_or(value))
    };
    let Some(patterns) = patterns.and_then(Value::as_array) else {
        return members;
    };
    let patterns: Vec<_> = patterns.iter().filter_map(Value::as_str).collect();
    let exclusions: Vec<_> = patterns
        .iter()
        .filter_map(|pattern| pattern.strip_prefix('!'))
        .filter_map(|pattern| {
            GlobBuilder::new(pattern)
                .literal_separator(true)
                .build()
                .ok()
        })
        .map(|glob| glob.compile_matcher())
        .collect();
    let mut directories = std::collections::BTreeSet::new();
    for pattern in patterns
        .into_iter()
        .filter(|pattern| !pattern.starts_with('!'))
    {
        directories.extend(expand_members(root, pattern));
    }
    for directory in directories {
        if exclusions
            .iter()
            .any(|matcher| matcher.is_match(&directory))
        {
            continue;
        }
        if let Some(package) = manifest(root, &directory.join("package.json")) {
            if let Some(name) = package.get("name").and_then(Value::as_str) {
                members
                    .entry(name.to_owned())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some((directory, package)));
            }
        }
    }
    members
}

fn expand_members(root: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut directories = vec![PathBuf::new()];
    for segment in pattern
        .trim_start_matches("./")
        .trim_end_matches('/')
        .split('/')
    {
        if segment.is_empty() || matches!(segment, "." | "..") || segment.contains("**") {
            return Vec::new();
        }
        let Ok(glob) = GlobBuilder::new(segment).literal_separator(true).build() else {
            return Vec::new();
        };
        let matcher = glob.compile_matcher();
        directories = directories
            .into_iter()
            .flat_map(|directory| matching_subdirectories(root, directory, &matcher))
            .collect();
    }
    directories
}

fn matching_subdirectories(
    root: &Path,
    directory: PathBuf,
    matcher: &globset::GlobMatcher,
) -> Vec<PathBuf> {
    std::fs::read_dir(root.join(&directory))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let traversable = !matches!(name.to_str(), Some("node_modules" | "vendor" | ".git"))
                && matcher.is_match(Path::new(&name))
                && entry.file_type().is_ok_and(|kind| kind.is_dir());
            traversable.then(|| directory.join(name))
        })
        .collect()
}

// Read trivia only outside quoted strings, including when checking a trailing comma.
fn after_trivia(source: &[u8], mut index: usize) -> Option<usize> {
    loop {
        match source.get(index..) {
            Some([byte, ..]) if byte.is_ascii_whitespace() => index += 1,
            Some([b'/', b'/', tail @ ..]) => {
                index += 2 + tail
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .unwrap_or(tail.len());
            }
            Some([b'/', b'*', tail @ ..]) => {
                index += 4 + tail.windows(2).position(|pair| pair == b"*/")?;
            }
            _ => return Some(index),
        }
    }
}

fn string_end(source: &[u8], opening: usize) -> Option<usize> {
    let mut index = opening + 1;
    loop {
        match *source.get(index)? {
            b'"' => return Some(index + 1),
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
}

fn strip_jsonc(source: &[u8]) -> Option<Vec<u8>> {
    let mut result = Vec::with_capacity(source.len());
    let mut index = after_trivia(source, 0)?;
    while let Some(&byte) = source.get(index) {
        let end = if byte == b'"' {
            string_end(source, index)?
        } else {
            index + 1
        };
        let next = after_trivia(source, end)?;
        if byte != b',' || !matches!(source.get(next), Some(b']' | b'}')) {
            result.extend_from_slice(&source[index..end]);
        }
        // Preserve token boundaries when discarding comments or whitespace.
        if end != next {
            result.push(b' ');
        }
        index = next;
    }
    Some(result)
}
