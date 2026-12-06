//! Project lockfiles and immutable Git pack snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, ensure};
use autoreview_schema::{RulePackConfig, RulePackManifest, RulePackSourceConfig, RulePackTrust};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{MANIFEST_FILE_NAME, load_rule_packs_config, rule_packs_config_path, run_git};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockedPack {
    pub id: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_ref: Option<String>,
    pub path: String,
    pub version: String,
    pub commit: String,
    #[serde(default)]
    pub trust: RulePackTrust,
}

impl LockedPack {
    pub fn registration(&self) -> RulePackConfig {
        RulePackConfig {
            id: self.id.clone(),
            source: RulePackSourceConfig::Locked {
                url: self.url.clone(),
                commit: self.commit.clone(),
                path: self.path.clone(),
            },
            trust: self.trust,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Lockfile {
    version: u32,
    packs: Vec<LockedPack>,
}

fn lockfile_path(repo: &Path) -> PathBuf {
    repo.join(".autoreview/rulepacks.lock.yaml")
}

pub fn load_lockfile(repo: &Path) -> anyhow::Result<Vec<LockedPack>> {
    let path = lockfile_path(repo);
    let contents = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let lock: Lockfile =
        serde_yaml::from_str(&contents).with_context(|| format!("parsing {}", path.display()))?;
    ensure!(lock.version == 1, "unsupported rule pack lockfile version {}", lock.version);
    for pack in &lock.packs {
        validate_path(&pack.path)?;
        validate_commit(&pack.commit)?;
    }
    Ok(lock.packs)
}

pub fn save_lockfile(repo: &Path, mut packs: Vec<LockedPack>) -> anyhow::Result<()> {
    packs.sort_by(|left, right| left.id.cmp(&right.id));
    let data = serde_yaml::to_string(&Lockfile { version: 1, packs })?;
    atomic_write(&lockfile_path(repo), &data)
}

pub(super) fn atomic_write(path: &Path, data: &str) -> anyhow::Result<()> {
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(data.as_bytes())?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    Ok(())
}

pub fn lock_project(repo: &Path) -> anyhow::Result<File> {
    let location = run_git(
        repo,
        &["rev-parse", "--path-format=absolute", "--git-path", "autoreview-rulepacks.lock"],
    )?;
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(location)?;
    lock.lock()?;
    Ok(lock)
}

pub fn load_project_packs(repo: &Path) -> anyhow::Result<Vec<RulePackConfig>> {
    let mut configured = load_rule_packs_config(&rule_packs_config_path(repo))?;
    configured.extend(load_lockfile(repo)?.iter().map(LockedPack::registration));
    let mut ids = BTreeSet::new();
    for pack in &configured {
        ensure!(ids.insert(&pack.id), "duplicate registered rule pack ID '{}'", pack.id);
    }
    Ok(configured)
}

fn validate_commit(commit: &str) -> anyhow::Result<()> {
    ensure!(
        matches!(commit.len(), 40 | 64)
            && commit.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "expected a full Git commit SHA, got '{commit}'"
    );
    Ok(())
}

fn validate_path(path: &str) -> anyhow::Result<()> {
    let relative = Path::new(path);
    ensure!(
        path == "." || (!path.is_empty()
            && path.split('/').all(|part| {
                !part.is_empty()
                    && !part.ends_with(['.', ' '])
                    && !part.eq_ignore_ascii_case(".git")
            })
            && !path.contains(['\\', ':'])
            && relative.components().all(|part| matches!(part, Component::Normal(_)))),
        "invalid rule pack path '{path}'"
    );
    Ok(())
}

fn cache_path(cache: &Path, url: &str, commit: &str, path: &str) -> PathBuf {
    let digest = Sha256::digest(format!("{url}\0{commit}\0{path}").as_bytes());
    cache.join("managed-rulepacks").join(format!("{digest:x}"))
}

pub fn cached_pack(cache: &Path, url: &str, commit: &str, path: &str) -> anyhow::Result<PathBuf> {
    validate_commit(commit)?;
    validate_path(path)?;
    let directory = cache_path(cache, url, commit, path);
    ensure!(directory.is_dir(), "locked snapshot is missing from the cache");
    Ok(directory)
}

struct GitEntry {
    mode: String,
    object: String,
}

pub struct GitSnapshot {
    objects: tempfile::TempDir,
    entries: BTreeMap<String, GitEntry>,
    pub commit: String,
}

impl GitSnapshot {
    pub fn fetch(url: &str, reference: Option<&str>) -> anyhow::Result<Self> {
        let objects = tempfile::tempdir()?;
        let root = objects.path();
        run_git(root, &["init", "--bare", "-q"])?;
        run_git(root, &["remote", "add", "origin", "--", url])?;
        run_git(root, &["-c", "protocol.ext.allow=never", "fetch", "--depth", "1", "origin", "--", reference.unwrap_or("HEAD")])?;
        let commit = run_git(root, &["rev-parse", "--verify", "FETCH_HEAD^{commit}"])?;
        validate_commit(&commit)?;
        let tree = git_bytes(root, &["ls-tree", "-rz", "--full-tree", &commit])?;
        let mut entries = BTreeMap::new();
        for record in tree.split(|byte| *byte == 0).filter(|record| !record.is_empty()) {
            let record = std::str::from_utf8(record).context("Git tree paths must be UTF-8")?;
            let (metadata, path) = record.split_once('\t').context("invalid Git tree entry")?;
            let mut fields = metadata.split_whitespace();
            let mode = fields.next().context("missing Git tree entry mode")?.to_owned();
            let object = fields.nth(1).context("missing Git tree entry object")?.to_owned();
            entries.insert(path.to_owned(), GitEntry { mode, object });
        }
        Ok(Self { objects, entries, commit })
    }

    fn manifest_paths(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().filter_map(|path| {
            if path == MANIFEST_FILE_NAME {
                Some(".")
            } else if path.starts_with("packs/") {
                path.strip_suffix("/rulepack.yaml").filter(|path| *path != "packs")
            } else {
                None
            }
        })
    }

    pub fn manifest(&self, path: &str) -> anyhow::Result<RulePackManifest> {
        validate_path(path)?;
        let name = if path == "." {
            MANIFEST_FILE_NAME.to_owned()
        } else {
            format!("{path}/{MANIFEST_FILE_NAME}")
        };
        let entry = self.entries.get(&name).with_context(|| format!("missing manifest '{name}'"))?;
        ensure!(is_regular(entry), "'{name}' must be a regular file");
        let bytes = git_bytes(self.objects.path(), &["cat-file", "blob", &entry.object])?;
        let parsed: RulePackManifest =
            serde_yaml::from_slice(&bytes).with_context(|| format!("parsing '{name}'"))?;
        ensure!(!parsed.id.trim().is_empty(), "pack at '{path}' has an empty ID");
        Ok(parsed)
    }

    pub fn discover(&self) -> anyhow::Result<Vec<(String, RulePackManifest)>> {
        let mut ids = BTreeSet::new();
        self.manifest_paths().map(|path| {
            let manifest = self.manifest(path)?;
            ensure!(ids.insert(manifest.id.clone()), "duplicate pack ID '{}' in source", manifest.id);
            Ok((path.to_owned(), manifest))
        }).collect()
    }

    pub fn materialize(&self, cache: &Path, url: &str, path: &str) -> anyhow::Result<PathBuf> {
        self.manifest(path)?;
        let target = cache_path(cache, url, &self.commit, path);
        if target.is_dir() {
            return Ok(target);
        }
        let parent = target.parent().expect("cache entry has a parent");
        fs::create_dir_all(parent)?;
        let staged = tempfile::tempdir_in(parent)?;
        let prefix = if path == "." { String::new() } else { format!("{path}/") };
        let nested: Vec<_> = self.manifest_paths()
            .filter(|child| *child != path && child.starts_with(&prefix) && *child != ".")
            .map(|child| format!("{child}/"))
            .collect();
        for (name, entry) in self.entries.range(prefix.clone()..) {
            let Some(relative) = name.strip_prefix(&prefix) else { break };
            if nested.iter().any(|child| name.starts_with(child)) {
                continue;
            }
            validate_path(relative)?;
            ensure!(is_regular(entry), "managed packs require regular files: '{name}'");
            let destination = staged.path().join(relative);
            fs::create_dir_all(destination.parent().expect("pack file has a parent"))?;
            let bytes = git_bytes(self.objects.path(), &["cat-file", "blob", &entry.object])?;
            File::create_new(destination)?.write_all(&bytes)?;
        }
        match fs::rename(staged.path(), &target) {
            Ok(()) => Ok(target),
            Err(_) if target.is_dir() => Ok(target),
            Err(error) => Err(error.into()),
        }
    }
}

fn is_regular(entry: &GitEntry) -> bool {
    matches!(entry.mode.as_str(), "100644" | "100755")
}

fn git_bytes(root: &Path, arguments: &[&str]) -> anyhow::Result<Vec<u8>> {
    let output = Command::new("git").args(arguments).current_dir(root).output()?;
    ensure!(output.status.success(), "git {} failed: {}", arguments.join(" "), String::from_utf8_lossy(&output.stderr).trim());
    Ok(output.stdout)
}
