use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Write};
use std::path::Path;

use anyhow::{Context, ensure};
use autoreview_core::rule_packs::managed::{
    GitSnapshot, LockedPack, cached_pack, load_lockfile, load_project_packs, lock_project,
    save_lockfile,
};
use autoreview_core::rule_packs::{
    default_rule_packs_cache_root, load_rule_packs_config, resolve_rule_packs, rule_packs_config_path,
    save_rule_packs_config,
};
use autoreview_schema::{
    RulePackConfig, RulePackManifest, RulePackSourceConfig, RulePackTrust, RulePacksFile,
};

use super::{report_validation_errors, validate_pack};

pub fn git_source(repo: &Path, source: &str, explicit: bool) -> Option<String> {
    if ["https://", "http://", "ssh://", "git://", "file://"].iter().any(|prefix| source.starts_with(prefix))
        || (source.contains('@') && source.contains(':'))
    {
        return Some(source.to_owned());
    }
    let local = repo.join(source);
    if is_local_git_source(&local, explicit) {
        return local.canonicalize().ok().and_then(|path| path.into_os_string().into_string().ok());
    }
    let (owner, name) = source.split_once('/')?;
    let slug = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    };
    (!local.exists() && slug(owner) && slug(name)).then(|| format!("https://github.com/{source}"))
}

fn is_local_git_source(path: &Path, explicit: bool) -> bool {
    if !path.is_dir() {
        return false;
    }
    if path.extension().is_some_and(|extension| extension == "git") {
        return true;
    }
    path.join(".git").exists() && (explicit || !path.join("rulepack.yaml").is_file())
}

pub fn find(repo: &Path, source: &str, reference: Option<&str>) -> anyhow::Result<()> {
    let url = git_source(repo, source, true).context("expected a Git source")?;
    let snapshot = GitSnapshot::fetch(&url, reference)?;
    let choices = snapshot.discover()?;
    ensure!(!choices.is_empty(), "no rule packs found at the root or under packs/");
    for (path, manifest) in choices {
        println!("{}\t{}\t{path}\t{}", manifest.id, manifest.version, manifest.description);
    }
    Ok(())
}

fn select(
    choices: &[(String, RulePackManifest)],
    ids: &[String],
    all: bool,
) -> anyhow::Result<Vec<usize>> {
    ensure!(!choices.is_empty(), "no rule packs found at the root or under packs/");
    if all || ids.is_empty() && choices.len() == 1 {
        return Ok((0..choices.len()).collect());
    }
    if !ids.is_empty() {
        return ids.iter().map(|id| {
            choices.iter().position(|(_, manifest)| &manifest.id == id)
                .with_context(|| format!("unknown pack '{id}'"))
        }).collect::<anyhow::Result<BTreeSet<_>>>().map(|indices| indices.into_iter().collect());
    }
    let available = choices.iter().map(|(_, manifest)| manifest.id.as_str()).collect::<Vec<_>>();
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "select packs with --pack <id> or --all. Available packs: {}",
        available.join(", ")
    );
    for (index, (path, manifest)) in choices.iter().enumerate() {
        eprintln!("  {}. {} ({}) — {path}", index + 1, manifest.id, manifest.version);
    }
    eprint!("Select pack numbers separated by spaces, or press Enter to cancel: ");
    io::stderr().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let selected: BTreeSet<_> = input.split_whitespace().map(|item| {
        let number = item.parse::<usize>().ok().filter(|number| (1..=choices.len()).contains(number))
            .with_context(|| format!("invalid pack selection '{item}'"))?;
        Ok(number - 1)
    }).collect::<anyhow::Result<_>>()?;
    Ok(selected.into_iter().collect())
}

fn validate_registrations(
    repo: &Path,
    cache: &Path,
    managed: &[LockedPack],
    changed: &BTreeSet<String>,
) -> anyhow::Result<()> {
    let mut configured = load_rule_packs_config(&rule_packs_config_path(repo))?;
    configured.extend(managed.iter().map(LockedPack::registration));
    validate_set(repo, cache, configured, managed, changed)
}

fn validate_set(
    repo: &Path,
    cache: &Path,
    configured: Vec<RulePackConfig>,
    managed: &[LockedPack],
    changed: &BTreeSet<String>,
) -> anyhow::Result<()> {
    let mut ids = BTreeSet::new();
    for pack in &configured {
        ensure!(ids.insert(&pack.id), "a pack with id '{}' is already registered", pack.id);
    }
    // Use the same collision precedence as review. Reject failures in any
    // pack so an update cannot silently displace another pack's rule IDs.
    for (id, result) in resolve_rule_packs(repo, cache, &configured) {
        let resolved = result.with_context(|| format!("validating rule pack '{id}'"))?;
        if changed.contains(&id) {
            let (manifest, checks) = validate_pack(&resolved.local_path)?;
            report_validation_errors(&resolved.local_path, &checks.errors)?;
            let locked = managed.iter().find(|pack| pack.id == id).expect("changed pack is managed");
            ensure!(manifest.version == locked.version, "pack '{id}' version does not match the lockfile");
        }
    }
    Ok(())
}

pub fn add(
    repo: &Path,
    url: &str,
    reference: Option<&str>,
    ids: &[String],
    all: bool,
    shadow: bool,
) -> anyhow::Result<()> {
    let snapshot = GitSnapshot::fetch(url, reference)?;
    let choices = snapshot.discover()?;
    let selected = select(&choices, ids, all)?;
    if selected.is_empty() {
        return Ok(());
    }
    let _lock = lock_project(repo)?;
    let cache = default_rule_packs_cache_root();
    let mut packs = load_lockfile(repo)?;
    let mut changed = BTreeSet::new();
    for index in selected {
        let (path, manifest) = &choices[index];
        snapshot.materialize(&cache, url, path)?;
        changed.insert(manifest.id.clone());
        packs.push(LockedPack {
            id: manifest.id.clone(),
            url: url.to_owned(),
            requested_ref: reference.map(str::to_owned),
            path: path.clone(),
            version: manifest.version.clone(),
            commit: snapshot.commit.clone(),
            trust: if shadow { RulePackTrust::Shadow } else { RulePackTrust::Full },
        });
    }
    validate_registrations(repo, &cache, &packs, &changed)?;
    save_lockfile(repo, packs)?;
    for id in changed {
        println!("Registered rule pack '{id}' at {}.", snapshot.commit);
    }
    Ok(())
}

pub fn list(repo: &Path, configured: &mut Vec<RulePackConfig>) -> anyhow::Result<bool> {
    let packs = load_lockfile(repo)?;
    if packs.is_empty() {
        return Ok(false);
    }
    let cache = default_rule_packs_cache_root();
    println!("Managed rule packs:");
    for pack in packs {
        let status = if cached_pack(&cache, &pack.url, &pack.commit, &pack.path).is_ok() {
            "cached"
        } else {
            "missing"
        };
        let trust = match pack.trust {
            RulePackTrust::Shadow => "shadow",
            RulePackTrust::Full => "full",
        };
        println!("  {} {} [{trust}] {} ({}) at {} [{status}]", pack.id, pack.version, pack.url, pack.path, pack.commit);
    }
    configured.retain(|pack| !matches!(pack.source, RulePackSourceConfig::Locked { .. }));
    Ok(true)
}

#[derive(Default)]
struct Snapshots(BTreeMap<(String, Option<String>), GitSnapshot>);

impl Snapshots {
    fn fetch(&mut self, url: &str, reference: Option<&str>) -> anyhow::Result<&GitSnapshot> {
        let key = (url.to_owned(), reference.map(str::to_owned));
        match self.0.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => Ok(entry.into_mut()),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let snapshot = GitSnapshot::fetch(url, reference)?;
                Ok(entry.insert(snapshot))
            }
        }
    }
}

pub fn install(repo: &Path, offline: bool) -> anyhow::Result<()> {
    let packs = load_lockfile(repo)?;
    let cache = default_rule_packs_cache_root();
    let mut snapshots = Snapshots::default();
    let mut ids = BTreeSet::new();
    for pack in &packs {
        ids.insert(pack.id.clone());
        if cached_pack(&cache, &pack.url, &pack.commit, &pack.path).is_ok() {
            continue;
        }
        ensure!(!offline, "pack '{}' at {} is missing from the offline cache", pack.id, pack.commit);
        let snapshot = snapshots.fetch(&pack.url, Some(&pack.commit))
            .with_context(|| format!("restoring pack '{}' at {}", pack.id, pack.commit))?;
        ensure!(snapshot.commit == pack.commit, "remote returned the wrong commit for '{}'", pack.id);
        snapshot.materialize(&cache, &pack.url, &pack.path)
            .with_context(|| format!("restoring pack '{}' at {}", pack.id, pack.commit))?;
    }
    if !packs.is_empty() {
        // Legacy Git sources are dynamic and must not trigger network I/O
        // during an offline restore of the managed set.
        if offline {
            validate_managed_only(repo, &cache, &packs, &ids)?;
        } else {
            validate_registrations(repo, &cache, &packs, &ids)?;
        }
    }
    println!("Restored {} managed rule pack(s).", packs.len());
    Ok(())
}

fn validate_managed_only(
    repo: &Path,
    cache: &Path,
    packs: &[LockedPack],
    ids: &BTreeSet<String>,
) -> anyhow::Result<()> {
    let configured = load_project_packs(repo)?
        .into_iter()
        .filter(|pack| !matches!(pack.source, RulePackSourceConfig::Git { .. }))
        .collect();
    validate_set(repo, cache, configured, packs, ids)
}

pub fn change(repo: &Path, ids: &[String], update: bool) -> anyhow::Result<()> {
    let _lock = if update { Some(lock_project(repo)?) } else { None };
    let mut packs = load_lockfile(repo)?;
    for id in ids {
        ensure!(packs.iter().any(|pack| &pack.id == id), "unknown managed pack '{id}'");
    }
    let cache = default_rule_packs_cache_root();
    let mut snapshots = Snapshots::default();
    let mut changed = BTreeSet::new();
    let mut messages = Vec::new();
    for pack in packs.iter_mut().filter(|pack| ids.is_empty() || ids.contains(&pack.id)) {
        let snapshot = snapshots.fetch(&pack.url, pack.requested_ref.as_deref())
            .with_context(|| format!("resolving requested ref for '{}'", pack.id))?;
        if snapshot.commit == pack.commit {
            messages.push(format!("{}: up to date at {}", pack.id, pack.commit));
            continue;
        }
        messages.push(format!("{}: {} -> {}", pack.id, pack.commit, snapshot.commit));
        if update {
            let manifest = snapshot.manifest(&pack.path)?;
            ensure!(manifest.id == pack.id, "expected pack '{}' at '{}', found '{}'", pack.id, pack.path, manifest.id);
            snapshot.materialize(&cache, &pack.url, &pack.path)?;
            pack.commit.clone_from(&snapshot.commit);
            pack.version = manifest.version;
            changed.insert(pack.id.clone());
        }
    }
    if !changed.is_empty() {
        validate_registrations(repo, &cache, &packs, &changed)?;
        save_lockfile(repo, packs)?;
    }
    for message in messages {
        println!("{message}");
    }
    Ok(())
}

pub fn remove(repo: &Path, ids: &[String]) -> anyhow::Result<()> {
    let _lock = lock_project(repo)?;
    let config = rule_packs_config_path(repo);
    let mut legacy = load_rule_packs_config(&config)?;
    let mut managed = load_lockfile(repo)?;
    for id in ids {
        ensure!(legacy.iter().any(|pack| &pack.id == id) || managed.iter().any(|pack| &pack.id == id), "unknown rule pack '{id}'");
    }
    let remove_legacy = legacy.iter().any(|pack| ids.contains(&pack.id));
    let remove_managed = managed.iter().any(|pack| ids.contains(&pack.id));
    let original_config = if remove_legacy && remove_managed {
        Some(legacy.clone())
    } else {
        None
    };
    if remove_legacy {
        legacy.retain(|pack| !ids.contains(&pack.id));
        save_rule_packs_config(&config, &RulePacksFile { packs: legacy })?;
    }
    if remove_managed {
        managed.retain(|pack| !ids.contains(&pack.id));
        if let Err(error) = save_lockfile(repo, managed) {
            if let Some(packs) = original_config {
                save_rule_packs_config(&config, &RulePacksFile { packs })
                    .with_context(|| format!("lockfile write failed ({error:#}) and restoring the previous config failed"))?;
            }
            return Err(error);
        }
    }
    for id in ids {
        println!("Removed rule pack '{id}'.");
    }
    Ok(())
}
