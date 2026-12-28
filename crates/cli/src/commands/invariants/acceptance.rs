use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use autoreview_core::rule_factory::validate_rule_path_id;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::catalog::Candidate;
use super::saved::read_candidate;

pub(super) fn digest(value: &Value) -> anyhow::Result<String> {
    Ok(autoreview_core::hex(Sha256::digest(serde_json::to_vec(value)?)))
}

fn snapshot(candidate: &Candidate, revision: &str) -> anyhow::Result<Value> {
    let mut policy = serde_json::to_value(candidate)?;
    policy
        .as_object_mut()
        .context("invalid invariant record")?
        .remove("binding");
    Ok(json!({"revision": revision, "candidate": policy}))
}

fn acceptance_dir(root: &Path, id: &str) -> anyhow::Result<(PathBuf, bool)> {
    let folder = root
        .join(".autoreview/invariant-drafts")
        .join(id)
        .canonicalize()?;
    anyhow::ensure!(
        folder.starts_with(root),
        "invariant directory must be inside the repository"
    );
    let dir = folder.join("acceptance");
    let present = match dir.symlink_metadata() {
        Ok(meta) => {
            anyhow::ensure!(
                meta.is_dir(),
                "invariant acceptance requires a regular directory"
            );
            true
        }
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    Ok((dir, present))
}

pub(super) fn status(root: &Path, candidate: &Candidate, revision: &str) -> anyhow::Result<Value> {
    let digest = digest(&snapshot(candidate, revision)?)?;
    let (dir, present) = acceptance_dir(root, &candidate.id)?;
    let path = dir.join(format!("{digest}.json"));
    match path.symlink_metadata() {
        Ok(meta) => {
            anyhow::ensure!(
                meta.is_file(),
                "invariant acceptance requires a regular record"
            );
            let record: Value = serde_json::from_slice(&std::fs::read(path)?)?;
            anyhow::ensure!(
                record["version"] == digest && record["snapshot"] == snapshot(candidate, revision)?,
                "invariant acceptance record does not match its content"
            );
            Ok(json!({"status": "accepted", "version": digest, "acceptedAt": record["acceptedAt"]}))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let changed = present && std::fs::read_dir(dir)?.next().transpose()?.is_some();
            Ok(json!({"status": if changed { "changed" } else { "pending" }, "version": digest}))
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn accept(repo: &Path, id: &str, expected: Option<&str>) -> anyhow::Result<()> {
    validate_rule_path_id(id)?;
    let root = repo.canonicalize()?;
    let (revision, candidate) =
        read_candidate(&root, id)?.with_context(|| format!("no saved invariant '{id}'"))?;
    let reviewed = snapshot(&candidate, &revision)?;
    let version = digest(&reviewed)?;
    anyhow::ensure!(
        expected.is_none_or(|expected| expected == version),
        "invariant changed since it was displayed"
    );
    if status(&root, &candidate, &revision)?["status"] == "accepted" {
        return Ok(());
    }
    let (dir, present) = acceptance_dir(&root, id)?;
    if !present {
        match std::fs::create_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                acceptance_dir(&root, id)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    let mut staged = tempfile::NamedTempFile::new_in(&dir)?;
    serde_json::to_writer_pretty(
        &mut staged,
        &json!({"version": version, "snapshot": reviewed, "acceptedAt": chrono::Utc::now().to_rfc3339()}),
    )?;
    staged.write_all(b"\n")?;
    match staged.persist_noclobber(dir.join(format!("{version}.json"))) {
        Ok(_) => Ok(()),
        Err(error)
            if error.error.kind() == ErrorKind::AlreadyExists
                && status(&root, &candidate, &revision)?["status"] == "accepted" =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}
