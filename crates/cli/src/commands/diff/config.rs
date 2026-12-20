use std::path::Path;

use anyhow::Context;
use autoreview_core::load_config;
use autoreview_schema::AutoreviewConfig;

use super::super::revision::{git_bytes, git_path_value};

const CONFIG_PATH: &str = ".autoreview/config.yaml";

pub(super) fn is_bare(repo: &Path) -> anyhow::Result<bool> {
    Ok(git_path_value(repo, &["rev-parse", "--is-bare-repository"])? == "true")
}

pub(super) fn load(repo: &Path, head: &str, bare: bool) -> anyhow::Result<AutoreviewConfig> {
    let path = repo.join(CONFIG_PATH);
    let local = load_config(&path).with_context(|| format!("load {}", path.display()))?;
    if !bare {
        return Ok(local);
    }

    let entry = git_path_value(
        repo,
        &["ls-tree", "--full-tree", "--format=%(objectmode) %(objectname)", head, "--", CONFIG_PATH],
    )?;
    if entry.is_empty() {
        return Ok(local);
    }
    let source = format!("{head}:{CONFIG_PATH}");
    let (mode, blob) = entry.split_once(' ').context("read config tree entry")?;
    anyhow::ensure!(
        matches!(mode, "100644" | "100755"),
        "{source} must be a regular file"
    );
    let yaml = git_bytes(repo, &["cat-file", "blob", blob])?;
    let mut config: AutoreviewConfig =
        serde_yaml::from_slice(&yaml).with_context(|| format!("parse {source}"))?;

    // The reviewed commit can choose review policy. Host settings may use
    // credentials, launch configured tools, or publish review history.
    config.agents = local.agents;
    config.storage.history_dir = local.storage.history_dir;
    config.storage.sync = local.storage.sync;
    Ok(config)
}

/// Where the execution settings in effect came from.
pub(super) enum ExecutionSource {
    User(std::path::PathBuf),
    MergeBase,
    Defaults,
}

impl std::fmt::Display for ExecutionSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(path) => write!(f, "{}", path.display()),
            Self::MergeBase => write!(f, "the merge base's {CONFIG_PATH}"),
            Self::Defaults => write!(f, "built-in defaults"),
        }
    }
}

fn execution_section(yaml: &[u8], source: &str) -> anyhow::Result<Option<autoreview_schema::ExecutionConfig>> {
    let value: serde_yaml::Value =
        serde_yaml::from_slice(yaml).with_context(|| format!("parse {source}"))?;
    value
        .get("execution")
        .map(|section| serde_yaml::from_value(section.clone()).with_context(|| format!("parse execution in {source}")))
        .transpose()
}

/// The `execution` settings, which decide what commands run. The reviewed
/// commit must not choose them, so they come from the user's own config
/// (`<config dir>/autoreview/config.yaml`), else the merge base's committed
/// config, else the defaults; never from the head commit or working tree.
pub(super) fn load_execution(
    repo: &Path,
    base: &str,
    head: &str,
) -> anyhow::Result<(autoreview_schema::ExecutionConfig, ExecutionSource)> {
    if let Some(path) = dirs::config_dir().map(|dir| dir.join("autoreview/config.yaml")) {
        match std::fs::read(&path) {
            Ok(yaml) => {
                if let Some(config) = execution_section(&yaml, &path.display().to_string())? {
                    return Ok((config, ExecutionSource::User(path)));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
        }
    }
    let merge_base = super::super::revision::merge_base(repo, base, head)?;
    let entry = git_path_value(
        repo,
        &["ls-tree", "--full-tree", "--format=%(objectmode) %(objectname)", &merge_base, "--", CONFIG_PATH],
    )?;
    if let Some(("100644" | "100755", blob)) = entry.split_once(' ') {
        let yaml = git_bytes(repo, &["cat-file", "blob", blob])?;
        if let Some(config) = execution_section(&yaml, &format!("{merge_base}:{CONFIG_PATH}"))? {
            return Ok((config, ExecutionSource::MergeBase));
        }
    }
    Ok((autoreview_schema::ExecutionConfig::default(), ExecutionSource::Defaults))
}
