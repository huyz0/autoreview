use std::path::Path;

use anyhow::Context;
use autoreview_core::load_config;
use autoreview_schema::AutoreviewConfig;

use super::super::revision::{git_bytes, git_path_value, tree_entry};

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

    let Some((mode, blob)) = tree_entry(repo, head, CONFIG_PATH)? else {
        return Ok(local);
    };
    let source = format!("{head}:{CONFIG_PATH}");
    anyhow::ensure!(
        matches!(mode.as_str(), "100644" | "100755"),
        "{source} must be a regular file"
    );
    let yaml = git_bytes(repo, &["cat-file", "blob", &blob])?;
    let mut config: AutoreviewConfig =
        serde_yaml::from_slice(&yaml).with_context(|| format!("parse {source}"))?;

    // The reviewed commit can choose review policy. Host settings may use
    // credentials, launch configured tools, or publish review history.
    config.agents = local.agents;
    config.storage.history_dir = local.storage.history_dir;
    config.storage.sync = local.storage.sync;
    Ok(config)
}
