use std::path::Path;

use clap::{Args, Subcommand};

use super::revision::{checkout_snapshot, git_path_value, resolve_commit};

#[derive(Args)]
pub(crate) struct InventoryArgs {
    #[command(subcommand)]
    command: InventoryCommand,
}

#[derive(Subcommand)]
enum InventoryCommand {
    /// Report AI SDK imports, dependency declarations, and endpoint candidates as JSON
    AiSdks {
        /// Git revision to inventory
        #[arg(long = "ref", default_value = "HEAD")]
        reference: String,
    },
}

pub(crate) fn run(repo: &Path, args: InventoryArgs) -> anyhow::Result<()> {
    let InventoryCommand::AiSdks { reference } = args.command;
    let commit = resolve_commit(repo, &reference)?;
    let paths = git_path_value(
        repo,
        &["ls-tree", "--full-tree", "-r", "--name-only", "-z", &commit],
    )?;
    let paths: Vec<_> = paths.split_terminator('\0').map(str::to_owned).collect();
    let snapshot = checkout_snapshot(repo, &commit)?;
    let inventory = autoreview_core::analyzers::ai_sdk_inventory::inspect(snapshot.path(), &paths)?;
    #[derive(serde::Serialize)]
    struct Report {
        commit: String,
        #[serde(flatten)]
        inventory: autoreview_core::analyzers::ai_sdk_inventory::Inventory,
    }
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    serde_json::to_writer_pretty(&mut output, &Report { commit, inventory })?;
    use std::io::Write;
    writeln!(output)?;
    Ok(())
}
