//! Settings for execution-verified review: throwaway tests that autoreview
//! writes, runs against the base and head commits, and then deletes.
//!
//! The reviewed commit must never choose what runs, so the CLI ignores
//! this section in the head commit's config and reads it only from the
//! user's own config or the merge base's committed config.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{Severity, Tier};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionConfig {
    /// Most findings and probe risks tested in one review.
    #[serde(default = "default_max_targets")]
    pub max_targets: usize,
    /// Lowest severity of a correctness finding that gets a test. `low`
    /// also tests findings the model was unsure mattered, which costs more
    /// but shows how often execution confirms a doubtful finding.
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    /// Wall-clock limit for one test run, build included.
    #[serde(default = "default_run_timeout_sec")]
    pub run_timeout_sec: u64,
    /// Limit for the builds before the first test, of all projects together.
    /// For Rust and Go with the built-in commands. At least `run_timeout_sec`.
    #[serde(default = "default_setup_timeout_sec")]
    pub setup_timeout_sec: u64,
    /// Limit for one run of Clippy or golangci-lint, which build the reviewed
    /// code in every review. 0 is no limit.
    #[serde(default = "default_linter_timeout_sec")]
    pub linter_timeout_sec: u64,
    /// `auto` runs Clippy in bwrap when that works here, as it starts build
    /// scripts and macros of the reviewed code in every review. `none` runs it
    /// directly, for a build that needs more than the sandbox gives.
    #[serde(default)]
    pub linter_sandbox: SandboxMode,
    /// How many runs on head must all fail before a failure counts.
    #[serde(default = "default_flake_runs")]
    pub flake_runs: u32,
    /// Rounds the model gets to fix a test that does not build.
    #[serde(default = "default_repair_rounds")]
    pub repair_rounds: u32,
    /// Triage tiers that get probe tests.
    #[serde(default = "default_probe_tiers")]
    pub probe_tiers: Vec<Tier>,
    /// Allow tests to reach the network. Off by default: a test run
    /// executes code from the reviewed change.
    #[serde(default)]
    pub network: bool,
    /// Directories under the home directory or `/run` a test may read
    /// besides the toolchain ones autoreview keeps (`~/` is expanded). The
    /// rest of both is hidden from tests.
    #[serde(default)]
    pub readable_paths: Vec<String>,
    /// Environment variables a test gets besides the ones build tools need.
    /// The rest of the environment, tokens and passwords included, is
    /// withheld. Exact names only.
    #[serde(default)]
    pub pass_env: Vec<String>,
    /// Test command templates by language, replacing the built-in ones.
    /// Placeholders: `{file}` (the test file, relative to `{project}`),
    /// `{name}` (the test name), `{stem}` (the file name without its
    /// extension), `{dir}` (the file's directory, relative to
    /// `{project}`, starting with `./`) and `{race}` (` -race` for a Go
    /// data-race test, else empty). The command runs in the nearest
    /// directory above the test file that holds the language's manifest.
    #[serde(default)]
    pub commands: BTreeMap<String, String>,
    /// `auto` runs tests in bwrap (or unshare) when one works here. `none`
    /// runs them directly, for reviews that already run inside a sandbox
    /// or throwaway container, where nesting one adds nothing.
    #[serde(default)]
    pub sandbox: SandboxMode,
    /// What one run may use, besides its time. Also for Clippy and
    /// golangci-lint, but with no default for the memory.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Checked fixes: how a suggested patch is built and tested before it
    /// is offered.
    #[serde(default)]
    pub fix: FixConfig,
}

/// `execution.limits`: a run that uses more is stopped. autoreview also stops
/// one that leaves the computer nearly without memory or disk, which has no
/// setting.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitsConfig {
    /// Memory of all processes of a run together. 0 is no limit. By default
    /// three quarters of what the computer or container has.
    #[serde(default)]
    pub memory_mb: Option<u64>,
    /// Processes of a run at one time, 2048 by default. 0 is no limit.
    #[serde(default)]
    pub processes: Option<u32>,
}

/// `execution.fix`: settings for checking (and later writing) fixes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixConfig {
    /// Most tool patches checked, and most findings that the model is asked
    /// to fix, in one review.
    #[serde(default = "default_max_fixes")]
    pub max_fixes: usize,
    /// Retries a fixer gets with the failing check's output.
    #[serde(default = "default_fix_rounds")]
    pub fix_rounds: u32,
    /// Which existing tests must still pass.
    #[serde(default)]
    pub test_scope: FixTestScope,
    /// Compile-check templates by language, replacing the built-in ones.
    /// Placeholders: `{dir}` (the changed file's directory relative to the
    /// project, starting with `./`). Runs in the project directory.
    #[serde(default)]
    pub build_commands: BTreeMap<String, String>,
    /// Package test templates by language, replacing the built-in ones.
    /// Same placeholders and directory as `buildCommands`.
    #[serde(default)]
    pub test_commands: BTreeMap<String, String>,
}

/// Which existing tests a fix must keep passing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FixTestScope {
    /// The tests of each package (Go package, Rust crate, Python or
    /// JavaScript directory) the fix changes.
    #[default]
    Package,
    /// No existing tests are run.
    None,
}

fn default_max_fixes() -> usize {
    3
}

fn default_fix_rounds() -> u32 {
    2
}

impl Default for FixConfig {
    fn default() -> Self {
        Self {
            max_fixes: default_max_fixes(),
            fix_rounds: default_fix_rounds(),
            test_scope: FixTestScope::Package,
            build_commands: BTreeMap::new(),
            test_commands: BTreeMap::new(),
        }
    }
}

/// Whether test runs get autoreview's own sandbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    #[default]
    Auto,
    None,
}

impl SandboxMode {
    /// Parses a command-line value: `auto` or `none`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

fn default_max_targets() -> usize {
    5
}

fn default_min_severity() -> Severity {
    Severity::Medium
}

fn default_setup_timeout_sec() -> u64 {
    900
}

fn default_linter_timeout_sec() -> u64 {
    1800
}

fn default_run_timeout_sec() -> u64 {
    120
}

fn default_flake_runs() -> u32 {
    3
}

fn default_repair_rounds() -> u32 {
    3
}

fn default_probe_tiers() -> Vec<Tier> {
    vec![Tier::Deep]
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            max_targets: default_max_targets(),
            min_severity: default_min_severity(),
            run_timeout_sec: default_run_timeout_sec(),
            setup_timeout_sec: default_setup_timeout_sec(),
            linter_timeout_sec: default_linter_timeout_sec(),
            linter_sandbox: SandboxMode::default(),
            flake_runs: default_flake_runs(),
            repair_rounds: default_repair_rounds(),
            probe_tiers: default_probe_tiers(),
            network: false,
            readable_paths: Vec::new(),
            pass_env: Vec::new(),
            commands: BTreeMap::new(),
            sandbox: SandboxMode::Auto,
            limits: LimitsConfig::default(),
            fix: FixConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_take_defaults() {
        let config: ExecutionConfig =
            serde_yaml::from_str("commands:\n  rust: cargo nextest run {name}\n").unwrap();
        assert_eq!(config.max_targets, 5);
        assert_eq!(config.min_severity, Severity::Medium);
        assert_eq!(config.flake_runs, 3);
        assert_eq!(config.probe_tiers, vec![Tier::Deep]);
        assert!(!config.network);
        assert!(config.pass_env.is_empty());
        assert_eq!(config.commands["rust"], "cargo nextest run {name}");
        assert_eq!(config.sandbox, SandboxMode::Auto);
        assert_eq!(config.fix, FixConfig::default());
    }

    #[test]
    fn fix_settings_parse() {
        let config: ExecutionConfig = serde_yaml::from_str(
            "fix:\n  fixRounds: 1\n  testScope: none\n  buildCommands:\n    go: go vet {dir}\n",
        )
        .unwrap();
        assert_eq!(config.fix.fix_rounds, 1);
        assert_eq!(config.fix.max_fixes, 3);
        assert_eq!(config.fix.test_scope, FixTestScope::None);
        assert_eq!(config.fix.build_commands["go"], "go vet {dir}");
    }

    #[test]
    fn limits_parse() {
        let config: ExecutionConfig = serde_yaml::from_str("limits:\n  memoryMb: 4096\n").unwrap();
        assert_eq!(config.limits, LimitsConfig { memory_mb: Some(4096), processes: None });
    }

    #[test]
    fn low_severity_findings_can_be_tested() {
        let config: ExecutionConfig = serde_yaml::from_str("minSeverity: low\n").unwrap();
        assert_eq!(config.min_severity, Severity::Low);
    }

    #[test]
    fn the_sandbox_can_be_turned_off() {
        let config: ExecutionConfig = serde_yaml::from_str("sandbox: none\n").unwrap();
        assert_eq!(config.sandbox, SandboxMode::None);
        assert_eq!(SandboxMode::parse("none"), Some(SandboxMode::None));
        assert_eq!(SandboxMode::parse("off"), None);
    }
}
