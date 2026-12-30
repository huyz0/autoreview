mod commands;
mod render;

use clap::{Parser, Subcommand};

use autoreview_schema::{AgentBackendKind, Tier};
use commands::apply::{run_apply, run_keep_test};
use commands::auth::{run_auth_login, run_auth_logout, run_auth_status};
use commands::diff::{run_diff_or_watch, DiffCommandOptions};
use commands::doctor::run_doctor;
use commands::explain::run_explain;
use commands::feedback::{run_feedback, run_missed_report};
use commands::history::{run_history_costs, run_history_sync};
use commands::rules::{
    run_rules_bench, run_rules_mine, run_rules_mine_bitbucket_comments,
    run_rules_mine_bugfix_commits, run_rules_mine_code, run_rules_mine_comments,
    run_rules_mine_linter_config, run_rules_mine_llm_patterns, run_rules_mine_suppressions,
    run_rules_packs, run_rules_packs_add, run_rules_packs_refresh, run_rules_packs_validate,
    run_rules_review, run_rules_rollback, run_rules_shadow_log,
};
use commands::skills::{run_skills_list, run_skills_mine, run_skills_review, run_skills_rollback};
use commands::skills_bench::run_skills_bench;
use commands::spec::{run_spec_draft, run_spec_review, SpecDraftOptions};

#[derive(Parser)]
#[command(
    name = "autoreview",
    version,
    about = "Portable, hierarchical, deterministic-first code review CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check that required tools (git, claude, ast-grep, analyzers) are available
    Doctor,
    /// Review the diff between two refs (default: origin/main...HEAD)
    Diff(DiffArgs),
    /// Apply a finding's suggested patch, gated by a `git apply --check` sanity check
    Apply {
        finding_id: String,
        /// Instead of the patch, add the test that reproduced the finding
        /// (written by `--execute` or `autoreview fix`) to the working tree as a regression test
        #[arg(long, conflicts_with = "check")]
        keep_test: bool,
        /// Before writing the patch, run it in a scratch checkout of the
        /// reviewed head: it must apply, the finding must be gone, the code
        /// must build and the tests must pass. A rejected fix is not applied.
        #[arg(long)]
        check: bool,
        /// With --check: `auto` (default) builds and tests in bwrap or
        /// unshare; `none` runs them directly. Overrides `execution.sandbox`.
        #[arg(long, requires = "check", value_parser = ["auto", "none"])]
        sandbox: Option<String>,
        /// With --check: allow running the build and tests without a sandbox
        /// when neither bwrap nor unshare works here.
        #[arg(long, requires = "check")]
        untrusted: bool,
    },
    /// Ask the configured model to fix a finding, and check the fix in a
    /// scratch checkout of the reviewed head (it must apply, the finding
    /// must be gone, the code must build and the tests must pass). A
    /// failed check goes back to the model for another try.
    Fix {
        finding_id: String,
        /// Write the fix to the working tree when no check failed
        #[arg(long)]
        apply: bool,
        /// Don't write a test for a finding that has none, nor use one that
        /// an earlier `fix` wrote. Without a test, a model's fix comes out as
        /// `builds` at most
        #[arg(long)]
        no_test: bool,
        /// `auto` (default) builds and tests in bwrap or unshare; `none`
        /// runs them directly. Overrides `execution.sandbox`.
        #[arg(long, value_parser = ["auto", "none"])]
        sandbox: Option<String>,
        /// Allow running the build and tests without a sandbox when neither
        /// bwrap nor unshare works here.
        #[arg(long)]
        untrusted: bool,
    },
    /// Show why a finding fired: its recorded source, and (for a
    /// deterministic rule) the exact rule definition it matched
    Explain { finding_id: String },
    /// Read a saved review report without running another review
    Report(commands::report::ReportArgs),
    /// Browse discovered and saved invariants without running checks
    Invariants(commands::invariants::InvariantsArgs),
    /// Collect structured dependency observations from a Git revision
    Inventory(commands::inventory::InventoryArgs),
    /// Record a verdict on a finding, or report a missed finding. --fp/--tp
    /// are the quick/generic verdicts; --doesnt-apply/--accepted-risk/
    /// --fix-in-followup record a more specific reason a finding wasn't
    /// acted on (modeled on Aviator Verify's waiver taxonomy) — all three
    /// still count as a confirmed true positive for rule-precision
    /// purposes, but --doesnt-apply does NOT count as evidence the rule
    /// itself is wrong the way --fp does.
    Feedback(FeedbackArgs),
    /// Manage the learned-rule factory: mine candidates from findings/PR
    /// comments/code, review/approve into shadow mode, bench against
    /// history, and the automatic shadow -> promoted lifecycle diff.rs runs
    /// on every review.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Manage review skills (list, mine, bench, review, rollback)
    Skills {
        #[command(subcommand)]
        action: SkillsAction,
    },
    /// Manage local run/event history
    History {
        #[command(subcommand)]
        action: HistoryAction,
    },
    /// Manage .autoreview/spec.md, the optional acceptance-criteria spec
    /// `autoreview diff` checks the change against (Initiative 3)
    Spec {
        #[command(subcommand)]
        action: SpecAction,
    },
    /// Manage GitHub/Bitbucket credentials for network-backed mining
    /// sources (rules mine --from-bitbucket-comments, and GitHub sources
    /// beyond the existing gh-shelling-out --from-comments)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
}

#[derive(clap::Args)]
struct DiffArgs {
    #[arg(long, default_value = "origin/main")]
    base: String,
    #[arg(long, default_value = "HEAD")]
    head: String,
    #[arg(long)]
    tier: Option<String>,
    #[arg(long)]
    aspects: Option<String>,
    /// Limit findings to the given subcategory labels
    #[arg(long, value_delimiter = ',')]
    subcategories: Option<Vec<String>>,
    #[arg(long = "max-usd")]
    max_usd: Option<f64>,
    /// Suppress findings whose fingerprint was already reported in the most recent prior run on this repo
    #[arg(long)]
    incremental: bool,
    /// Run deterministic analyzers only, without calling model backends
    #[arg(long)]
    static_only: bool,
    /// Limit deterministic findings to changed lines or related locations on changed lines
    #[arg(long)]
    changed_lines: bool,
    /// Compare static findings with the merge base to keep newly introduced issues
    #[arg(long)]
    new_findings: bool,
    /// Fail if review coverage is incomplete or the head changes during review
    #[arg(long, conflicts_with = "watch")]
    require_complete: bool,
    /// Require a complete review of this exact full commit ID
    #[arg(long, conflicts_with = "watch")]
    expected_head: Option<String>,
    /// Also write the machine-readable report to this path
    #[arg(long)]
    report_json: Option<std::path::PathBuf>,
    /// Print a finding count instead of individual findings in the terminal
    #[arg(long)]
    no_finding_details: bool,
    /// Commit-bound CI evidence JSON for linked invariant checks
    #[arg(long)]
    invariant_ci_results: Option<std::path::PathBuf>,
    /// Read curated Markdown and text evidence from a local directory for AI specialists
    #[arg(long, conflicts_with = "static_only")]
    context_dir: Option<std::path::PathBuf>,
    /// Read an explicit UTF-8 evidence file before directory entries (repeatable)
    #[arg(long, conflicts_with = "static_only")]
    context_file: Vec<std::path::PathBuf>,
    /// Use the local RustSec database to audit changed Cargo.lock files
    #[arg(long)]
    audit_rust_deps: bool,
    /// Which agent backend drives specialists: claude-code (default), pi, local-llm, or openai-compatible
    #[arg(long)]
    backend: Option<String>,
    /// Run throwaway tests (comma-separated): `repro` writes a test per
    /// correctness finding and runs it on base and head; `probe` writes
    /// tests for the change's intent and reports the ones that fail; `fix`
    /// checks the patches that tools and the reviewer suggested, and writes
    /// checked model fixes for findings
    #[arg(long, value_delimiter = ',', conflicts_with = "static_only")]
    execute: Vec<String>,
    /// Allow --execute to run tests without a sandbox when neither bwrap
    /// nor unshare works here. Tests run code from the reviewed change.
    #[arg(long, requires = "execute")]
    execute_untrusted: bool,
    /// `auto` (default) runs --execute tests in bwrap or unshare; `none`
    /// runs them directly, for reviews already inside a sandbox or
    /// throwaway container. Overrides `execution.sandbox` in config.
    #[arg(long, requires = "execute", value_parser = ["auto", "none"])]
    execute_sandbox: Option<String>,
    /// Re-run automatically whenever base...head changes (e.g. a new
    /// commit lands on head) instead of running once and exiting
    #[arg(long)]
    watch: bool,
    /// Seconds between change checks in --watch mode
    #[arg(long, default_value_t = 3)]
    watch_interval: u64,
}

#[derive(clap::Args)]
struct FeedbackArgs {
    id: String,
    #[arg(long)]
    fp: bool,
    #[arg(long)]
    tp: bool,
    /// The rule is valid in general but doesn't apply to this specific case
    #[arg(long)]
    doesnt_apply: bool,
    /// The finding is real; the author accepts the risk and won't fix it
    #[arg(long)]
    accepted_risk: bool,
    /// The finding is real and will be fixed in a separate follow-up PR
    #[arg(long)]
    fix_in_followup: bool,
    #[arg(long)]
    missed: Option<String>,
    #[arg(long)]
    note: Option<String>,
}

#[derive(Subcommand)]
enum AuthAction {
    /// Log into a provider (currently: bitbucket) and store the
    /// credential. --email/--token make this non-interactive (for CI);
    /// omitted, they're prompted for (the token's input is hidden)
    Login {
        provider: String,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Show whether a GitHub/Bitbucket credential is currently stored —
    /// read-only, no network call
    Status,
    /// Remove a locally stored credential — does NOT revoke it
    /// server-side, see run_auth_logout's own docs for why
    Logout { provider: String },
}

#[derive(Subcommand)]
enum SpecAction {
    /// Draft .autoreview/spec.md from the base...head diff via the
    /// configured agent backend — a starting point to review and edit, not
    /// a final answer.
    Draft {
        #[arg(long, default_value = "origin/main")]
        base: String,
        #[arg(long, default_value = "HEAD")]
        head: String,
        /// Overwrite an existing .autoreview/spec.md
        #[arg(long)]
        force: bool,
    },
    /// Review acceptance criteria and their implementation plan
    Review {
        /// Compare the proposed spec with the spec at this Git revision
        #[arg(long)]
        base: Option<String>,
        /// Check criterion evidence against this revision (default: HEAD when evidence is configured)
        #[arg(long)]
        head: Option<String>,
        /// Read normalized CI check results for the checked commit from a JSON file
        #[arg(long)]
        ci_results: Option<std::path::PathBuf>,
        /// Emit a JSON report with file and line locations
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum HistoryAction {
    /// Pull the team's synced event log (storage.sync.mode: git) onto this machine
    Sync,
    /// Show total/per-stage/per-day spend across every local run
    Costs {
        /// Only include runs on or after this date (YYYY-MM-DD)
        #[arg(long)]
        since: Option<String>,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    /// List built-in rules and their category and subcategory labels
    List {
        #[arg(long, value_delimiter = ',')]
        subcategories: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show a built-in rule's description, guidance, and related settings by ID
    Describe {
        rule_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Mine recurring agent findings into rule candidates. With
    /// --from-comments, mines recurring human PR review comments via `gh`
    /// instead (opt-in — see mineFromComments in .autoreview/config.yaml).
    /// With --from-code, mines call-pair usage conventions directly from
    /// the repo's own Go source (discovery prototype, prints findings —
    /// see commands::rules::run_rules_mine_code). With
    /// --from-bugfix-commits, mines the repo's own local git history for
    /// bug-fix-shaped commits — no auth/network needed at all. With
    /// --from-suppressions, mines linter-suppression comments (// nolint,
    /// @SuppressWarnings, // eslint-disable, # noqa) already present in
    /// the repo's own source — also no auth/network needed. With
    /// --from-bitbucket-comments, mines recurring human PR review
    /// comments from Bitbucket Cloud — needs `autoreview auth login
    /// bitbucket` first (opt-in — see mineFromBitbucketComments in
    /// .autoreview/config.yaml). With --from-linter-config, prints a
    /// report comparing .golangci.yml/.eslintrc/checkstyle/detekt config
    /// against autoreview's own rule catalog (report only, not fed into
    /// the draft pipeline). With --from-llm-patterns, samples representative
    /// source files and asks the configured agent backend to propose
    /// call-pair conventions, mechanically re-verifying every proposal
    /// against the whole repo before it's drafted — opt-in (see
    /// mineFromLlmPatterns in .autoreview/config.yaml) since it sends whole
    /// file contents to the backend, unlike every other source.
    Mine {
        #[arg(long)]
        from_comments: bool,
        #[arg(long)]
        from_code: bool,
        #[arg(long)]
        from_bugfix_commits: bool,
        #[arg(long)]
        from_suppressions: bool,
        #[arg(long)]
        from_bitbucket_comments: bool,
        #[arg(long)]
        from_linter_config: bool,
        #[arg(long)]
        from_llm_patterns: bool,
    },
    /// Draft and verify an unregistered DSL rule from a retained finding
    Draft {
        finding_id: String,
        /// Select the exact retained review run
        #[arg(long)]
        run: Option<String>,
        /// Link the draft to this saved invariant
        #[arg(long)]
        invariant: Option<String>,
        /// Verify that the same source file is clean at this commit
        #[arg(long)]
        fixed: Option<String>,
        /// Validate a local YAML proposal instead of asking the configured model
        #[arg(long)]
        proposal: Option<std::path::PathBuf>,
        /// Ask the model for a new rule, even if the review already drafted one
        #[arg(long, conflicts_with = "proposal")]
        redraft: bool,
    },
    /// Bench a candidate rule against its fixtures and sample repository files
    Bench { cluster_id: String },
    /// Measure built-in rules on labelled Git snapshots
    Replay {
        #[arg(long, default_value = ".autoreview/replay.yaml")]
        suite: std::path::PathBuf,
    },
    /// Check changed lines against precision-qualified rules from the base commit
    Gate {
        #[arg(long, default_value = "origin/main")]
        base: String,
        #[arg(long, default_value = "HEAD")]
        head: String,
    },
    /// Human review queue for candidate rules — lists candidates by default;
    /// --approve moves a candidate to shadow mode, --reject <clusterId> --reason <text> records why
    Review {
        #[arg(long)]
        approve: Option<String>,
        #[arg(long)]
        reject: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Inspect recent firings of a shadow-mode rule
    ShadowLog { rule_id: String },
    /// Roll back a promoted/shadow rule to its prior state
    Rollback { rule_id: String },
    /// List registered external rule packs (.autoreview/rulepacks.yaml) and
    /// how many rules of each kind each one resolved to. With a subcommand,
    /// manages the registration instead of listing it.
    Packs {
        #[command(subcommand)]
        action: Option<PacksAction>,
    },
}

#[derive(Subcommand)]
enum PacksAction {
    /// Install a rule pack from a local path or Git source.
    Add {
        source: String,
        #[arg(long = "ref")]
        reference: Option<String>,
        #[arg(long = "pack", conflicts_with = "all")]
        packs: Vec<String>,
        #[arg(long)]
        all: bool,
        /// Run the pack in shadow mode instead of surfacing findings.
        #[arg(long)]
        shadow: bool,
    },
    /// Add a rule YAML file to a local pack directory.
    AddRule {
        pack: std::path::PathBuf,
        rule: std::path::PathBuf,
    },
    /// Scan local Go repositories and build a draft from selected call pairs.
    Build {
        /// Local checkout to scan. Repeat to combine evidence. Defaults to the current repo.
        #[arg(long)]
        scan: Vec<std::path::PathBuf>,
        /// Observed pair such as Lock:Unlock. Repeat to include more rules.
        #[arg(long, requires_all = ["id", "output"])]
        pair: Vec<String>,
        /// ID for the generated pack.
        #[arg(long, requires = "pair")]
        id: Option<String>,
        /// New directory for the generated pack.
        #[arg(long, requires = "pair")]
        output: Option<std::path::PathBuf>,
        /// Version for the generated pack.
        #[arg(long, default_value = "0.1.0")]
        version: String,
    },
    /// Browse rule packs in a Git source.
    Find {
        source: String,
        #[arg(long = "ref")]
        reference: Option<String>,
    },
    /// List registered rule packs.
    List,
    /// Restore packs at the exact commits in the lockfile.
    Install {
        #[arg(long)]
        offline: bool,
    },
    /// Check whether managed packs have updates.
    Check { ids: Vec<String> },
    /// Validate and lock updates for managed packs.
    Update { ids: Vec<String> },
    /// Remove rule pack registrations.
    Remove {
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Checks a rule pack directory is well-formed (readable rulepack.yaml,
    /// every rule file valid for its own kind, no duplicate ids) — doesn't
    /// touch .autoreview/rulepacks.yaml, so it works on a pack that isn't
    /// registered anywhere yet.
    Validate { path: String },
    /// Forces a fresh fetch for every registered git-source pack and
    /// reports whether its commit changed. Every `autoreview diff` already
    /// re-fetches a git pack's ref fresh on every run, so this doesn't
    /// change what a review sees — it's a manual, explicit health/freshness
    /// check (CI pre-warming, "did anything change") independent of
    /// running a full review.
    Refresh,
}

#[derive(Subcommand)]
enum SkillsAction {
    /// List all skills visible to this repo (builtins + repo-local overrides)
    List,
    /// Mine feedback into skill-edit proposals
    Mine,
    /// Replay-bench a skill-edit proposal against the history store
    Bench { aspect: String, proposal_id: String },
    /// Human review queue for skill-edit proposals — lists proposals by
    /// default; --approve <aspect>:<proposalId> applies the proposal's
    /// drafted line to the skill's repo-local instructions.md override,
    /// --reject <aspect>:<proposalId> --reason <text> records why
    Review {
        #[arg(long)]
        approve: Option<String>,
        #[arg(long)]
        reject: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Roll back a skill to a prior version
    Rollback { aspect: String, version: String },
}

fn parse_tier(s: &str) -> Option<Tier> {
    match s {
        "quick" => Some(Tier::Quick),
        "standard" => Some(Tier::Standard),
        "deep" => Some(Tier::Deep),
        _ => {
            eprintln!("warning: unrecognized --tier '{s}', ignoring override");
            None
        }
    }
}

fn parse_backend(s: &str) -> Option<AgentBackendKind> {
    match s {
        "claude-code" => Some(AgentBackendKind::ClaudeCode),
        "pi" => Some(AgentBackendKind::Pi),
        "local-llm" => Some(AgentBackendKind::LocalLlm),
        "openai-compatible" => Some(AgentBackendKind::OpenAiCompatible),
        _ => {
            eprintln!("warning: unrecognized --backend '{s}', ignoring override");
            None
        }
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cwd = std::env::current_dir()?;
    let repo = commands::revision::repository_root(&cwd).unwrap_or(cwd);
    match cli.command {
        Commands::Doctor => run_doctor(&repo),
        Commands::Diff(args) => run_review(repo, args)?,
        Commands::Apply {
            finding_id,
            keep_test,
            check,
            sandbox,
            untrusted,
        } => {
            if keep_test {
                run_keep_test(&repo, &finding_id)?
            } else {
                run_apply(&repo, &finding_id, check_options(check, sandbox, untrusted))?
            }
        }
        Commands::Fix {
            finding_id,
            apply,
            no_test,
            sandbox,
            untrusted,
        } => commands::fix::run_fix(&repo, &finding_id, fix_options(apply, !no_test, sandbox, untrusted))?,
        Commands::Explain { finding_id } => run_explain(&repo, &finding_id)?,
        Commands::Report(args) => commands::report::run(&repo, args)?,
        Commands::Invariants(args) => commands::invariants::run(&repo, args)?,
        Commands::Inventory(args) => commands::inventory::run(&repo, args)?,
        Commands::Feedback(args) => record_feedback(&repo, args)?,
        Commands::Rules { action } => run_rules(&repo, action)?,
        Commands::Skills { action } => run_skills(&repo, action)?,
        Commands::History { action } => run_history(&repo, action)?,
        Commands::Spec { action } => run_spec(&repo, action)?,
        Commands::Auth { action } => run_auth(&repo, action)?,
    }
    Ok(())
}

/// `fix`'s options.
fn fix_options(apply: bool, test: bool, sandbox: Option<String>, untrusted: bool) -> commands::fix::FixOptions {
    let sandbox = sandbox.as_deref().and_then(autoreview_schema::SandboxMode::parse);
    commands::fix::FixOptions { sandbox, untrusted, apply, test }
}

/// `apply --check`'s options, or `None` without `--check`.
fn check_options(
    check: bool,
    sandbox: Option<String>,
    untrusted: bool,
) -> Option<commands::apply::CheckOptions> {
    let sandbox = sandbox.as_deref().and_then(autoreview_schema::SandboxMode::parse);
    check.then_some(commands::apply::CheckOptions { sandbox, untrusted })
}

fn run_review(repo: std::path::PathBuf, args: DiffArgs) -> anyhow::Result<()> {
    let tier = args
        .tier
        .as_deref()
        .map(|value| parse_tier(value).ok_or_else(|| anyhow::anyhow!("invalid tier '{value}'")))
        .transpose()?;
    let backend = args
        .backend
        .as_deref()
        .map(|value| {
            parse_backend(value).ok_or_else(|| anyhow::anyhow!("invalid backend '{value}'"))
        })
        .transpose()?;
    anyhow::ensure!(
        args.max_usd
            .is_none_or(|limit| limit.is_finite() && limit >= 0.0),
        "--max-usd must be a finite, nonnegative amount"
    );
    anyhow::ensure!(
        args.expected_head
            .as_ref()
            .is_none_or(|head| matches!(head.len(), 40 | 64)
                && head.bytes().all(|byte| byte.is_ascii_hexdigit())),
        "--expected-head requires a full Git commit ID"
    );
    run_diff_or_watch(
        DiffCommandOptions {
            repo_root: repo,
            base_ref: args.base,
            head_ref: args.head,
            tier,
            aspects: args.aspects.map(|value| {
                value
                    .split(',')
                    .map(|item| item.trim().to_string())
                    .collect()
            }),
            subcategories: args.subcategories,
            max_usd: args.max_usd,
            incremental: args.incremental,
            static_only: args.static_only,
            changed_lines: args.changed_lines,
            new_findings: args.new_findings,
            require_complete: args.require_complete,
            expected_head: args.expected_head,
            report_json: args.report_json,
            no_finding_details: args.no_finding_details,
            invariant_ci_results: args.invariant_ci_results,
            context_dir: args.context_dir,
            context_files: args.context_file,
            audit_rust_deps: args.audit_rust_deps,
            backend,
            execute: commands::diff::ExecuteModes::parse(&args.execute)?,
            execute_untrusted: args.execute_untrusted,
            execute_sandbox: args.execute_sandbox.as_deref().and_then(autoreview_schema::SandboxMode::parse),
        },
        args.watch,
        args.watch_interval,
    )
}

fn record_feedback(repo: &std::path::Path, args: FeedbackArgs) -> anyhow::Result<()> {
    use autoreview_schema::FeedbackVerdict::*;
    let flags = [
        (args.fp, FalsePositive),
        (args.tp, TruePositive),
        (args.doesnt_apply, DoesntApply),
        (args.accepted_risk, AcceptedRisk),
        (args.fix_in_followup, FixInFollowup),
    ];
    let mut selected = flags
        .into_iter()
        .filter_map(|(active, verdict)| active.then_some(verdict));
    let verdict = selected.next();
    if selected.next().is_some() || verdict.is_some() && args.missed.is_some() {
        eprintln!("error: specify only one of --fp, --tp, --doesnt-apply, --accepted-risk, --fix-in-followup, or --missed <description>");
        std::process::exit(1);
    }
    if let Some(description) = args.missed {
        return run_missed_report(repo, &args.id, &description);
    }
    let Some(verdict) = verdict else {
        eprintln!("error: specify one of --fp, --tp, --doesnt-apply, --accepted-risk, --fix-in-followup, or --missed <description>");
        std::process::exit(1);
    };
    run_feedback(repo, &args.id, verdict, args.note.as_deref())
}

type MineSource = fn(&std::path::Path) -> anyhow::Result<()>;

fn run_mining(repo: &std::path::Path, sources: &[(bool, MineSource)]) -> anyhow::Result<()> {
    let mut selected = sources
        .iter()
        .filter_map(|&(enabled, run)| enabled.then_some(run));
    let run = selected.next().unwrap_or(run_rules_mine);
    if selected.next().is_some() {
        eprintln!("error: --from-comments, --from-code, --from-bugfix-commits, --from-suppressions, --from-bitbucket-comments, --from-linter-config, and --from-llm-patterns are mutually exclusive");
        std::process::exit(1);
    }
    run(repo)
}

fn run_rules(repo: &std::path::Path, action: RulesAction) -> anyhow::Result<()> {
    match action {
        RulesAction::List {
            subcategories,
            json,
        } => commands::rule_catalog::list_builtin(&subcategories, json)?,
        RulesAction::Describe { rule_id, json } => {
            commands::rule_catalog::describe_builtin(&rule_id, json)?
        }
        RulesAction::Mine {
            from_comments,
            from_code,
            from_bugfix_commits,
            from_suppressions,
            from_bitbucket_comments,
            from_linter_config,
            from_llm_patterns,
        } => run_mining(
            repo,
            &[
                (from_comments, run_rules_mine_comments),
                (from_code, run_rules_mine_code),
                (from_bugfix_commits, run_rules_mine_bugfix_commits),
                (from_suppressions, run_rules_mine_suppressions),
                (from_bitbucket_comments, run_rules_mine_bitbucket_comments),
                (from_linter_config, run_rules_mine_linter_config),
                (from_llm_patterns, run_rules_mine_llm_patterns),
            ],
        )?,
        RulesAction::Draft {
            finding_id,
            fixed,
            proposal,
            run,
            invariant,
            redraft,
        } => commands::rule_draft::run(
            repo,
            &finding_id,
            fixed.as_deref(),
            proposal.as_deref(),
            run.as_deref(),
            invariant.as_deref(),
            redraft,
        )?,
        RulesAction::Bench { cluster_id } => run_rules_bench(repo, &cluster_id)?,
        RulesAction::Replay { suite } => commands::replay::run_replay(repo, &suite)?,
        RulesAction::Gate { base, head } => commands::replay::run_gate(repo, &base, &head)?,
        RulesAction::Review {
            approve,
            reject,
            reason,
        } => run_rules_review(repo, approve, reject, reason)?,
        RulesAction::ShadowLog { rule_id } => run_rules_shadow_log(repo, &rule_id)?,
        RulesAction::Rollback { rule_id } => run_rules_rollback(repo, &rule_id)?,
        RulesAction::Packs { action } => run_packs(repo, action)?,
    }
    Ok(())
}

fn run_packs(repo: &std::path::Path, action: Option<PacksAction>) -> anyhow::Result<()> {
    use commands::rules::packs::{build, managed};
    match action {
        None | Some(PacksAction::List) => run_rules_packs(repo),
        Some(PacksAction::Add { source, reference, packs, all, shadow }) => {
            match managed::git_source(repo, &source, reference.is_some() || !packs.is_empty() || all) {
                Some(url) => managed::add(repo, &url, reference.as_deref(), &packs, all, shadow),
                None if reference.is_none() && packs.is_empty() && !all => {
                    run_rules_packs_add(repo, &source, shadow)
                }
                None => anyhow::bail!("--ref, --pack and --all require a Git source"),
            }
        }
        Some(PacksAction::AddRule { pack, rule }) => commands::rules::packs::add_rule(&pack, &rule),
        Some(PacksAction::Build { scan, pair, id, output, version }) => {
            build::run(
                repo, &scan, &pair, id.as_deref().zip(output.as_deref()), &version,
            )
        }
        Some(PacksAction::Find { source, reference }) => managed::find(repo, &source, reference.as_deref()),
        Some(PacksAction::Install { offline }) => managed::install(repo, offline),
        Some(PacksAction::Check { ids }) => managed::change(repo, &ids, false),
        Some(PacksAction::Update { ids }) => managed::change(repo, &ids, true),
        Some(PacksAction::Remove { ids }) => managed::remove(repo, &ids),
        Some(PacksAction::Validate { path }) => {
            run_rules_packs_validate(std::path::Path::new(&path))
        }
        Some(PacksAction::Refresh) => run_rules_packs_refresh(repo),
    }
}

fn run_skills(repo: &std::path::Path, action: SkillsAction) -> anyhow::Result<()> {
    match action {
        SkillsAction::List => run_skills_list(repo)?,
        SkillsAction::Mine => run_skills_mine(repo)?,
        SkillsAction::Bench {
            aspect,
            proposal_id,
        } => run_skills_bench(repo, &aspect, &proposal_id)?,
        SkillsAction::Review {
            approve,
            reject,
            reason,
        } => run_skills_review(repo, approve, reject, reason)?,
        SkillsAction::Rollback { aspect, version } => run_skills_rollback(repo, &aspect, &version)?,
    }
    Ok(())
}

fn run_history(repo: &std::path::Path, action: HistoryAction) -> anyhow::Result<()> {
    match action {
        HistoryAction::Sync => run_history_sync(repo)?,
        HistoryAction::Costs { since } => run_history_costs(repo, since.as_deref())?,
    }
    Ok(())
}

fn run_spec(repo: &std::path::Path, action: SpecAction) -> anyhow::Result<()> {
    match action {
        SpecAction::Draft { base, head, force } => run_spec_draft(SpecDraftOptions {
            repo_root: repo.to_path_buf(),
            base_ref: base,
            head_ref: head,
            force,
        })?,
        SpecAction::Review {
            base,
            head,
            ci_results,
            json,
        } => {
            run_spec_review(
                repo,
                base.as_deref(),
                head.as_deref(),
                ci_results.as_deref(),
                json,
            )?;
        }
    }
    Ok(())
}

fn run_auth(repo: &std::path::Path, action: AuthAction) -> anyhow::Result<()> {
    match action {
        AuthAction::Login {
            provider,
            email,
            token,
        } => run_auth_login(repo, &provider, email, token)?,
        AuthAction::Status => run_auth_status()?,
        AuthAction::Logout { provider } => run_auth_logout(&provider)?,
    }
    Ok(())
}
