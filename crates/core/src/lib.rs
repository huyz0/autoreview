pub mod agents;
pub mod analyzers;
pub mod auth;
pub mod config;
pub mod context;
pub mod execution;
pub mod patch_check;
pub mod text_edits;
pub mod report;
pub mod rule_factory;
pub mod rule_packs;
pub mod skill_evolution;
pub mod skills;
pub mod spec_verify;
pub mod storage;
pub mod triage;
pub mod verify;

/// `bytes` in lowercase hexadecimal, as `sha256sum` prints a digest.
pub fn hex(bytes: impl AsRef<[u8]>) -> String {
    use std::fmt::Write as _;
    bytes.as_ref().iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

pub use agents::claude_code::*;
pub use agents::contract::*;
pub use agents::embedding::{
    cosine_similarity, embedding_from_bytes, embedding_to_bytes, fetch_embedding,
    parse_embedding_response,
};
pub use agents::local_llm::{local_llm_available, parse_chat_completion_response, LocalLlmBackend};
pub use agents::openai_compatible::{
    openai_compatible_available, verify_api_key as verify_openai_compatible_key,
    OpenAiCompatibleBackend,
};
pub use agents::pi::{parse_pi_json_output, PiBackend};
pub use analyzers::apply_condition::ApplyCondition;
pub use analyzers::archgraph_check::run_archgraph_check;
pub use analyzers::architecture::{load_architecture_config, run_architecture_check};
pub use analyzers::ast_grep::{
    find_pattern_rule_lines, find_rule_definition, list_builtin_rules, run_ast_grep,
    run_ast_grep_with_coverage, semantic_rule_ids, PatternReviewResult, RuleCatalogEntry, RuleDefinition,
};
pub use analyzers::bidi_check::run_bidi_control_character_check;
pub use analyzers::cargo_audit::run_cargo_audit;
pub use analyzers::cargo_review::run_cargo_review;
pub use analyzers::churn::{detect_shotgun_surgery, run_divergent_change_check};
pub use analyzers::clippy::{run_clippy, run_clippy_with_status, ClippyRun};
pub use analyzers::complexity::run_complexity_check;
pub use analyzers::dataflow_check::{
    run_dataflow_check, run_dataflow_check_for_snapshot, run_dataflow_check_with_coverage,
    DataflowReviewResult,
};
pub use analyzers::duplication::{
    run_cross_file_duplication_check, run_duplication_check, run_normalized_duplication_check,
};
pub use analyzers::framework_checks::{
    run_express_route_policy, run_framework_checks, run_go_tls_minimum_policy,
    run_nullability_regressions, run_outbox_policy, run_pyramid_cookie_policy, run_pyramid_csrf_policy,
    run_react_localization,
};
pub use analyzers::golangci_lint::run_golangci_lint;
pub use analyzers::locale_catalogs::run_locale_catalog_policy;
pub use analyzers::mybatis_mapper::run_mybatis_mapper_policy;
pub use analyzers::npm_audit::{audit_npm_lock, NpmAdvisories};
pub use analyzers::npm_package::{
    check_npm_package_manifest, run_npm_package_completeness, NpmPackageCheck, NpmPackageReview,
};
pub use analyzers::postgres_migrations::{
    run_postgres_migration_policy, run_postgres_required_column_policy,
};
pub use analyzers::practices::run_practices_check;
pub use analyzers::protobuf_schema::run_protobuf_policy;
pub use analyzers::rust_review::{run_rust_review, rust_review_rule, rust_review_semantic_ids};
pub use analyzers::sarif::{ingest_sarif_file, parse_sarif_document};
pub use analyzers::shadow_rules::{
    discover_shadow_rule_files, run_shadow_rules, run_shadow_rules_for_snapshot, ShadowFinding,
    ShadowRuleFile,
};
pub use analyzers::spring_session_policy::run_spring_session_policy;
pub use analyzers::symindex_check::{run_symindex_check, run_symindex_check_with_tier4};
pub use analyzers::workflow_contracts::{
    is_workflow_path, run_workflow_contracts, RULE_ID as WORKFLOW_CONTRACT_RULE_ID,
};
pub use analyzers::workflow_policy::run_workflow_policy;
pub use analyzers::workflow_security::{run_github_ci_declarations, run_workflow_security};
pub use auth::bitbucket_token::{verify_bitbucket_token, BitbucketUser};
pub use auth::credential_store::{CredentialStore, StoredVia};
pub use auth::github_device_flow::{run_device_flow, DeviceCodeResponse, PollOutcome};
pub use auth::{
    BITBUCKET_SERVICE, GITHUB_ACCOUNT, GITHUB_SERVICE, OPENAI_COMPAT_ACCOUNT, OPENAI_COMPAT_SERVICE,
};
pub use config::load_config;
pub use context::{collect_context, collect_external_context, merge_context, render_context_block, ContextItem};
pub use patch_check::{breaks_syntax, parses_cleanly};
pub use report::*;
pub use rule_factory::bench::{
    run_bench, BenchReport, BenchVerdict, FpSmokeResult, SelfTestResult,
};
pub use rule_factory::config_gap_report::{
    compare_linter_configs_to_rule_catalog, ConfigGapReport, DisabledMatch, FlatEslintRule,
    LinterCheckStatus,
};
pub use rule_factory::draft::{draft_candidate, DraftOutcome};
pub use rule_factory::existing_rules::{
    find_similar_existing_rule, load_existing_rule_summaries, ExistingRuleMatch,
    ExistingRuleSummary,
};
pub use rule_factory::mine::{
    mine_candidates, write_seed_file, CandidateSeed, RepresentativeSnippet,
};
pub use rule_factory::mine_from_bitbucket_comments::{
    mine_from_bitbucket_pr_comments, resolve_bitbucket_repo_slug,
};
pub use rule_factory::mine_from_bugfix_commits::{
    mine_from_bugfix_commits, DEFAULT_MAX_COMMITS_SCANNED,
};
pub use rule_factory::mine_from_code::{
    consistency_for_pair, mine_call_pair_conventions, CallPairConvention, SOURCE_EXTENSIONS,
};
pub use rule_factory::mine_from_comments::mine_from_pr_comments;
pub use rule_factory::mine_from_llm_patterns::{
    mine_from_llm_patterns, propose_conventions_via_llm, verify_proposed_conventions,
    LlmProposedConvention,
};
pub use rule_factory::mine_from_suppressions::mine_from_suppressions;
pub use rule_factory::shadow::{
    classify_agreement, should_demote, should_promote, AgentFindingRef, Agreement, PromotionInputs,
};
pub use rule_packs::{
    default_rule_packs_cache_root, discover_pack_source, load_rule_packs_config,
    refresh_git_rule_packs, resolve_rule_packs, rule_packs_config_path, save_rule_packs_config,
    RefreshResult, ResolvedRulePack,
};
pub use skill_evolution::mine::{
    draft_negative_guidance, mine_negative_guidance,
    write_proposal_file as write_skill_proposal_file, NegativeGuidanceSeed,
};
pub use skill_evolution::replay::{compare_replay, ReplayComparison};
pub use skills::{
    compile_skill, compile_skill_for, discover_manifests, materialize_builtin_skill_to_disk, CompiledSkill,
};
pub use spec_verify::{draft_spec, parse_spec, run_spec_verify, run_spec_verify_with, DraftedSpec, SpecVerifySettings, SpecVerifyResult};
pub use storage::{
    append_event_log, events_from_report, feedback_event, filter_cost_records_since,
    load_run_cost_records, summarize_costs, sync_pull, sync_push, CostDashboard, EventRecord,
    FindingLookup, FpFeedbackRow, HistoryStore, KnownVerdict, MinedFindingRow, RunCostRecord,
};
pub use triage::*;
pub use verify::{
    run_verify_pass, run_verify_pass_with_budget, select_for_verification, verify_finding,
    VerifyBudget, VerifyEvidence, VerifyOptions, VerifyPassResult, VerifyResult,
};

#[cfg(test)]
mod tests {
    #[test]
    fn hexadecimal_keeps_leading_zeros() {
        assert_eq!(super::hex([0x00, 0x0a, 0xff]), "000aff");
        assert_eq!(super::hex([]), "");
    }
}
