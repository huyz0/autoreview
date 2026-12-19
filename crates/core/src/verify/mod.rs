//! Stage 3.5: a judge pass over findings before they're finalized, distinct
//! from Stage 3's output-contract validation. Per the plan's prior-art
//! research pass, "grounded generation + a separate judge" measurably beats
//! generation alone at killing false positives (an 88.6% FP reduction for
//! 3.1% recall loss is the reference number) — folding this into dedupe as
//! an afterthought would bury that gain, so it's its own stage with its own
//! `perStage` cost entry.
//!
//! Only ever *demotes* (suppresses) a finding on an explicit refute vote;
//! never invents new findings. Fails open: if the judge call itself fails to
//! invoke or its response fails the output contract, the finding is kept
//! rather than silently dropped — an unreachable judge should never be able
//! to suppress a real issue.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;

use autoreview_schema::{
    Finding, FindingSourceKind, Severity, SuppressedFinding, SuppressedReason,
};

use crate::agents::claude_code::{AgentBackend, InvokeRequest, Usage};
use crate::agents::contract::extract_last_fenced_block;

#[derive(Debug, Clone, Deserialize)]
struct VerdictJson {
    keep: bool,
    reason: String,
}

/// Selects the findings this pass should re-check: agent findings at
/// high/blocker severity (the plan's stated target), analyzer findings from
/// configured noisy categories, and any finding from a rule explicitly
/// marked `semantic: true` (syntactically precise, semantically
/// approximate — always double-checked regardless of its own
/// severity/category). Everything else passes through unexamined — this
/// pass is deliberately narrow, not a second full review.
pub fn select_for_verification<'a>(
    findings: &'a [Finding],
    noisy_categories: &[String],
    semantic_rule_ids: &std::collections::HashSet<String>,
) -> Vec<&'a Finding> {
    findings
        .iter()
        .filter(|f| {
            let is_high_severity_agent = matches!(f.source.kind, FindingSourceKind::Agent)
                && matches!(f.severity, Severity::Blocker | Severity::High);
            let is_noisy_analyzer = matches!(f.source.kind, FindingSourceKind::Analyzer)
                && noisy_categories.iter().any(|c| c == &f.category);
            let is_semantic_rule = f
                .source
                .rule_id
                .as_deref()
                .is_some_and(|id| semantic_rule_ids.contains(id));
            is_high_severity_agent || is_noisy_analyzer || is_semantic_rule
        })
        .collect()
}

/// What the verifier is told about a finding beyond the finding itself.
/// Prior work on filtering static-analysis warnings with a model (ZeroFalse,
/// Semgrep Assistant, Datadog Bits) found that the model judges far better
/// when it sees what the rule actually matched (sources, sinks, sanitizers,
/// the rule's own confidence) and what maintainers said about earlier false
/// positives, than when it sees only the message and the diff.
#[derive(Debug, Clone, Default)]
pub struct VerifyEvidence {
    /// Rule definition text (the rule file as written) by rule id.
    pub rule_definitions: HashMap<String, String>,
    /// Notes maintainers left with `--fp` feedback, by rule id or aspect,
    /// newest last.
    pub false_positive_notes: HashMap<String, Vec<String>>,
}

/// Longest rule definition quoted in a verify prompt.
const MAX_RULE_DEFINITION_CHARS: usize = 4000;
/// Most past false-positive notes quoted per finding.
const MAX_FALSE_POSITIVE_NOTES: usize = 5;
/// Longest single false-positive note quoted.
const MAX_NOTE_CHARS: usize = 400;

impl VerifyEvidence {
    /// The key false-positive notes for `finding` are stored under: the
    /// rule id for analyzer findings, the aspect for model findings.
    pub fn feedback_key(finding: &Finding) -> Option<&str> {
        finding
            .source
            .rule_id
            .as_deref()
            .or(finding.source.aspect.as_deref())
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((cut, _)) => format!("{}\n[truncated]", &text[..cut]),
        None => text.to_string(),
    }
}

/// Describes how the finding was produced and what is known about its rule.
fn evidence_section(finding: &Finding, evidence: &VerifyEvidence) -> String {
    let mut out = String::from("How this finding was produced:\n");
    match (&finding.source.kind, finding.source.rule_id.as_deref()) {
        (FindingSourceKind::Agent, _) => out.push_str(&format!(
            "- source: a model reviewer ({} aspect), not a deterministic rule\n",
            finding.source.aspect.as_deref().unwrap_or("unknown")
        )),
        (_, Some(rule)) => out.push_str(&format!(
            "- source: deterministic rule `{rule}` from `{}`\n",
            finding.source.tool
        )),
        (_, None) => out.push_str(&format!("- source: `{}`\n", finding.source.tool)),
    }
    out.push_str(&format!(
        "- reported confidence: {:.2}\n",
        finding.confidence
    ));
    if let Some(rule_confidence) = finding
        .meta
        .as_ref()
        .and_then(|meta| meta.get("confidence"))
        .and_then(|value| value.as_str())
    {
        out.push_str(&format!(
            "- the rule rates its own precision as {rule_confidence}; a LOW rule is often wrong, a HIGH rule rarely is\n"
        ));
    }
    for related in finding.related_locations.iter().flatten() {
        out.push_str(&format!(
            "- related location: {}:{}{}\n",
            related.path,
            related.range.start_line,
            if related.snippet.is_empty() {
                String::new()
            } else {
                format!(" `{}`", truncate_chars(related.snippet.trim(), 200))
            }
        ));
    }
    if let Some(definition) = finding
        .source
        .rule_id
        .as_deref()
        .and_then(|rule| evidence.rule_definitions.get(rule))
    {
        out.push_str(&format!(
            "\nThe rule definition (what the analyzer matched, including any sources, sinks, sanitizers and notes on safe usage):\n```yaml\n{}\n```\n",
            truncate_chars(definition.trim(), MAX_RULE_DEFINITION_CHARS)
        ));
    }
    let notes: Vec<&String> = VerifyEvidence::feedback_key(finding)
        .and_then(|key| evidence.false_positive_notes.get(key))
        .map(|notes| notes.iter().rev().take(MAX_FALSE_POSITIVE_NOTES).collect())
        .unwrap_or_default();
    if !notes.is_empty() {
        out.push_str(
            "\nMaintainers marked earlier findings from this source as false positives, with these reasons. Each applies only if the same situation holds here:\n",
        );
        for note in notes {
            out.push_str(&format!(
                "- {}\n",
                truncate_chars(note.trim(), MAX_NOTE_CHARS)
            ));
        }
    }
    out
}

fn build_verify_prompt(finding: &Finding, diff_text: &str, evidence: &VerifyEvidence) -> String {
    format!(
        "You are a skeptical verifier, not the original reviewer. A prior review step flagged the following finding. Your ONLY job is to check whether the flagged code, as it actually appears in the diff below, genuinely has this problem — not to find new issues.\n\n\
        Finding to verify:\n- category: {}\n- severity: {:?}\n- title: {}\n- message: {}\n- location: {}:{}\n- snippet:\n{}\n\n\
        {}\n\
        The diff:\n```diff\n{}\n```\n\n\
        How to judge:\n\
        - If the rule lists sanitizers or describes safe usage, check whether the flagged code uses one on this path.\n\
        - Do not assume a mitigation exists. Refute because of a guard, validator or configuration only after you have read the code that provides it.\n\
        - A security finding is real if the flagged code is reachable with the value the message describes; it does not need a full exploit.\n\
        - Weak cryptography, disabled TLS checks and exposed credentials are real problems even when they look like style.\n\n\
        Respond with ONLY a fenced ```json block of the exact shape {{\"keep\": true|false, \"reason\": \"...\"}}. \
        Set \"keep\": false ONLY if you are confident the flagged code does not actually have this problem (e.g. the snippet doesn't match, the condition described isn't present, or it's already handled elsewhere). \
        If you are unsure, default to \"keep\": true — this check exists to catch clear false positives, not to second-guess judgment calls.",
        finding.category, finding.severity, finding.title, finding.message, finding.location.path, finding.location.range.start_line, finding.location.snippet, evidence_section(finding, evidence), diff_text
    )
}

/// Outcome of verifying one finding: whether to keep it, why, and the
/// resources spent finding out.
pub struct VerifyResult {
    pub keep: bool,
    pub reason: String,
    pub completed: bool,
    pub usage: Usage,
    pub wall_ms: u64,
}

// Each parameter is an independent input to one judge call.
#[allow(clippy::too_many_arguments)]
pub fn verify_finding(
    backend: &(dyn AgentBackend + Sync),
    finding: &Finding,
    diff_text: &str,
    evidence: &VerifyEvidence,
    model: &str,
    max_turns: u32,
    cwd: &Path,
    deadline: Option<std::time::Instant>,
) -> VerifyResult {
    let prompt = build_verify_prompt(finding, diff_text, evidence);
    let request = InvokeRequest {
        prompt,
        system_prompt: "You are a careful, skeptical code-review verifier. You only refute findings you are confident are wrong.".to_string(),
        allowed_tools: vec!["Read".to_string(), "Grep".to_string()],
        max_turns,
        model: model.to_string(),
        cwd: cwd.to_path_buf(),
        deadline,
    };

    let invoked = match backend.invoke(&request) {
        Ok(result) => result,
        Err(err) => {
            return VerifyResult {
                keep: true,
                reason: format!(
                    "verify pass failed to invoke ({err}) — keeping finding (fail-open)"
                ),
                completed: false,
                usage: Usage::default(),
                wall_ms: 0,
            };
        }
    };

    let parsed = extract_last_fenced_block(&invoked.final_text)
        .and_then(|block| serde_json::from_str::<VerdictJson>(block).ok());

    match parsed {
        Some(verdict) => VerifyResult { keep: verdict.keep, reason: verdict.reason, completed: true, usage: invoked.usage, wall_ms: invoked.wall_ms },
        None => VerifyResult {
            keep: true,
            completed: false,
            reason: "verify pass response did not match the verdict contract — keeping finding (fail-open)".to_string(),
            usage: invoked.usage,
            wall_ms: invoked.wall_ms,
        },
    }
}

pub struct VerifyPassResult {
    pub kept: Vec<Finding>,
    pub suppressed: Vec<SuppressedFinding>,
    pub usage: Usage,
    pub wall_ms: u64,
    pub checked: usize,
    pub completed: usize,
}

#[derive(Clone, Copy, Default)]
pub struct VerifyBudget {
    pub remaining_usd: Option<f64>,
    pub deadline: Option<std::time::Instant>,
}

pub struct VerifyOptions<'a> {
    pub model: &'a str,
    pub max_turns: u32,
    pub cwd: &'a Path,
    pub noisy_categories: &'a [String],
    pub semantic_rule_ids: &'a std::collections::HashSet<String>,
    pub budget: VerifyBudget,
    /// How many findings are verified at once. Each check is an
    /// independent agent run, so running them one after another made this
    /// pass the slowest stage of a review.
    pub concurrency: usize,
    /// Rule definitions and past false-positive notes for the findings.
    pub evidence: &'a VerifyEvidence,
}

/// Runs the verify pass over a finding set: findings selected by
/// `select_for_verification` are judged one at a time; everything else
/// passes through untouched. Findings are matched by id (stable within one
/// run) rather than re-filtering, so the selection logic and the
/// keep/suppress split can never disagree about which findings were checked.
// Each parameter is an independent input the pass needs (agent backend,
// data, model choice, selection config) — no natural subgroup exists that
// wouldn't just be a struct wrapping "everything but backend and findings".
#[allow(clippy::too_many_arguments)]
pub fn run_verify_pass(
    backend: &(dyn AgentBackend + Sync),
    findings: Vec<Finding>,
    diff_text: &str,
    model: &str,
    max_turns: u32,
    cwd: &Path,
    noisy_categories: &[String],
    semantic_rule_ids: &std::collections::HashSet<String>,
) -> VerifyPassResult {
    run_verify_pass_with_budget(
        backend,
        findings,
        diff_text,
        VerifyOptions {
            model,
            max_turns,
            cwd,
            noisy_categories,
            semantic_rule_ids,
            budget: VerifyBudget::default(),
            concurrency: 1,
            evidence: &VerifyEvidence::default(),
        },
    )
}

pub fn run_verify_pass_with_budget(
    backend: &(dyn AgentBackend + Sync),
    findings: Vec<Finding>,
    diff_text: &str,
    options: VerifyOptions<'_>,
) -> VerifyPassResult {
    let VerifyOptions {
        model,
        max_turns,
        cwd,
        noisy_categories,
        semantic_rule_ids,
        budget,
        concurrency,
        evidence,
    } = options;
    let to_verify: std::collections::HashSet<String> =
        select_for_verification(&findings, noisy_categories, semantic_rule_ids)
            .into_iter()
            .map(|f| f.id.clone())
            .collect();

    let mut usage = Usage::default();
    let mut wall_ms = 0u64;
    let mut checked = 0usize;
    let mut completed = 0usize;
    // One verdict slot per finding, in input order; `None` means kept
    // without a check.
    let mut verdicts: Vec<Option<bool>> = vec![None; findings.len()];
    let selected: Vec<usize> = findings
        .iter()
        .enumerate()
        .filter(|(_, finding)| to_verify.contains(&finding.id))
        .map(|(index, _)| index)
        .collect();

    for batch in selected.chunks(concurrency.max(1)) {
        if budget_exhausted(&usage, &budget) {
            break;
        }
        let call = VerifyCall {
            backend,
            diff_text,
            model,
            max_turns,
            cwd,
            deadline: budget.deadline,
            evidence,
        };
        for (index, result) in verify_batch(&call, &findings, batch) {
            checked += 1;
            completed += usize::from(result.completed);
            usage.add(&result.usage);
            wall_ms += result.wall_ms;
            verdicts[index] = Some(result.keep);
        }
    }

    let (kept, suppressed) = split_by_verdict(findings, verdicts);
    VerifyPassResult {
        kept,
        suppressed,
        usage,
        wall_ms,
        checked,
        completed,
    }
}

/// Shared arguments for one judge call.
struct VerifyCall<'a> {
    backend: &'a (dyn AgentBackend + Sync),
    diff_text: &'a str,
    model: &'a str,
    max_turns: u32,
    cwd: &'a Path,
    deadline: Option<std::time::Instant>,
    evidence: &'a VerifyEvidence,
}

/// True once the deadline has passed or the spend has reached the budget.
fn budget_exhausted(usage: &Usage, budget: &VerifyBudget) -> bool {
    budget
        .deadline
        .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        || crate::triage::should_stop_for_budget(
            usage.usd.unwrap_or_default(),
            usage.usd.is_some(),
            budget.remaining_usd,
        )
}

/// Runs the judge on each finding of `batch` in parallel.
fn verify_batch(
    call: &VerifyCall<'_>,
    findings: &[Finding],
    batch: &[usize],
) -> Vec<(usize, VerifyResult)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = batch
            .iter()
            .map(|&index| {
                let finding = &findings[index];
                scope.spawn(move || {
                    let result = verify_finding(
                        call.backend,
                        finding,
                        call.diff_text,
                        call.evidence,
                        call.model,
                        call.max_turns,
                        call.cwd,
                        call.deadline,
                    );
                    (index, result)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("verify thread panicked"))
            .collect()
    })
}

/// Splits findings into kept and refuted; unchecked findings are kept.
fn split_by_verdict(
    findings: Vec<Finding>,
    verdicts: Vec<Option<bool>>,
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let mut kept = Vec::with_capacity(findings.len());
    let mut suppressed = Vec::new();
    for (finding, verdict) in findings.into_iter().zip(verdicts) {
        if verdict == Some(false) {
            suppressed.push(SuppressedFinding {
                finding,
                reason: SuppressedReason::Refuted,
            });
        } else {
            kept.push(finding);
        }
    }
    (kept, suppressed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_schema::{FindingFingerprints, FindingSource, Location, LocationRange, Side};
    use std::sync::Mutex;

    fn make_finding(
        id: &str,
        kind: FindingSourceKind,
        category: &str,
        severity: Severity,
    ) -> Finding {
        Finding {
            id: id.to_string(),
            fingerprints: FindingFingerprints {
                primary: id.to_string(),
                secondary: None,
            },
            source: FindingSource {
                kind,
                tool: "claude-code".into(),
                rule_id: None,
                aspect: Some("security".into()),
                backend: None,
            },
            category: category.to_string(),
            severity,
            confidence: 0.8,
            title: "t".into(),
            message: "m".into(),
            location: Location {
                path: "a.ts".into(),
                range: LocationRange {
                    start_line: 1,
                    ..Default::default()
                },
                snippet: "x".into(),
                side: Side::New,
            },
            related_locations: None,
            suggestion: None,
            tags: None,
            meta: None,
        }
    }

    static NO_EVIDENCE: std::sync::LazyLock<VerifyEvidence> =
        std::sync::LazyLock::new(VerifyEvidence::default);

    static NO_RULES: std::sync::LazyLock<std::collections::HashSet<String>> =
        std::sync::LazyLock::new(std::collections::HashSet::new);

    fn test_options(budget: VerifyBudget, concurrency: usize) -> VerifyOptions<'static> {
        VerifyOptions {
            model: "model",
            max_turns: 1,
            cwd: Path::new("/repo"),
            noisy_categories: &[],
            semantic_rule_ids: &NO_RULES,
            budget,
            concurrency,
            evidence: &NO_EVIDENCE,
        }
    }

    #[test]
    fn the_prompt_quotes_the_rule_definition_confidence_and_related_locations() {
        let mut finding =
            make_finding("a", FindingSourceKind::Analyzer, "security", Severity::High);
        finding.source.tool = "autoreview-dataflow".into();
        finding.source.rule_id = Some("go-sql-taint".into());
        finding.meta = Some(HashMap::from([(
            "confidence".to_string(),
            serde_json::json!("LOW"),
        )]));
        finding.related_locations = Some(vec![Location {
            path: "db.go".into(),
            range: LocationRange {
                start_line: 42,
                ..Default::default()
            },
            snippet: "db.Query(q)".into(),
            side: Side::New,
        }]);
        let evidence = VerifyEvidence {
            rule_definitions: HashMap::from([(
                "go-sql-taint".to_string(),
                "id: go-sql-taint\nsanitizers:\n  - call: strconv.Atoi".to_string(),
            )]),
            false_positive_notes: HashMap::new(),
        };
        let prompt = build_verify_prompt(&finding, "diff", &evidence);
        assert!(prompt.contains("deterministic rule `go-sql-taint` from `autoreview-dataflow`"));
        assert!(prompt.contains("rates its own precision as LOW"));
        assert!(prompt.contains("related location: db.go:42 `db.Query(q)`"));
        assert!(prompt.contains("- call: strconv.Atoi"));
        assert!(!prompt.contains("marked earlier findings"));
    }

    #[test]
    fn the_prompt_quotes_the_newest_false_positive_notes_for_the_aspect() {
        let finding = make_finding("a", FindingSourceKind::Agent, "correctness", Severity::High);
        let notes: Vec<String> = (0..8).map(|n| format!("note {n}")).collect();
        let evidence = VerifyEvidence {
            rule_definitions: HashMap::new(),
            false_positive_notes: HashMap::from([("security".to_string(), notes)]),
        };
        let prompt = build_verify_prompt(&finding, "diff", &evidence);
        assert!(prompt.contains("a model reviewer (security aspect)"));
        assert!(prompt.contains("- note 7\n"));
        assert!(prompt.contains("- note 3\n"));
        assert!(!prompt.contains("- note 2\n"));
    }

    #[test]
    fn long_rule_definitions_are_truncated() {
        let mut finding =
            make_finding("a", FindingSourceKind::Analyzer, "security", Severity::High);
        finding.source.rule_id = Some("r".into());
        let evidence = VerifyEvidence {
            rule_definitions: HashMap::from([("r".to_string(), "x".repeat(10_000))]),
            false_positive_notes: HashMap::new(),
        };
        let prompt = build_verify_prompt(&finding, "diff", &evidence);
        assert!(prompt.contains("[truncated]"));
        assert!(prompt.len() < 8_000);
    }

    #[test]
    fn selects_high_and_blocker_agent_findings_regardless_of_category() {
        let findings = vec![
            make_finding("a", FindingSourceKind::Agent, "correctness", Severity::High),
            make_finding(
                "b",
                FindingSourceKind::Agent,
                "correctness",
                Severity::Blocker,
            ),
            make_finding(
                "c",
                FindingSourceKind::Agent,
                "correctness",
                Severity::Medium,
            ),
        ];
        let selected: Vec<&str> =
            select_for_verification(&findings, &[], &std::collections::HashSet::new())
                .into_iter()
                .map(|f| f.id.as_str())
                .collect();
        assert_eq!(selected, vec!["a", "b"]);
    }

    #[test]
    fn selects_analyzer_findings_only_from_noisy_categories() {
        let findings = vec![
            make_finding("a", FindingSourceKind::Analyzer, "style", Severity::Low),
            make_finding(
                "b",
                FindingSourceKind::Analyzer,
                "correctness",
                Severity::Low,
            ),
        ];
        let selected: Vec<&str> = select_for_verification(
            &findings,
            &["style".to_string()],
            &std::collections::HashSet::new(),
        )
        .into_iter()
        .map(|f| f.id.as_str())
        .collect();
        assert_eq!(selected, vec!["a"]);
    }

    #[test]
    fn selects_a_finding_whose_rule_is_marked_semantic_regardless_of_category_or_severity() {
        let findings = vec![
            make_finding(
                "a",
                FindingSourceKind::Analyzer,
                "performance",
                Severity::Low,
            ),
            make_finding(
                "b",
                FindingSourceKind::Analyzer,
                "performance",
                Severity::Low,
            ),
        ];
        let mut findings = findings;
        findings[0].source.rule_id = Some("go-nested-loop-linear-search".to_string());
        let semantic: std::collections::HashSet<String> =
            ["go-nested-loop-linear-search".to_string()]
                .into_iter()
                .collect();
        let selected: Vec<&str> = select_for_verification(&findings, &[], &semantic)
            .into_iter()
            .map(|f| f.id.as_str())
            .collect();
        assert_eq!(selected, vec!["a"]);
    }

    struct ScriptedBackend {
        responses: Mutex<Vec<anyhow::Result<String>>>,
    }

    impl AgentBackend for ScriptedBackend {
        fn invoke(
            &self,
            _req: &InvokeRequest,
        ) -> anyhow::Result<crate::agents::claude_code::InvokeResult> {
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                anyhow::bail!("no more scripted responses");
            }
            responses
                .remove(0)
                .map(|text| crate::agents::claude_code::InvokeResult {
                    final_text: text,
                    usage: Usage::default(),
                    wall_ms: 5,
                })
        }
    }

    #[test]
    fn checked_go_error_heuristic_is_verified_and_fails_open() {
        let ids = crate::semantic_rule_ids(&[]);
        let mut findings: Vec<_> = ["cancel", "error", "unavailable"]
            .into_iter()
            .map(|id| {
                let mut finding = make_finding(
                    id,
                    FindingSourceKind::Analyzer,
                    "correctness",
                    Severity::Medium,
                );
                finding.source.rule_id = Some("go-checked-error-returned-nil".into());
                finding
            })
            .collect();
        let selected = select_for_verification(&findings, &[], &ids);
        assert_eq!(selected.len(), 3);
        let backend = ScriptedBackend { responses: Mutex::new(vec![
            Ok("```json\n{\"keep\": false, \"reason\": \"context cancellation is handled\"}\n```".into()),
            Ok("```json\n{\"keep\": true, \"reason\": \"other errors are possible\"}\n```".into()),
            Err(anyhow::anyhow!("unavailable")),
        ]) };
        let result = run_verify_pass(
            &backend,
            std::mem::take(&mut findings),
            "diff",
            "model",
            1,
            Path::new("."),
            &[],
            &ids,
        );
        assert_eq!(result.checked, 3);
        assert_eq!(result.suppressed.len(), 1);
        assert_eq!(result.suppressed[0].finding.id, "cancel");
        assert_eq!(
            result
                .kept
                .iter()
                .map(|finding| finding.id.as_str())
                .collect::<Vec<_>>(),
            ["error", "unavailable"]
        );
    }

    #[test]
    fn a_refute_verdict_suppresses_the_finding() {
        let backend = ScriptedBackend {
            responses: Mutex::new(vec![Ok(
                "```json\n{\"keep\": false, \"reason\": \"snippet doesn't match the diff\"}\n```"
                    .to_string(),
            )]),
        };
        let findings = vec![make_finding(
            "a",
            FindingSourceKind::Agent,
            "correctness",
            Severity::High,
        )];
        let result = run_verify_pass(
            &backend,
            findings,
            "diff text",
            "haiku",
            2,
            Path::new("/repo"),
            &[],
            &std::collections::HashSet::new(),
        );
        assert!(result.kept.is_empty());
        assert_eq!(result.suppressed.len(), 1);
        assert!(matches!(
            result.suppressed[0].reason,
            SuppressedReason::Refuted
        ));
        assert_eq!(result.checked, 1);
    }

    #[test]
    fn a_keep_verdict_leaves_the_finding_in_place() {
        let backend = ScriptedBackend {
            responses: Mutex::new(vec![Ok(
                "```json\n{\"keep\": true, \"reason\": \"confirmed\"}\n```".to_string(),
            )]),
        };
        let findings = vec![make_finding(
            "a",
            FindingSourceKind::Agent,
            "correctness",
            Severity::High,
        )];
        let result = run_verify_pass(
            &backend,
            findings,
            "diff text",
            "haiku",
            2,
            Path::new("/repo"),
            &[],
            &std::collections::HashSet::new(),
        );
        assert_eq!(result.kept.len(), 1);
        assert!(result.suppressed.is_empty());
    }

    #[test]
    fn findings_outside_the_selection_are_never_invoked_on() {
        let backend = ScriptedBackend {
            responses: Mutex::new(vec![]),
        };
        let findings = vec![make_finding(
            "a",
            FindingSourceKind::Agent,
            "correctness",
            Severity::Medium,
        )];
        let result = run_verify_pass(
            &backend,
            findings,
            "diff text",
            "haiku",
            2,
            Path::new("/repo"),
            &[],
            &std::collections::HashSet::new(),
        );
        assert_eq!(result.kept.len(), 1);
        assert_eq!(result.checked, 0);
    }

    #[test]
    fn an_invoke_failure_fails_open_and_keeps_the_finding() {
        let backend = ScriptedBackend {
            responses: Mutex::new(vec![]),
        };
        let findings = vec![make_finding(
            "a",
            FindingSourceKind::Agent,
            "correctness",
            Severity::Blocker,
        )];
        let result = run_verify_pass(
            &backend,
            findings,
            "diff text",
            "haiku",
            2,
            Path::new("/repo"),
            &[],
            &std::collections::HashSet::new(),
        );
        assert_eq!(result.kept.len(), 1);
        assert!(result.suppressed.is_empty());
    }

    #[test]
    fn a_malformed_verdict_response_fails_open_and_keeps_the_finding() {
        let backend = ScriptedBackend {
            responses: Mutex::new(vec![Ok("no json here".to_string())]),
        };
        let findings = vec![make_finding(
            "a",
            FindingSourceKind::Agent,
            "correctness",
            Severity::Blocker,
        )];
        let result = run_verify_pass(
            &backend,
            findings,
            "diff text",
            "haiku",
            2,
            Path::new("/repo"),
            &[],
            &std::collections::HashSet::new(),
        );
        assert_eq!(result.kept.len(), 1);
        assert!(result.suppressed.is_empty());
    }

    #[test]
    fn accounts_for_verifier_cost_and_stops_dispatch_at_the_remaining_budget() {
        struct MeteredBackend(std::sync::atomic::AtomicUsize);
        impl AgentBackend for MeteredBackend {
            fn invoke(&self, _request: &InvokeRequest) -> anyhow::Result<crate::InvokeResult> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(crate::InvokeResult {
                    final_text: " ```json\n{\"keep\":false,\"reason\":\"refuted\"}\n```".into(),
                    usage: Usage {
                        usd: Some(0.25),
                        ..Usage::default()
                    },
                    wall_ms: 5,
                })
            }
        }
        let backend = MeteredBackend(std::sync::atomic::AtomicUsize::new(0));
        let findings = ["a", "b", "c"]
            .into_iter()
            .map(|id| make_finding(id, FindingSourceKind::Agent, "correctness", Severity::High))
            .collect();
        let result = run_verify_pass_with_budget(
            &backend,
            findings,
            "diff",
            test_options(
                VerifyBudget {
                    remaining_usd: Some(0.50),
                    deadline: None,
                },
                1,
            ),
        );
        assert_eq!(backend.0.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(result.usage.usd, Some(0.50));
        assert_eq!(result.suppressed.len(), 2);
        assert_eq!(result.kept[0].id, "c");
    }

    #[test]
    fn verifies_findings_concurrently_and_keeps_their_order() {
        struct Slow;
        impl AgentBackend for Slow {
            fn invoke(&self, request: &InvokeRequest) -> anyhow::Result<crate::InvokeResult> {
                std::thread::sleep(std::time::Duration::from_millis(300));
                let keep = !request.prompt.contains("title: refute");
                Ok(crate::InvokeResult {
                    final_text: format!("```json\n{{\"keep\":{keep},\"reason\":\"r\"}}\n```"),
                    usage: Usage::default(),
                    wall_ms: 300,
                })
            }
        }
        let findings = ["a", "b", "c"]
            .into_iter()
            .map(|id| {
                let mut finding =
                    make_finding(id, FindingSourceKind::Agent, "correctness", Severity::High);
                if id == "b" {
                    finding.title = "refute".into();
                }
                finding
            })
            .collect();
        let started = std::time::Instant::now();
        let result = run_verify_pass_with_budget(
            &Slow,
            findings,
            "diff",
            test_options(VerifyBudget::default(), 3),
        );
        assert!(started.elapsed() < std::time::Duration::from_millis(850));
        assert_eq!(result.checked, 3);
        let kept: Vec<_> = result.kept.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(kept, ["a", "c"]);
        assert_eq!(result.suppressed[0].finding.id, "b");
    }

    #[test]
    fn preserves_selected_findings_if_the_deadline_has_elapsed() {
        let backend = ScriptedBackend {
            responses: Mutex::new(vec![]),
        };
        let findings = vec![make_finding(
            "a",
            FindingSourceKind::Agent,
            "correctness",
            Severity::Blocker,
        )];
        let result = run_verify_pass_with_budget(
            &backend,
            findings,
            "diff",
            test_options(
                VerifyBudget {
                    remaining_usd: None,
                    deadline: Some(std::time::Instant::now()),
                },
                1,
            ),
        );
        assert_eq!(result.kept.len(), 1);
        assert_eq!(result.checked, 0);
    }
}
