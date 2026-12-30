//! Suggests fixed rules at the end of a review: for a finding of a model,
//! a model drafts a rule that would report the same mistake without a model.
//! Only a draft that passes the tests in `rule_draft` is stored on the finding,
//! as `meta.ruleDraft`. The user decides whether it becomes a rule.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use autoreview_core::execution::repro::{rank, ReproStatus, Reproduction};
use autoreview_core::Usage;
use autoreview_schema::{CostEntry, Finding, FindingSourceKind, RunCosts, Side, Tier, RULE_DRAFT_META_KEY};

use super::super::super::backend::{backend_available, build_backend};
use super::super::super::credentials::Credentials;
use super::super::super::rule_draft::saved::{self, Suggestion};
use super::super::super::rule_draft::{can_test_rules, rule_language, Suggester, TestedRule};
use super::super::super::rules::standard_model_for;
use super::super::ReviewRun;
use super::{max_concurrency, ModelReview};

/// How many findings a model is asked about.
const MAX_ASKED: usize = 4;
const MIN_CONFIDENCE: f64 = 0.7;
const TIME_LIMIT: Duration = Duration::from_secs(180);
/// For the rules in the repository, of the time above.
const REUSE_TIME_LIMIT: Duration = Duration::from_secs(60);
const MAX_NOTES: usize = 3;

pub(in super::super) struct Reported<'a> {
    pub findings: &'a mut [Finding],
    /// Also what a rule on trial found, for one.
    pub suppressed: Vec<&'a Finding>,
}

/// Never a gap in the review: the findings are the same without this.
pub(in super::super) fn suggest(run: &ReviewRun<'_>, review: &mut ModelReview, reported: Reported<'_>, credentials: &Credentials) {
    let Reported { findings, suppressed } = reported;
    for finding in findings.iter_mut() {
        if let Some(meta) = &mut finding.meta {
            meta.remove(RULE_DRAFT_META_KEY);
        }
    }
    let at_limit = |pending: &Usage| {
        let mut spent = Usage { usd: review.costs.total.usd, ..Usage::default() };
        spent.add(pending);
        autoreview_core::should_stop_for_budget(spent.usd.unwrap_or_default(), spent.usd.is_some(), run.options.max_usd)
    };
    // A quick review costs less than this.
    let is_quick = review.plan.tier == Tier::Quick;
    if run.options.static_only || is_quick || !run.config.rule_suggestions.enabled || at_limit(&Usage::default()) {
        return;
    }
    let candidates = candidates(findings, &suppressed, credentials, run.source_root);
    let kind = run.options.backend.unwrap_or(run.config.agents.backend);
    if candidates.is_empty() || !can_test_rules() || !backend_available(kind, run.config) {
        return;
    }
    let started = Instant::now();
    let deadline = review.deadline.min(started + TIME_LIMIT);
    if deadline <= started {
        println!("  [note] rule suggestions: skipped, the review used all of its time");
        return;
    }
    let suggester = Suggester {
        repo: &run.options.repo_root,
        commit: &run.facts.head_ref,
        root: run.source_root,
        model: standard_model_for(kind, run.config),
        deadline,
        packs: run.packs,
        credentials,
    };
    let mut usage = Usage::default();
    let (saved, unused) = saved::load_unchanged(&run.options.repo_root, &run.facts.base_ref, &run.facts.head_ref);
    if !run.options.no_finding_details {
        unused.iter().take(MAX_NOTES).for_each(|why| println!("  [note] {}", one_line(why)));
        if unused.len() > MAX_NOTES {
            println!("  [note] {} more in {} are not used", unused.len() - MAX_NOTES, saved::FOLDER);
        }
    }
    let (mut tested, asked) = reuse_saved(&saved, &suggester, candidates, findings, !run.options.no_finding_details);
    if !asked.is_empty() {
        println!("\n  [rules] checking whether a fixed rule could report {} finding(s) of the model", asked.len());
    }
    for batch in asked.chunks(max_concurrency(run, &review.plan)) {
        if Instant::now() >= deadline || at_limit(&usage) {
            println!("  [note] rule suggestions: stopped at the limit for time or money");
            break;
        }
        let drafts = std::thread::scope(|scope| {
            let threads: Vec<_> = batch.iter().map(|&index| {
                let (finding, suggester) = (&findings[index], &suggester);
                scope.spawn(move || {
                    let backend = build_backend(kind, run.config);
                    suggester.draft(backend.as_ref(), finding)
                })
            }).collect();
            threads.into_iter().map(|thread| thread.join()).collect::<Vec<_>>()
        });
        for (&index, draft) in batch.iter().zip(drafts) {
            let (draft, spent) = draft.unwrap_or_else(|_| (Err(anyhow::anyhow!("the check crashed")), Usage::default()));
            usage.add(&spent);
            match draft {
                Ok(rule) => tested.push((index, rule)),
                Err(_) if run.options.no_finding_details => {}
                Err(why) => println!("  [note] no rule for {}: {}", findings[index].id, one_line(&format!("{why:#}"))),
            }
        }
    }
    if !asked.is_empty() {
        record_cost(&mut review.costs, &usage, started.elapsed());
    }
    // The most severe first, also with those from earlier reviews.
    tested.sort_by_key(|(index, _)| rank(&findings[*index].severity));
    keep_distinct(tested, findings, run);
}

/// Takes over what an earlier review suggested for the same findings. Returns
/// that, and the findings to ask a model about: those that no rule in the
/// repository is suggested for.
fn reuse_saved(saved: &[Suggestion], suggester: &Suggester<'_>, candidates: Vec<usize>, findings: &[Finding], is_verbose: bool) -> (Vec<(usize, TestedRule)>, Vec<usize>) {
    let (mut tested, mut asked) = (Vec::new(), Vec::new());
    let deadline = suggester.deadline.min(Instant::now() + REUSE_TIME_LIMIT);
    for index in candidates {
        if Instant::now() >= suggester.deadline {
            break;
        }
        let finding = &findings[index];
        let note = |text: String| if is_verbose { println!("  [note] no new rule for {}: {}", finding.id, one_line(&text)) };
        if let Some(earlier) = saved.iter().find(|earlier| earlier.finding_id() == finding.id) {
            match suggester.recheck(earlier, finding) {
                Ok(rule) => tested.push((index, rule)),
                Err(why) => note(format!("the one in {} does not pass any more. Delete it for a new one. {why:#}", earlier.folder())),
            }
        } else if asked.len() == MAX_ASKED {
            // Only what costs nothing is still of use.
        } else if let Some(earlier) = suggester.covering(saved, finding, deadline) {
            note(format!("the one in {} reports it too", earlier.folder()));
        } else {
            asked.push(index);
        }
    }
    (tested, asked)
}

/// Which findings to draft a rule for, the most severe first.
fn candidates(findings: &[Finding], suppressed: &[&Finding], credentials: &Credentials, root: &std::path::Path) -> Vec<usize> {
    let is_model = |finding: &Finding| matches!(finding.source.kind, FindingSourceKind::Agent);
    let by_rule: Vec<_> = findings.iter().chain(suppressed.iter().copied()).filter(|finding| !is_model(finding)).collect();
    let mut chosen: Vec<_> = findings.iter().enumerate().filter(|(_, finding)| {
        let location = &finding.location;
        is_model(finding)
            && location.side == Side::New
            && finding.confidence >= MIN_CONFIDENCE
            && Reproduction::of(finding).is_none_or(|reproduction| reproduction.status != ReproStatus::NotReproduced)
            && rule_language(&location.path).is_some()
            && !by_rule.iter().any(|other| is_same_mistake(other, finding))
            && !credentials.is_on(root, location)
    }).map(|(index, _)| index).collect();
    chosen.sort_by_key(|&index| rank(&findings[index].severity));
    chosen
}

/// Whether a rule seems to have reported what the model did. One about a whole
/// function, such as its length, says nothing about a mistake inside.
fn is_same_mistake(by_rule: &Finding, finding: &Finding) -> bool {
    let range = &by_rule.location.range;
    let is_about_lines = by_rule.source.tool != "autoreview-complexity" && range.end_line.unwrap_or(0).saturating_sub(range.start_line) < 5;
    by_rule.location.side == Side::New
        && by_rule.location.path == finding.location.path
        && overlaps(by_rule, finding)
        && (is_about_lines || by_rule.category == finding.category)
}

fn overlaps(a: &Finding, b: &Finding) -> bool {
    let (a, b) = (&a.location.range, &b.location.range);
    a.start_line <= b.end_line.unwrap_or(b.start_line) && b.start_line <= a.end_line.unwrap_or(a.start_line)
}

/// Stores the rules, without those that repeat an earlier one.
fn keep_distinct(tested: Vec<(usize, TestedRule)>, findings: &mut [Finding], run: &ReviewRun<'_>) {
    let mut kept: Vec<TestedRule> = Vec::new();
    let mut ids = BTreeSet::new();
    for (index, rule) in tested {
        let is_covered = kept.iter().any(|earlier| earlier.reports(run.source_root, &findings[index]).unwrap_or(false));
        if is_covered || !ids.insert(rule.saved.rule_id.clone()) {
            continue;
        }
        rule.saved.attach(&mut findings[index]);
        kept.push(rule);
    }
}

fn record_cost(costs: &mut RunCosts, usage: &Usage, elapsed: Duration) {
    let wall_ms = elapsed.as_millis() as u64;
    let total = &mut costs.total;
    total.input_tokens += usage.input_tokens;
    total.output_tokens += usage.output_tokens;
    total.wall_ms += wall_ms;
    if let Some(usd) = usage.usd {
        total.usd = Some(total.usd.unwrap_or_default() + usd);
    }
    let entry = CostEntry { input_tokens: usage.input_tokens, output_tokens: usage.output_tokens, usd: usage.usd, wall_ms };
    costs.per_stage.insert("rule-suggestions".into(), entry);
}

/// The reason can quote what a tool printed.
fn one_line(text: &str) -> String {
    let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if words.chars().count() <= 200 { words } else { words.chars().take(200).chain("…".chars()).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn finding(id: &str, line: u32, changes: serde_json::Value) -> Finding {
        let mut finding = json!({
            "id": id, "fingerprints": {"primary": id}, "source": {"kind": "agent", "tool": "claude-code"},
            "category": "correctness", "severity": "medium", "confidence": 0.9, "title": "t", "message": "m",
            "location": {"path": "a.js", "range": {"startLine": line}, "side": "new", "snippet": ""}
        });
        for (key, value) in changes.as_object().unwrap() {
            match (finding.pointer_mut(key), key.strip_prefix('/')) {
                (Some(old), _) => *old = value.clone(),
                (None, key) => finding[key.unwrap()] = value.clone(),
            }
        }
        serde_json::from_value(finding).unwrap()
    }

    #[test]
    fn only_new_and_likely_mistakes_get_a_rule() {
        let rule = json!({"/source": {"kind": "analyzer", "tool": "ast-grep", "ruleId": "r"}, "/category": "design"});
        let findings = [
            finding("plain", 10, json!({})),
            finding("worst", 20, json!({"/severity": "blocker"})),
            finding("unsure", 30, json!({"/confidence": 0.6})),
            finding("old side", 40, json!({"/location/side": "old"})),
            finding("no rules", 50, json!({"/location/path": "a.txt"})),
            finding("refuted", 60, json!({"/meta": {"reproduction": {"status": "not_reproduced", "reason": "r", "attempts": 1}}})),
            finding("known", 70, json!({})),
            finding("rule", 70, rule.clone()),
            finding("on trial", 80, json!({})),
            finding("in long function", 210, json!({"/severity": "low"})),
            finding("length", 200, json!({"/source": {"kind": "analyzer", "tool": "autoreview-complexity", "ruleId": "long-method"}, "/category": "design", "/location/range": {"startLine": 209, "endLine": 211}})),
            finding("wide", 201, json!({"/source": rule["/source"], "/category": "design", "/location/range": {"startLine": 201, "endLine": 220}})),
            finding("in wide", 310, json!({})),
            finding("wide, same category", 301, json!({"/source": rule["/source"], "/location/range": {"startLine": 301, "endLine": 320}})),
        ];
        let trial = finding("trial", 79, json!({"/source": rule["/source"], "/location/range": {"startLine": 79, "endLine": 80}}));
        let chosen = |findings: &[Finding]| {
            let chosen = candidates(findings, &[&trial], &Credentials::default(), std::path::Path::new("/nonexistent"));
            chosen.into_iter().map(|index| findings[index].id.clone()).collect::<Vec<_>>()
        };
        assert_eq!(chosen(&findings), ["worst", "plain", "in long function"]);
        let many: Vec<_> = (0..9).map(|line| finding(&line.to_string(), 100 + line, json!({}))).collect();
        assert_eq!(chosen(&many).len(), 9);
    }

    #[test]
    fn a_reason_stays_short() {
        assert_eq!(one_line("a\n  b"), "a b");
        assert_eq!(one_line(&"é".repeat(300)).chars().count(), 201);
    }
}
