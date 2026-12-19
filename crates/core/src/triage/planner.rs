use globset::Glob;

use autoreview_schema::{
    AutoreviewConfig, PlanBudgets, ReviewPlan, SkillManifest, SpecialistPlanEntry, Tier,
    TriageSignalScore,
};

use super::signals::{is_ci_or_infra_path, is_machine_written, DiffFacts};

/// Lines in hand-written files. A dependency bump that rewrites hundreds of
/// Cargo.lock lines is still a small review.
fn lines_changed(facts: &DiffFacts) -> f64 {
    facts
        .files
        .iter()
        .filter(|f| !is_machine_written(&f.path))
        .map(|f| (f.additions + f.deletions) as f64)
        .sum()
}

fn files_changed(facts: &DiffFacts) -> f64 {
    facts
        .files
        .iter()
        .filter(|f| !is_machine_written(&f.path))
        .count() as f64
}

fn clamp(value: f64, cap: Option<f64>) -> f64 {
    match cap {
        Some(c) => value.min(c),
        None => value,
    }
}

/// The sensitive-path signal, if a sensitive path changed. A workflow file
/// is both a sensitive path and a CI change: it is scored once, as CI, and
/// the sensitive hit is still recorded at zero points so specialists
/// triggered by it are summoned.
fn sensitive_path_signal(
    facts: &DiffFacts,
    weights: &std::collections::HashMap<String, autoreview_schema::TriageSignalWeight>,
) -> Option<TriageSignalScore> {
    if !facts.sensitive_path_hit {
        return None;
    }
    let points = weights.get("sensitivePathHit")?.points?;
    if points <= 0.0 {
        return None;
    }
    let detail = facts.sensitive_paths.join(", ");
    let scored_as_ci = facts.ci_or_infra_change
        && weights.get("ciOrInfraChange").and_then(|weight| weight.points).is_some()
        && facts.sensitive_paths.iter().all(|path| is_ci_or_infra_path(path));
    Some(if scored_as_ci {
        TriageSignalScore {
            signal: "sensitivePathHit".to_string(),
            points: 0.0,
            detail: Some(format!("{detail} (scored as ciOrInfraChange)")),
        }
    } else {
        TriageSignalScore {
            signal: "sensitivePathHit".to_string(),
            points,
            detail: Some(detail),
        }
    })
}

/// Heuristic-only triage (Stage 2): config-weighted signals sum to a score,
/// the score picks a tier. No LLM classifier here yet (M2, ambiguity-band only).
/// `analyzer_finding_count` is the count of Stage-1 deterministic findings —
/// Stage 1 runs before Stage 2 specifically so this signal is available.
pub fn score_diff_facts(
    facts: &DiffFacts,
    config: &AutoreviewConfig,
    analyzer_finding_count: usize,
) -> (f64, Vec<TriageSignalScore>) {
    let w = &config.triage.signals;
    let mut signals = Vec::new();

    let mut push = |signal: &str, points: f64, detail: Option<String>| {
        if points > 0.0 {
            signals.push(TriageSignalScore {
                signal: signal.to_string(),
                points,
                detail,
            });
        }
    };

    if let Some(weight) = w.get("linesChanged") {
        if let Some(per_line) = weight.per_line {
            push(
                "linesChanged",
                clamp(lines_changed(facts) * per_line, weight.cap),
                None,
            );
        }
    }
    if let Some(weight) = w.get("filesChanged") {
        if let Some(per_file) = weight.per_file {
            push(
                "filesChanged",
                clamp(files_changed(facts) * per_file, weight.cap),
                None,
            );
        }
    }
    let ci_scored_sensitive = match sensitive_path_signal(facts, w) {
        Some(signal) if signal.points > 0.0 => {
            push(&signal.signal, signal.points, signal.detail);
            None
        }
        other => other,
    };
    if facts.dependency_change {
        if let Some(weight) = w.get("dependencyChange") {
            if let Some(points) = weight.points {
                push("dependencyChange", points, None);
            }
        }
    }
    if facts.ci_or_infra_change {
        if let Some(weight) = w.get("ciOrInfraChange") {
            if let Some(points) = weight.points {
                push("ciOrInfraChange", points, None);
            }
        }
    }
    if let Some(weight) = w.get("complexityDelta") {
        if let Some(per_branch) = weight.per_branch {
            push(
                "complexityDelta",
                clamp(facts.added_branch_keywords as f64 * per_branch, weight.cap),
                None,
            );
        }
    }
    if facts.source_touched_without_tests {
        if let Some(weight) = w.get("noTestsWithSource") {
            if let Some(points) = weight.points {
                push("noTestsWithSource", points, None);
            }
        }
    }
    if analyzer_finding_count > 0 {
        if let Some(weight) = w.get("analyzerDensity") {
            if let Some(per_finding_per_kloc) = weight.per_finding_per_kloc {
                let kloc = (lines_changed(facts) / 1000.0).max(0.001);
                let density = analyzer_finding_count as f64 / kloc;
                push(
                    "analyzerDensity",
                    clamp(density * per_finding_per_kloc, weight.cap),
                    Some(format!("{analyzer_finding_count} finding(s)")),
                );
            }
        }
    }

    signals.extend(ci_scored_sensitive);
    // `+ 0.0` normalizes the -0.0 that Iterator::sum() produces on an empty
    // list (e.g. a diff with no signals at all) — mathematically identical
    // to 0.0, but "-0.0" reads as a bug in report/terminal output.
    let score: f64 = signals.iter().map(|s| s.points).sum::<f64>() + 0.0;
    (score, signals)
}

/// A score within this many points of a tier boundary is ambiguous enough
/// that the heuristic's own confidence is low — the LLM triage classifier
/// (M2) only ever gets consulted inside this band, per the plan: "Optional
/// cheap-LLM classifier only within an ambiguity band, never exceeding
/// budget ceiling." Outside the band, the heuristic alone decides.
pub const AMBIGUITY_BAND: f64 = 5.0;

/// Returns the two tiers in contention if `score` falls within
/// `AMBIGUITY_BAND` of a configured tier boundary, else `None`. The caller
/// (not this pure function) decides whether to actually spend a cheap-model
/// call resolving the ambiguity.
pub fn ambiguous_tier_boundary(score: f64, config: &AutoreviewConfig) -> Option<(Tier, Tier)> {
    let tiers = &config.triage.tiers;
    if let Some(quick_max) = tiers.quick.max_score {
        if (score - quick_max).abs() <= AMBIGUITY_BAND {
            return Some((Tier::Quick, Tier::Standard));
        }
    }
    if let Some(standard_max) = tiers.standard.max_score {
        if (score - standard_max).abs() <= AMBIGUITY_BAND {
            return Some((Tier::Standard, Tier::Deep));
        }
    }
    None
}

pub fn tier_for_score(score: f64, config: &AutoreviewConfig) -> Tier {
    let tiers = &config.triage.tiers;
    if let Some(max) = tiers.quick.max_score {
        if score <= max {
            return Tier::Quick;
        }
    }
    if let Some(max) = tiers.standard.max_score {
        if score <= max {
            return Tier::Standard;
        }
    }
    Tier::Deep
}

fn skill_matches_trigger(
    skill: &SkillManifest,
    files: &[super::signals::FileChange],
    config: &AutoreviewConfig,
    signal_names: &[String],
    tier: Tier,
) -> (bool, Vec<String>) {
    let paths: Vec<_> = if skill.id == "spring-review" {
        let scoped = files.iter()
            .flat_map(|change| std::iter::once(change.path.as_str()).chain(change.old_path.as_deref()))
            .filter(|path| crate::analyzers::spring::specialist_path_applies(path, &config.spring))
            .collect::<Vec<_>>();
        if scoped.is_empty() {
            return (false, Vec::new());
        }
        scoped
    } else {
        files.iter().map(|change| change.path.as_str()).collect()
    };
    let mut via = Vec::new();
    if skill.triggers.always {
        via.push("always".to_string());
    }
    for glob_pattern in &skill.triggers.globs {
        if let Ok(glob) = Glob::new(glob_pattern) {
            let matcher = glob.compile_matcher();
            if paths.iter().any(|path| matcher.is_match(path)) {
                via.push(format!("glob:{glob_pattern}"));
            }
        }
    }
    for signal in &skill.triggers.signals {
        if signal_names.contains(signal) {
            via.push(format!("signal:{signal}"));
        }
    }

    // Cost-class gating: expensive skills only run at standard/deep unless explicitly triggered
    // by a strong signal (sensitive path, dependency change) that should summon them even in quick tier.
    let strong_override = via
        .iter()
        .any(|v| v == "signal:sensitivePathHit" || v == "signal:dependencyChange");
    if tier == Tier::Quick
        && skill.cost_class != autoreview_schema::CostClass::Quick
        && !strong_override
    {
        return (false, Vec::new());
    }
    (!via.is_empty(), via)
}

#[derive(Debug, Default, Clone)]
pub struct PlanOverrides {
    pub tier: Option<Tier>,
    /// A tier suggested by the LLM ambiguity-band classifier (M2) — distinct
    /// from `tier` (an explicit `--tier` CLI flag) so the report's
    /// `overrides` transparency labels can tell a user's decision apart from
    /// a model's. Only ever consulted when `tier` is `None`.
    pub classified_tier: Option<Tier>,
    pub aspects: Option<Vec<String>>,
    pub max_usd: Option<f64>,
}

pub fn plan_review(
    facts: &DiffFacts,
    config: &AutoreviewConfig,
    skills: &[SkillManifest],
    analyzer_finding_count: usize,
    overrides: PlanOverrides,
) -> ReviewPlan {
    let (score, signals) = score_diff_facts(facts, config, analyzer_finding_count);
    let tier = overrides
        .tier
        .or(overrides.classified_tier)
        .unwrap_or_else(|| tier_for_score(score, config));
    let signal_names: Vec<String> = signals.iter().map(|s| s.signal.clone()).collect();

    let budget = match tier {
        Tier::Quick => &config.budgets.tiers.quick,
        Tier::Standard => &config.budgets.tiers.standard,
        Tier::Deep => &config.budgets.tiers.deep,
    };
    let model_alias = budget.per_agent.model;
    let model = match model_alias {
        autoreview_schema::ModelAlias::Cheap => config.budgets.models.cheap.clone(),
        autoreview_schema::ModelAlias::Standard => config.budgets.models.standard.clone(),
        autoreview_schema::ModelAlias::Deep => config.budgets.models.deep.clone(),
    };

    let mut triggered: Vec<(&SkillManifest, Vec<String>)> = skills
        .iter()
        .filter_map(|skill| {
            let (matched, via) = skill_matches_trigger(skill, &facts.files, config, &signal_names, tier);
            matched.then_some((skill, via))
        })
        .collect();
    if let Some(allow) = &overrides.aspects {
        triggered.retain(|(skill, _)| allow.contains(&skill.id));
    }
    // Keep the highest-priority specialists when more trigger than the tier
    // allows. Discovery order is alphabetical, so a plain truncate dropped
    // `security` whenever correctness, design and performance all ran.
    triggered.sort_by_key(|(skill, _)| skill.priority);
    let capped_specialists = triggered
        .split_off(triggered.len().min(budget.max_agents as usize))
        .into_iter()
        .map(|(skill, _)| skill.id.clone())
        .collect();
    let specialists: Vec<SpecialistPlanEntry> = triggered
        .into_iter()
        .map(|(skill, via)| SpecialistPlanEntry {
            aspect: skill.id.clone(),
            triggered_by: via,
            model: model.clone(),
            max_turns: budget.per_agent.max_turns,
        })
        .collect();

    let mut override_labels = Vec::new();
    if let Some(t) = overrides.tier {
        override_labels.push(format!("--tier={t}"));
    } else if let Some(t) = overrides.classified_tier {
        override_labels.push(format!("classifier:tier={t}"));
    }
    if let Some(aspects) = &overrides.aspects {
        override_labels.push(format!("--aspects={}", aspects.join(",")));
    }
    if let Some(max_usd) = overrides.max_usd {
        override_labels.push(format!("--max-usd={max_usd}"));
    }

    ReviewPlan {
        tier,
        score,
        signals,
        specialists,
        capped_specialists,
        budgets: PlanBudgets {
            max_agents: budget.max_agents,
            total_token_cap: budget.total_token_cap,
            wall_clock_sec: budget.wall_clock_sec,
        },
        overrides: override_labels,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_schema::{CostClass, SkillTools, SkillTriggers};
    use std::collections::HashMap;

    fn make_facts(overrides: impl FnOnce(&mut DiffFacts)) -> DiffFacts {
        let mut facts = DiffFacts {
            repo_root: "/repo".into(),
            base_ref: "main~1".into(),
            head_ref: "main".into(),
            files: vec![super::super::signals::FileChange {
                old_path: None,
                path: "src/main.go".into(),
                additions: 5,
                deletions: 0,
            }],
            languages: HashMap::from([("go".to_string(), 1)]),
            sensitive_path_hit: false,
            sensitive_paths: vec![],
            dependency_change: false,
            ci_or_infra_change: false,
            tests_touched: false,
            source_touched_without_tests: true,
            added_branch_keywords: 0,
        };
        overrides(&mut facts);
        facts
    }

    fn make_skill(id: &str, cost_class: CostClass, triggers: SkillTriggers) -> SkillManifest {
        SkillManifest {
            id: id.into(),
            title: format!("{id} review"),
            version: "0.1.0".into(),
            categories: vec![id.into()],
            languages: vec!["*".into()],
            triggers,
            cost_class,
            priority: autoreview_schema::DEFAULT_SKILL_PRIORITY,
            tools: SkillTools::default(),
            output_contract: "findings-json-v1".into(),
        }
    }

    #[test]
    fn spring_specialist_globs_match_only_paths_in_selected_modules() {
        let mut config = AutoreviewConfig::default();
        config.spring.modules = vec!["orders".to_owned()];
        let skill = make_skill(
            "spring-review",
            CostClass::Moderate,
            SkillTriggers {
                globs: vec!["**/SecurityConfig.java".to_owned()],
                ..Default::default()
            },
        );
        let facts = make_facts(|facts| {
            facts.files = vec![
                super::super::signals::FileChange {
                    path: "orders/src/main/java/OrderService.java".into(),
                    old_path: None,
                    additions: 1,
                    deletions: 1,
                },
                super::super::signals::FileChange {
                    path: "billing/src/main/java/SecurityConfig.java".into(),
                    old_path: None,
                    additions: 1,
                    deletions: 1,
                },
            ];
        });
        assert!(!skill_matches_trigger(&skill, &facts.files, &config, &[], Tier::Standard).0);

        let mut renamed = facts.files;
        renamed[1].old_path = Some("orders/src/main/java/SecurityConfig.java".into());
        assert!(skill_matches_trigger(&skill, &renamed, &config, &[], Tier::Standard).0);
    }

    #[test]
    fn empty_diff_scores_as_positive_zero_not_negative_zero() {
        // Regression test: Iterator::sum() over an empty list of signals
        // produces -0.0 in Rust, which is mathematically fine but renders as
        // "-0.0" in terminal/report output and reads as a bug.
        let config = AutoreviewConfig::default();
        let facts = make_facts(|f| {
            f.files = vec![];
            f.source_touched_without_tests = false;
        });
        let (score, signals) = score_diff_facts(&facts, &config, 0);
        assert!(signals.is_empty());
        assert!(!score.is_sign_negative(), "score should be +0.0, not -0.0");
    }

    #[test]
    fn scores_a_tiny_uneventful_diff_into_quick_tier() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|f| {
            f.files = vec![super::super::signals::FileChange {
                old_path: None,
                path: "src/util.go".into(),
                additions: 2,
                deletions: 1,
            }];
            f.source_touched_without_tests = false;
        });
        let (score, _) = score_diff_facts(&facts, &config, 0);
        assert_eq!(tier_for_score(score, &config), Tier::Quick);
    }

    #[test]
    fn scores_a_one_line_workflow_pin_once_and_keeps_the_security_trigger() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|f| {
            f.files = vec![super::super::signals::FileChange {
                old_path: None,
                path: ".github/workflows/ci.yml".into(),
                additions: 1,
                deletions: 1,
            }];
            f.languages.clear();
            f.sensitive_path_hit = true;
            f.sensitive_paths = vec![".github/workflows/ci.yml".into()];
            f.ci_or_infra_change = true;
            f.source_touched_without_tests = false;
        });
        let skills = vec![make_skill(
            "security",
            CostClass::Expensive,
            SkillTriggers {
                globs: vec![],
                signals: vec!["sensitivePathHit".into()],
                always: false,
            },
        )];
        let plan = plan_review(&facts, &config, &skills, 0, PlanOverrides::default());
        assert_eq!(plan.tier, Tier::Quick, "{:?}", plan.signals);
        let sensitive = plan.signals.iter().find(|s| s.signal == "sensitivePathHit").unwrap();
        assert_eq!(sensitive.points, 0.0);
        assert!(plan.specialists.iter().any(|s| s.aspect == "security"));
    }

    #[test]
    fn lockfile_churn_does_not_count_as_review_size() {
        let config = AutoreviewConfig::default();
        let file = |path: &str, lines| super::super::signals::FileChange {
            old_path: None,
            path: path.into(),
            additions: lines,
            deletions: lines,
        };
        let facts = make_facts(|f| {
            f.files = vec![file("Cargo.toml", 1), file("Cargo.lock", 400), file("api/v1/service.pb.go", 900)];
            f.dependency_change = true;
            f.source_touched_without_tests = false;
        });
        let (score, signals) = score_diff_facts(&facts, &config, 0);
        let lines = signals.iter().find(|s| s.signal == "linesChanged").unwrap();
        assert!((lines.points - 0.3).abs() < 1e-9, "{signals:?}");
        let files = signals.iter().find(|s| s.signal == "filesChanged").unwrap();
        assert_eq!(files.points, 1.0);
        assert_eq!(tier_for_score(score, &config), Tier::Quick, "a version bump stays quick");
        assert!(signals.iter().any(|s| s.signal == "dependencyChange"));
    }

    #[test]
    fn escalates_tier_when_sensitive_path_touched() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|f| {
            f.sensitive_path_hit = true;
            f.sensitive_paths = vec!["auth/login.go".into()];
        });
        let (score, signals) = score_diff_facts(&facts, &config, 0);
        assert!(signals.iter().any(|s| s.signal == "sensitivePathHit"));
        assert_ne!(tier_for_score(score, &config), Tier::Quick);
    }

    #[test]
    fn respects_configured_per_signal_point_cap() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|f| {
            f.files = (0..500)
                .map(|i| super::super::signals::FileChange {
                    old_path: None,
                    path: format!("f{i}.go"),
                    additions: 1,
                    deletions: 0,
                })
                .collect();
        });
        let (_, signals) = score_diff_facts(&facts, &config, 0);
        let files_changed = signals.iter().find(|s| s.signal == "filesChanged").unwrap();
        let cap = config
            .triage
            .signals
            .get("filesChanged")
            .unwrap()
            .cap
            .unwrap();
        assert!(files_changed.points <= cap);
    }

    #[test]
    fn analyzer_findings_contribute_to_the_score_and_are_capped() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|_| {});

        let (baseline_score, baseline_signals) = score_diff_facts(&facts, &config, 0);
        assert!(!baseline_signals
            .iter()
            .any(|s| s.signal == "analyzerDensity"));

        let (with_findings_score, with_findings_signals) = score_diff_facts(&facts, &config, 3);
        let density_signal = with_findings_signals
            .iter()
            .find(|s| s.signal == "analyzerDensity")
            .unwrap();
        let cap = config
            .triage
            .signals
            .get("analyzerDensity")
            .unwrap()
            .cap
            .unwrap();
        assert!(density_signal.points <= cap);
        assert!(with_findings_score > baseline_score);
    }

    #[test]
    fn does_not_summon_expensive_skill_in_quick_tier_without_strong_trigger() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|_| {});
        let skills = vec![make_skill(
            "security",
            CostClass::Expensive,
            SkillTriggers {
                globs: vec![],
                signals: vec![],
                always: true,
            },
        )];
        let plan = plan_review(&facts, &config, &skills, 0, PlanOverrides::default());
        assert_eq!(plan.tier, Tier::Quick);
        assert!(!plan.specialists.iter().any(|s| s.aspect == "security"));
    }

    #[test]
    fn summons_expensive_skill_in_quick_tier_when_triggered_by_strong_signal() {
        let mut config = AutoreviewConfig::default();
        // Force the tier to stay quick despite the sensitive-path hit, so this test
        // isolates the "strong trigger overrides cost-class gating" behavior itself.
        config
            .triage
            .signals
            .get_mut("sensitivePathHit")
            .unwrap()
            .points = Some(5.0);
        config.triage.tiers.quick.max_score = Some(50.0);

        let facts = make_facts(|f| {
            f.sensitive_path_hit = true;
            f.sensitive_paths = vec!["auth/login.go".into()];
        });
        let skills = vec![make_skill(
            "security",
            CostClass::Expensive,
            SkillTriggers {
                globs: vec![],
                signals: vec!["sensitivePathHit".into()],
                always: false,
            },
        )];
        let plan = plan_review(&facts, &config, &skills, 0, PlanOverrides::default());

        assert_eq!(plan.tier, Tier::Quick);
        assert!(plan.specialists.iter().any(|s| s.aspect == "security"));
        assert!(plan
            .specialists
            .iter()
            .find(|s| s.aspect == "security")
            .unwrap()
            .triggered_by
            .contains(&"signal:sensitivePathHit".to_string()));
    }

    fn always_skill(id: &str, priority: u32) -> SkillManifest {
        let triggers = SkillTriggers {
            globs: vec![],
            signals: vec![],
            always: true,
        };
        SkillManifest {
            priority,
            ..make_skill(id, CostClass::Moderate, triggers)
        }
    }

    fn plan_at(config: &AutoreviewConfig, skills: &[SkillManifest], tier: Tier) -> ReviewPlan {
        let overrides = PlanOverrides {
            tier: Some(tier),
            ..Default::default()
        };
        plan_review(&make_facts(|_| {}), config, skills, 0, overrides)
    }

    fn planned_aspects(plan: &ReviewPlan) -> Vec<&str> {
        plan.specialists.iter().map(|s| s.aspect.as_str()).collect()
    }

    #[test]
    fn caps_specialists_at_tier_max_agents_budget() {
        let mut config = AutoreviewConfig::default();
        config.budgets.tiers.deep.max_agents = 2;
        let skills: Vec<_> = ["a", "b", "c", "d"]
            .into_iter()
            .map(|id| always_skill(id, autoreview_schema::DEFAULT_SKILL_PRIORITY))
            .collect();
        let plan = plan_at(&config, &skills, Tier::Deep);
        assert_eq!(planned_aspects(&plan), ["a", "b"]);
        assert_eq!(plan.capped_specialists, ["c", "d"]);
    }

    #[test]
    fn keeps_the_highest_priority_specialists_under_the_cap() {
        let skills = [("correctness", 20), ("design", 40), ("performance", 30), ("security", 10)]
            .map(|(id, priority)| always_skill(id, priority));
        let plan = plan_at(&AutoreviewConfig::default(), &skills, Tier::Standard);
        assert_eq!(planned_aspects(&plan), ["security", "correctness", "performance"]);
        assert_eq!(plan.capped_specialists, ["design"]);
    }

    #[test]
    fn the_builtin_correctness_reviewer_runs_at_the_quick_tier() {
        let skills = crate::discover_manifests(std::path::Path::new("/nonexistent-repo-root")).unwrap();
        let plan = plan_at(&AutoreviewConfig::default(), &skills, Tier::Quick);
        assert_eq!(planned_aspects(&plan), ["correctness"]);
    }

    #[test]
    fn applies_aspects_override_to_filter_specialists() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|_| {});
        let skills: Vec<SkillManifest> = ["security", "design", "style"]
            .iter()
            .map(|id| {
                make_skill(
                    id,
                    CostClass::Moderate,
                    SkillTriggers {
                        globs: vec![],
                        signals: vec![],
                        always: true,
                    },
                )
            })
            .collect();
        let plan = plan_review(
            &facts,
            &config,
            &skills,
            0,
            PlanOverrides {
                tier: Some(Tier::Deep),
                aspects: Some(vec!["security".into()]),
                ..Default::default()
            },
        );
        assert_eq!(
            plan.specialists
                .iter()
                .map(|s| s.aspect.clone())
                .collect::<Vec<_>>(),
            vec!["security".to_string()]
        );
    }

    #[test]
    fn records_overrides_for_report_transparency() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|_| {});
        let plan = plan_review(
            &facts,
            &config,
            &[],
            0,
            PlanOverrides {
                tier: Some(Tier::Deep),
                max_usd: Some(2.0),
                ..Default::default()
            },
        );
        assert!(plan.overrides.contains(&"--tier=deep".to_string()));
        assert!(plan.overrides.contains(&"--max-usd=2".to_string()));
    }

    #[test]
    fn ambiguous_tier_boundary_is_none_far_from_any_boundary() {
        let config = AutoreviewConfig::default(); // quick max 20, standard max 60
        assert_eq!(ambiguous_tier_boundary(5.0, &config), None);
        assert_eq!(ambiguous_tier_boundary(40.0, &config), None);
    }

    #[test]
    fn ambiguous_tier_boundary_detects_the_quick_standard_boundary() {
        let config = AutoreviewConfig::default();
        assert_eq!(
            ambiguous_tier_boundary(18.0, &config),
            Some((Tier::Quick, Tier::Standard))
        );
        assert_eq!(
            ambiguous_tier_boundary(23.0, &config),
            Some((Tier::Quick, Tier::Standard))
        );
    }

    #[test]
    fn ambiguous_tier_boundary_detects_the_standard_deep_boundary() {
        let config = AutoreviewConfig::default();
        assert_eq!(
            ambiguous_tier_boundary(58.0, &config),
            Some((Tier::Standard, Tier::Deep))
        );
        assert_eq!(
            ambiguous_tier_boundary(63.0, &config),
            Some((Tier::Standard, Tier::Deep))
        );
    }

    #[test]
    fn classified_tier_override_is_used_when_no_explicit_tier_override_is_set() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|_| {});
        let plan = plan_review(
            &facts,
            &config,
            &[],
            0,
            PlanOverrides {
                classified_tier: Some(Tier::Deep),
                ..Default::default()
            },
        );
        assert_eq!(plan.tier, Tier::Deep);
        assert!(plan.overrides.contains(&"classifier:tier=deep".to_string()));
    }

    #[test]
    fn explicit_tier_override_wins_over_classified_tier() {
        let config = AutoreviewConfig::default();
        let facts = make_facts(|_| {});
        let plan = plan_review(
            &facts,
            &config,
            &[],
            0,
            PlanOverrides {
                tier: Some(Tier::Quick),
                classified_tier: Some(Tier::Deep),
                ..Default::default()
            },
        );
        assert_eq!(plan.tier, Tier::Quick);
        assert!(plan.overrides.contains(&"--tier=quick".to_string()));
        assert!(!plan.overrides.iter().any(|o| o.starts_with("classifier:")));
    }
}
