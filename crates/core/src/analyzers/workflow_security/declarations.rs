use std::path::Path;

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, ArtifactChecksConfig, LocationRange};

use crate::analyzers::artifact_policy::{match_policy_paths, read_snapshot_file};

use super::expression::{first_input, Input};
use super::{document, review_workflows, Node, Rule};

pub(in crate::analyzers) const ROOT_SECRET_ENV: Rule = Rule {
    id: "github-actions-workflow-env-secret-policy",
    category: "security",
    subcategory: "build.least-privilege",
    tool: "autoreview-github-ci-declarations",
    title: "Workflow-wide environment variable references a secret",
    reference:
        "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#env",
    enabled_by: "artifactChecks.githubActionsDeclarations",
};

pub(in crate::analyzers) const INHERITED_SECRETS: Rule = Rule {
    id: "github-actions-reusable-secrets-inherit-policy",
    title: "Reusable workflow inherits secrets without repository approval",
    reference: "https://docs.github.com/en/actions/sharing-automations/reuse-workflows#passing-inputs-and-secrets-to-a-reusable-workflow",
    ..ROOT_SECRET_ENV
};

pub(in crate::analyzers) const PUSH_BRANCHES: Rule = Rule {
    id: "github-actions-push-branch-allowlist",
    title: "Workflow push trigger lacks required branch selection",
    reference: "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushbranchestagsbranches-ignoretags-ignore",
    ..ROOT_SECRET_ENV
};

pub(in crate::analyzers) const DEPENDABOT_COOLDOWN: Rule = Rule {
    id: "dependabot-version-update-cooldown",
    title: "Dependabot version updates violate the required cooldown",
    reference: "https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/configuration-options-for-the-dependabot.yml-file#cooldown",
    enabled_by: "artifactChecks.dependabotMinimumCooldownDays",
    ..ROOT_SECRET_ENV
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run_github_ci_declarations(
    root: &Path,
    paths: &[String],
    checks: &ArtifactChecksConfig,
) -> Review {
    let mut review = Review::default();
    let scopes: Vec<_> = checks
        .github_actions_declarations
        .iter()
        .map(|scope| {
            let globs = match_policy_paths(&scope.paths, &ROOT_SECRET_ENV, &mut review.coverage);
            (globs, scope)
        })
        .collect();
    if !scopes.is_empty() {
        review
            .findings
            .extend(review_workflows(root, paths, |path, source| {
                let selected: Vec<_> = scopes
                    .iter()
                    .filter_map(|(globs, scope)| globs.is_match(path).then_some(*scope))
                    .collect();
                if selected.is_empty() {
                    return Vec::new();
                }
                let Some(workflow) = document(source).filter(Node::has_unique_direct_fields) else {
                    return Vec::new();
                };
                let mut findings = Vec::new();
                if selected
                    .iter()
                    .any(|scope| scope.forbid_workflow_secret_env)
                {
                    findings.extend(root_secret_env(path, &workflow));
                }
                if selected
                    .iter()
                    .any(|scope| scope.require_push_branch_allowlist)
                {
                    if let Some(site) = unfiltered_push(&workflow) {
                        findings.push(finding(
                            path,
                            &PUSH_BRANCHES,
                            site,
                            "Push trigger",
                            "Declare the branches allowed to trigger this workflow on push.",
                        ));
                    }
                }
                let approvals: Vec<_> = selected
                    .iter()
                    .filter_map(|scope| scope.allowed_inherited_secret_workflows.as_deref())
                    .collect();
                if !approvals.is_empty() {
                    findings.extend(unapproved_inheritance(path, &workflow, &approvals));
                }
                findings
            }));
    }
    if let Some(minimum) = checks.dependabot_minimum_cooldown_days {
        for path in paths.iter().filter(|path| {
            matches!(
                path.as_str(),
                ".github/dependabot.yml" | ".github/dependabot.yaml"
            )
        }) {
            if let Some(source) = read_snapshot_file(root, Path::new(path)) {
                review
                    .findings
                    .extend(cooldown_findings(path, &source, minimum));
            }
        }
    }
    review
}

fn root_secret_env(path: &str, workflow: &Node) -> Vec<AgentFinding> {
    let Some((_, env)) = workflow
        .field("env")
        .filter(|(_, env)| env.has_unique_direct_fields())
    else {
        return Vec::new();
    };
    env.fields()
        .iter()
        .filter(|(_, value)| {
            value.string_text().is_some_and(|text| {
                first_input(text, |reference| {
                    reference
                        .strip_prefix("secrets.")
                        .filter(|name| !name.is_empty())
                        .map(|_| Input {
                            field: "secret".into(),
                            declarations: Vec::new(),
                        })
                })
                .is_some()
            })
        })
        .map(|(key, _)| {
            finding(
                path,
                &ROOT_SECRET_ENV,
                key,
                "Workflow-level secret reference",
                "Move the secret reference to the job or step that requires it.",
            )
        })
        .collect()
}

fn unapproved_inheritance(
    path: &str,
    workflow: &Node,
    approvals: &[&[String]],
) -> Vec<AgentFinding> {
    let Some((_, jobs)) = workflow
        .field("jobs")
        .filter(|(_, jobs)| jobs.has_unique_direct_fields())
    else {
        return Vec::new();
    };
    jobs.fields().iter().filter_map(|(_, job)| {
        if !job.has_unique_direct_fields() {
            return None;
        }
        let (_, uses) = job.field("uses")?;
        let reference = uses.string_text()?.trim();
        let (site, setting) = job.field("secrets")?;
        if setting.string_text() != Some("inherit") || !reusable_workflow(reference)
            || approvals.iter().flat_map(|approved| approved.iter()).any(|approved| approved == reference)
        {
            return None;
        }
        Some(finding(path, &INHERITED_SECRETS, site, "Reusable workflow secrets inheritance",
            "Pass named secrets explicitly or approve this reusable workflow reference in repository policy."))
    }).collect()
}

fn reusable_workflow(reference: &str) -> bool {
    if let Some(path) = reference.strip_prefix("./.github/workflows/") {
        return !path.contains(['/', '@']) && yaml_name(path);
    }
    let Some((path, revision)) = reference.rsplit_once('@') else {
        return false;
    };
    let parts: Vec<_> = path.split('/').collect();
    matches!(parts.as_slice(),
        [owner, repository, ".github", "workflows", file]
        if !owner.is_empty() && !repository.is_empty() && yaml_name(file))
        && !revision.is_empty()
        && !reference.contains("${{")
}

fn yaml_name(name: &str) -> bool {
    name.ends_with(".yml") || name.ends_with(".yaml")
}

fn unfiltered_push(workflow: &Node) -> Option<&Node> {
    let (on, triggers) = workflow.field("on")?;
    if triggers.string_text() == Some("push")
        || triggers
            .sequence()
            .iter()
            .any(|event| event.string_text() == Some("push"))
    {
        return Some(on);
    }
    if !triggers.has_unique_direct_fields() {
        return None;
    }
    let (site, push) = triggers.field("push")?;
    if push.is_null() {
        return Some(site);
    }
    if !push.has_unique_direct_fields() {
        return None;
    }
    if let Some((branches, values)) = push.field("branches") {
        return (values.is_null()
            || values.is_sequence()
                && !values.sequence().iter().any(|value| {
                    value.string_text().is_some_and(|pattern| {
                        !pattern.is_empty()
                            && !pattern.starts_with('!')
                            && !matches!(pattern, "*" | "**")
                    })
                }))
        .then_some(branches);
    }
    if push.field("branches-ignore").is_none()
        && ["tags", "tags-ignore"].iter().any(|name| {
            push.field(name)
                .is_some_and(|(_, value)| value.is_sequence() && !value.sequence().is_empty())
        })
    {
        return None;
    }
    Some(site)
}

fn cooldown_findings(path: &str, source: &str, minimum: u32) -> Vec<AgentFinding> {
    let Some(config) = document(source).filter(Node::has_unique_direct_fields) else {
        return Vec::new();
    };
    if config.field("version").and_then(|(_, value)| days(value)) != Some(2) {
        return Vec::new();
    }
    let Some((_, updates)) = config.field("updates") else {
        return Vec::new();
    };
    updates
        .sequence()
        .iter()
        .filter_map(|update| {
            let site = cooldown_violation(update, minimum)?;
            Some(finding(
                path,
                &DEPENDABOT_COOLDOWN,
                site,
                "Dependabot version update cooldown",
                "Use a valid cooldown that meets the configured minimum for version updates.",
            ))
        })
        .collect()
}

fn cooldown_violation(update: &Node, minimum: u32) -> Option<&Node> {
    if !update.has_unique_direct_fields()
        || update
            .field("open-pull-requests-limit")
            .and_then(|(_, value)| days(value))
            == Some(0)
    {
        return None;
    }
    let (ecosystem_site, ecosystem) = update.field("package-ecosystem")?;
    let ecosystem_name = ecosystem.string_text()?;
    if !matches!(ecosystem_name, "docker" | "npm" | "pip")
        || update
            .field("schedule")
            .and_then(|(_, schedule)| schedule.field("interval"))
            .and_then(|(_, interval)| interval.string_text())
            .is_none()
    {
        return None;
    }
    let Some((_, cooldown)) = update.field("cooldown") else {
        return (minimum > 3).then_some(ecosystem_site);
    };
    if !cooldown.has_unique_direct_fields() {
        return None;
    }
    if let Some((site, value)) = cooldown.field("default-days") {
        if days(value).is_none_or(|value| value < minimum) {
            return Some(site);
        }
    } else if minimum > 3 {
        return Some(ecosystem_site);
    }
    if matches!(ecosystem_name, "npm" | "pip") {
        return [
            "semver-major-days",
            "semver-minor-days",
            "semver-patch-days",
        ]
        .iter()
        .filter_map(|key| cooldown.field(key))
        .find_map(|(site, value)| {
            days(value)
                .is_none_or(|value| value < minimum)
                .then_some(site)
        });
    }
    None
}

fn days(value: &Node) -> Option<u32> {
    value
        .is_plain_scalar()
        .then(|| value.text()?.parse().ok())
        .flatten()
}

fn finding(path: &str, rule: &Rule, site: &Node, snippet: &str, message: &str) -> AgentFinding {
    rule.finding(
        path,
        LocationRange {
            start_line: site.line,
            ..Default::default()
        },
        snippet,
        message.into(),
    )
}
