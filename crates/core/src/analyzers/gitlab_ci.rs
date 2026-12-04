use std::path::Path;

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::artifact_policy::{read_snapshot_file, Rule};
use super::marked_yaml::{document, Node};

pub(super) const RULE: Rule = Rule {
    id: "gitlab-ci-schedule-excluded-by-changes",
    category: "correctness",
    subcategory: "deployment.workflows",
    tool: "autoreview-gitlab-ci",
    title: "GitLab job's changes rule excludes its scheduled pipeline",
    reference: "https://docs.gitlab.com/ci/yaml/#ruleschanges",
    enabled_by: "automatic",
};

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    if !paths.iter().any(|path| path == ".gitlab-ci.yml") {
        return Vec::new();
    }
    let path = ".gitlab-ci.yml";
    let Some(source) = read_snapshot_file(root, Path::new(path)) else {
        return Vec::new();
    };
    let Some(config) = document(&source).filter(Node::has_unique_direct_fields) else {
        return Vec::new();
    };
    if config.field("include").is_some()
        || config.field("workflow").is_some()
        || overrides_pipeline_source(&config)
    {
        return Vec::new();
    }
    let lines: Vec<_> = source.lines().collect();
    config
        .fields()
        .iter()
        .filter_map(|(name, job)| {
            let name = name.string_text()?;
            if name.starts_with('.') || matches!(
                name,
                "default" | "variables" | "spec" | "stages" | "types" | "image"
                    | "services" | "cache" | "before_script" | "after_script" | "pages"
            ) {
                return None;
            }
            let (excluded, included) = shadowed_schedule(job)?;
            let mut finding = RULE.finding(
                path,
                range(excluded),
                line_text(&lines, excluded),
                format!(
                    "Job {name} excludes scheduled pipelines before reaching its schedule rule. A changes list has no push comparison on a scheduled pipeline. Put the schedule rule first if it should take priority, or scope the exclusion to the intended source."
                ),
            );
            finding.related_locations = Some(vec![Location {
                path: path.into(),
                range: range(included),
                snippet: line_text(&lines, included).trim().into(),
                side: Side::New,
            }]);
            Some(finding)
        })
        .collect()
}

fn shadowed_schedule(job: &Node) -> Option<(&Node, &Node)> {
    if !job.has_unique_direct_fields()
        || job.field("extends").is_some()
        || job.field("only").is_some()
        || job.field("except").is_some()
        || overrides_pipeline_source(job)
        || !job
            .field("script")
            .is_some_and(|(_, script)| script.string_text().is_some() || script.is_sequence())
    {
        return None;
    }
    let job_when = when(job, "on_success")?;
    let (_, rules) = job.field("rules")?;
    if rules.is_tagged() {
        return None;
    }

    let mut excluded = None;
    for clause in rules.sequence() {
        if !clause.has_unique_direct_fields() {
            return None;
        }
        let condition = clause.field("if");
        if let Some((_, expr)) = condition {
            if source_equality(expr.string_text()?)? != "schedule" {
                continue;
            }
        }
        if clause.fields().iter().any(|(key, _)| {
            !matches!(
                key.text(),
                Some(
                    "if" | "changes"
                        | "when"
                        | "allow_failure"
                        | "variables"
                        | "needs"
                        | "interruptible"
                )
            )
        }) {
            return None;
        }
        let action = when(clause, job_when)?;
        let changes = clause.field("changes");
        if let Some((_, paths)) = changes {
            // Object form can set compare_to, and aliases may resolve to either form.
            if paths.is_tagged()
                || paths.sequence().is_empty()
                || paths.sequence().len() > 50
                || paths
                    .sequence()
                    .iter()
                    .any(|path| path.string_text().is_none_or(|text| text.trim().is_empty()))
            {
                return None;
            }
        }
        if let Some(site) = excluded {
            return match (condition, changes, action) {
                (Some(_), None, "on_success" | "always" | "manual") => Some((site, clause)),
                _ => None,
            };
        }
        if changes.is_some() && action == "never" {
            excluded = Some(clause);
        } else {
            return None;
        }
    }
    None
}

fn source_equality(expression: &str) -> Option<&str> {
    let (left, right) = expression.split_once("==")?;
    if left.trim() != "$CI_PIPELINE_SOURCE" {
        return None;
    }
    let right = right.trim();
    let source = right
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .or_else(|| right.strip_prefix('\'')?.strip_suffix('\''))?;
    (!source.is_empty()
        && source
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_'))
    .then_some(source)
}

fn when<'a>(node: &'a Node, default: &'a str) -> Option<&'a str> {
    match node.field("when") {
        Some((_, value)) => value.string_text(),
        None => Some(default),
    }
}

fn overrides_pipeline_source(node: &Node) -> bool {
    node.field("variables").is_some_and(|(_, variables)| {
        !variables.has_unique_direct_fields() || variables.field("CI_PIPELINE_SOURCE").is_some()
    })
}

fn range(node: &Node) -> LocationRange {
    LocationRange {
        start_line: node.line,
        end_line: Some(node.end_line),
        ..Default::default()
    }
}

fn line_text<'a>(lines: &[&'a str], node: &Node) -> &'a str {
    lines
        .get(node.line.saturating_sub(1) as usize)
        .copied()
        .unwrap_or_default()
}
