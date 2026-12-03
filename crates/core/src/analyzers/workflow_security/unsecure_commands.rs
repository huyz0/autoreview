use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::super::artifact_policy::Rule;
use super::super::marked_yaml::Node;

pub(super) const FLAG: &str = "ACTIONS_ALLOW_UNSECURE_COMMANDS";

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "github-actions-insecure-commands-enabled",
    category: "security",
    subcategory: "build.workflow-commands",
    tool: "autoreview-workflow-policy",
    title: "GitHub Actions workflow opts a step into legacy commands",
    reference: "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#environment-files",
    enabled_by: "GitHub Actions workflow YAML",
};

pub(super) fn findings(path: &str, workflow: &Node, jobs: &Node) -> Vec<AgentFinding> {
    if !workflow.has_unique_direct_fields()
        || !jobs.has_unique_direct_fields()
        || !workflow
            .field("on")
            .is_some_and(|(_, trigger)| configured_trigger(trigger))
    {
        return Vec::new();
    }
    let default = enabled_at(workflow, None);
    let mut uses: Vec<(&Node, Vec<&Node>)> = Vec::new();
    for (_, job) in jobs.fields() {
        if !job.has_unique_direct_fields()
            || job.field("uses").is_some()
            || is_disabled(job)
            || !job
                .field("runs-on")
                .is_some_and(|(_, runner)| configured_runner(runner))
        {
            continue;
        }
        let Some((_, steps)) = job.field("steps") else {
            continue;
        };
        if steps.is_tagged() {
            continue;
        }
        let job_default = enabled_at(job, default);
        for step in steps.sequence() {
            if !step.has_unique_direct_fields() || is_disabled(step) {
                continue;
            }
            let (Some(step_key), Some(declaration)) =
                (step_anchor(step), enabled_at(step, job_default))
            else {
                continue;
            };
            if let Some((_, steps)) = uses
                .iter_mut()
                .find(|(key, _)| std::ptr::eq(*key, declaration))
            {
                steps.push(step_key);
            } else {
                uses.push((declaration, vec![step_key]));
            }
        }
    }
    uses.sort_by_key(|(key, _)| key.line);
    uses.into_iter().map(|(key, steps)| {
        let mut finding = RULE.finding(
            path,
            line(key),
            "ACTIONS_ALLOW_UNSECURE_COMMANDS: true",
            "Remove this opt-in to legacy workflow commands. Use the supported environment files to update environment variables or PATH.".into(),
        );
        finding.related_locations = Some(steps.into_iter().map(|step| Location {
            path: path.into(),
            range: line(step),
            snippet: "Workflow step receives this environment setting".into(),
            side: Side::New,
        }).collect());
        finding
    }).collect()
}

fn enabled_at<'a>(scope: &'a Node, inherited: Option<&'a Node>) -> Option<&'a Node> {
    let Some((_, env)) = scope.field("env") else {
        return inherited;
    };
    if !env.has_unique_direct_fields()
        || env.fields().iter().any(|(key, _)| {
            key.text()
                .is_some_and(|name| name != FLAG && name.eq_ignore_ascii_case(FLAG))
        })
    {
        return None;
    }
    match env.field(FLAG) {
        Some((key, value)) => value
            .text()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
            .then_some(key),
        None => inherited,
    }
}

fn configured_trigger(trigger: &Node) -> bool {
    !trigger.is_tagged()
        && (nonempty_text(trigger)
            || trigger.has_unique_direct_fields() && !trigger.fields().is_empty()
            || !trigger.sequence().is_empty() && trigger.sequence().iter().all(nonempty_text))
}

fn configured_runner(runner: &Node) -> bool {
    !runner.is_tagged()
        && (nonempty_text(runner)
            || !runner.sequence().is_empty() && runner.sequence().iter().all(nonempty_text)
            || runner.has_unique_direct_fields()
                && runner
                    .fields()
                    .iter()
                    .any(|(key, _)| matches!(key.text(), Some("group" | "labels"))))
}

fn nonempty_text(node: &Node) -> bool {
    node.string_text()
        .is_some_and(|value| !value.trim().is_empty())
}

fn step_anchor(step: &Node) -> Option<&Node> {
    match (step.field("run"), step.field("uses")) {
        (Some((key, value)), None) if nonempty_text(value) => Some(key),
        (None, Some((key, value)))
            if value.string_text().is_some_and(|value| {
                !value.contains("${{")
                    && (value.starts_with("./")
                        || value.starts_with("docker://")
                        || value.contains('@'))
            }) =>
        {
            Some(key)
        }
        _ => None,
    }
}

fn is_disabled(scope: &Node) -> bool {
    let Some(condition) = scope
        .field("if")
        .and_then(|(_, condition)| condition.text())
    else {
        return false;
    };
    let condition = condition.trim();
    let expression = condition
        .strip_prefix("${{")
        .and_then(|value| value.strip_suffix("}}"));
    let value = expression.unwrap_or(condition).trim();
    value.eq_ignore_ascii_case("false")
        || matches!(value, "0" | "-0")
        || expression.is_some() && (value.eq_ignore_ascii_case("null") || value == "''")
}

fn line(node: &Node) -> LocationRange {
    LocationRange {
        start_line: node.line,
        end_line: Some(node.line),
        ..LocationRange::default()
    }
}

#[cfg(test)]
mod tests {
    use autoreview_schema::ArtifactChecksConfig;

    use super::RULE;
    use crate::analyzers::workflow_security::run_workflow_security;

    #[test]
    fn workflow_legacy_commands_use_the_most_specific_proven_env_value() {
        let root = tempfile::tempdir().unwrap();
        let path = ".github/workflows/legacy.yaml";
        std::fs::create_dir_all(root.path().join(".github/workflows")).unwrap();
        let source = r#"
on: [push]
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true # workflow
jobs:
  example:
    runs-on: ubuntu-latest
    steps:
      - run: echo first # first
      - run: echo suppressed
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: false
      - if: ${{ false }}
        run: echo unreachable
      - if: 0
        run: echo unreachable zero
      - if: ${{ null }}
        run: echo unreachable null
      - run: echo second # second
  overridden:
    runs-on: [self-hosted, linux]
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: "FALSE"
    steps:
      - run: echo suppressed
      - run: echo third # third
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: ' TRUE ' # step
      - run: echo unresolved
        env:
          actions_allow_unsecure_commands: 'false'
  delegate:
    uses: ./.github/workflows/shared.yml
"#;
        std::fs::write(root.path().join(path), source).unwrap();
        let findings = run_workflow_security(
            root.path(),
            &[path.into()],
            &ArtifactChecksConfig::default(),
        );
        let expected_line = |marker| {
            source
                .lines()
                .position(|line| line.ends_with(marker))
                .unwrap() as u32
                + 1
        };
        let expected = [
            (
                expected_line("# workflow"),
                vec![expected_line("# first"), expected_line("# second")],
            ),
            (expected_line("# step"), vec![expected_line("# third")]),
        ];
        let actual: Vec<_> = findings
            .iter()
            .map(|finding| {
                assert_eq!(finding.source.rule_id.as_deref(), Some(RULE.id));
                let related = finding.related_locations.as_deref().unwrap();
                (
                    finding.location.range.start_line,
                    related
                        .iter()
                        .map(|step| step.range.start_line)
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        assert_eq!(actual, expected);
    }
}
