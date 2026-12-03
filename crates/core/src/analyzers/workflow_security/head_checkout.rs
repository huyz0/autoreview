use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::{Node, Rule, WorkflowSource};

pub(in crate::analyzers) const PR_TARGET: Rule = Rule {
    id: "github-actions-pull-request-target-checkout",
    category: "security",
    subcategory: "build.script-injection",
    tool: "autoreview-workflow-policy",
    title: "pull_request_target checkout can select fork pull request code",
    reference:
        "https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target",
    enabled_by: "GitHub Actions workflows with pull_request_target",
};

pub(in crate::analyzers) const WORKFLOW_RUN: Rule = Rule {
    id: "github-actions-workflow-run-pr-checkout",
    title: "workflow_run checkout can select code from a fork pull request run",
    reference: "https://docs.github.com/en/actions/reference/security/secure-use",
    enabled_by: "GitHub Actions workflows with workflow_run",
    ..PR_TARGET
};

#[derive(Clone, Copy)]
enum Event {
    PullRequestTarget,
    WorkflowRun,
}

impl Event {
    fn name(self) -> &'static str {
        match self {
            Self::PullRequestTarget => "pull_request_target",
            Self::WorkflowRun => "workflow_run",
        }
    }

    fn rule(self) -> &'static Rule {
        match self {
            Self::PullRequestTarget => &PR_TARGET,
            Self::WorkflowRun => &WORKFLOW_RUN,
        }
    }
}

pub(super) fn findings(
    source: &WorkflowSource<'_>,
    workflow: &Node,
    jobs: &Node,
) -> Vec<AgentFinding> {
    let Some((event_key, triggers)) = workflow.field("on") else {
        return Vec::new();
    };
    if !workflow.has_unique_direct_fields() || !jobs.has_unique_direct_fields() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for event in [Event::PullRequestTarget, Event::WorkflowRun] {
        if !has_trigger(triggers, event.name()) {
            continue;
        }
        for (_, job) in jobs
            .fields()
            .iter()
            .filter(|(_, job)| job.has_unique_direct_fields())
        {
            let Some((_, steps)) = job.field("steps") else {
                continue;
            };
            for step in steps
                .sequence()
                .iter()
                .filter(|step| step.has_unique_direct_fields())
            {
                let Some((uses, input)) = checkout(event, job, step) else {
                    continue;
                };
                let mut finding = source.finding(
                    event.rule(), uses, input.end_line,
                    "Keep the privileged workflow on trusted code. Use a separate pull_request workflow with restricted permissions for jobs that need to build or run pull request code.".into(),
                );
                finding.location.snippet = "Checkout selects the event's code".into();
                let mut evidence = vec![Location {
                    path: source.path.into(),
                    range: LocationRange {
                        start_line: event_key.line,
                        end_line: Some(triggers.end_line),
                        ..Default::default()
                    },
                    snippet: "Workflow trigger".into(),
                    side: Side::New,
                }];
                for scope in [job, step] {
                    if let Some((key, value)) = scope.field("if") {
                        evidence.push(Location {
                            path: source.path.into(),
                            range: LocationRange {
                                start_line: key.line,
                                end_line: Some(value.end_line),
                                ..Default::default()
                            },
                            snippet: "Condition that selects this checkout".into(),
                            side: Side::New,
                        });
                    }
                }
                finding.related_locations = Some(evidence);
                findings.push(finding);
            }
        }
    }
    findings
}

fn has_trigger(value: &Node, event: &str) -> bool {
    if value.has_unique_direct_fields() {
        return value.field(event).is_some_and(|(_, configuration)| {
            (!configuration.is_mapping() || configuration.has_unique_direct_fields())
                && !configuration
                    .field("types")
                    .is_some_and(|(_, types)| types.is_sequence() && types.sequence().is_empty())
        });
    }
    value.string_text() == Some(event)
        || value
            .sequence()
            .iter()
            .any(|part| part.string_text() == Some(event))
}

fn checkout<'a>(event: Event, job: &Node, step: &'a Node) -> Option<(&'a Node, &'a Node)> {
    if step.field("run").is_some() {
        return None;
    }
    let job_condition = condition(job, event)?;
    let step_condition = condition(step, event)?;
    if matches!(event, Event::WorkflowRun) && !(job_condition || step_condition) {
        return None;
    }
    let (uses, action) = step.field("uses")?;
    let (owner, version) = action.string_text()?.split_once('@')?;
    if !owner.eq_ignore_ascii_case("actions/checkout") {
        return None;
    }
    let (_, inputs) = step.field("with")?;
    if !inputs.has_unique_direct_fields() {
        return None;
    }
    let allow_unsafe = inputs
        .field("allow-unsafe-pr-checkout")
        .and_then(|(_, option)| option.text())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"));
    if !checkout_can_fetch_fork(version, allow_unsafe) {
        return None;
    }

    let (_, reference) = inputs.field("ref")?;
    let ref_input = reference.string_text()?.trim();
    let reference_text = if let Some(template) = ref_input.strip_prefix("refs/pull/") {
        if let Some((expression, suffix)) = template.rsplit_once('/') {
            format!("refs/pull/{}/{suffix}", compact(expression))
        } else {
            return None;
        }
    } else if ref_input.starts_with("${{") && ref_input.ends_with("}}") {
        compact(ref_input)
    } else {
        return None;
    };
    let head_repo = match inputs.field("repository") {
        Some((_, repo)) => Some(compact(repo.string_text()?)),
        None => None,
    };
    let expected_repo = match event {
        Event::PullRequestTarget => "${{github.event.pull_request.head.repo.full_name}}",
        Event::WorkflowRun => "${{github.event.workflow_run.head_repository.full_name}}",
    };
    if head_repo
        .as_deref()
        .is_some_and(|value| value != expected_repo && value != "${{github.repository}}")
    {
        return None;
    }
    let uses_head = match event {
        Event::PullRequestTarget => {
            matches!(
                reference_text.as_str(),
                "${{github.event.pull_request.head.sha}}"
                    | "${{github.event.pull_request.head.sha||github.ref}}"
                    | "refs/pull/${{github.event.pull_request.number}}/head"
                    | "refs/pull/${{github.event.pull_request.number}}/merge"
            ) || (head_repo.as_deref() == Some(expected_repo)
                && matches!(
                    reference_text.as_str(),
                    "${{github.head_ref}}" | "${{github.event.pull_request.head.ref}}"
                ))
        }
        Event::WorkflowRun => reference_text == "${{github.event.workflow_run.head_sha}}",
    };
    uses_head.then_some((uses, inputs))
}

fn condition(scope: &Node, event: Event) -> Option<bool> {
    let Some((_, value)) = scope.field("if") else {
        return Some(false);
    };
    if value.text() == Some("true") {
        return Some(false);
    }
    let value = compact(value.string_text()?);
    let value = value
        .strip_prefix("${{")
        .and_then(|value| value.strip_suffix("}}"))
        .unwrap_or(&value);
    match event {
        Event::PullRequestTarget => matches!(
            value,
            "github.event_name=='pull_request_target'"
                | "contains(github.event_name,'pull_request')"
        )
        .then_some(true),
        Event::WorkflowRun => match value {
            "github.event.workflow_run.event=='pull_request'" => Some(true),
            "github.event.workflow_run.conclusion=='success'" => Some(false),
            _ => None,
        },
    }
}

fn checkout_can_fetch_fork(version: &str, allow_unsafe: bool) -> bool {
    let Some(version) = version.strip_prefix('v') else {
        return false;
    };
    let mut numbers = version.split('.');
    let Some(major) = numbers.next().and_then(|part| part.parse::<u32>().ok()) else {
        return false;
    };
    (1..=7).contains(&major)
        && !version.starts_with('0')
        && numbers.clone().count() <= 2
        && numbers.all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        && (major < 7 || allow_unsafe)
}

fn compact(value: &str) -> String {
    let mut quote = None;
    value
        .chars()
        .filter(|&character| {
            if quote == Some(character) {
                quote = None;
            } else if quote.is_none() && matches!(character, '\'' | '"') {
                quote = Some(character);
            }
            quote.is_some() || !character.is_ascii_whitespace()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::workflow_security::check_workflow;
    use autoreview_schema::ArtifactChecksConfig;

    #[test]
    fn distinguishes_event_head_selection_and_known_checkout_protection() {
        let workflow = r#"on: [pull_request_target, workflow_run]
jobs:
  pull_request:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 # finding
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/checkout@v7 # finding
        with:
          allow-unsafe-pr-checkout: true
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/checkout@v7
        with:
          allow-unsafe-pr-checkout: "yes"
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.ref }}
      - uses: actions/checkout@v4 # finding
        with:
          repository: ${{ github.event.pull_request.head.repo.full_name }}
          ref: ${{ github.event.pull_request.head.ref }}
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          ref: ${{ github.event.pull_request.head.sha }}
  pull_request_run:
    if: ${{ github.event.workflow_run.event == 'pull_request' }}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6 # finding
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
      - uses: actions/checkout@v6
        with:
          ref: ${{ github.event.workflow_run.head.sha }}
  push_run:
    if: ${{ github.event.workflow_run.event == 'push' }}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
  unknown:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
"#;
        let findings = check_workflow(
            ".github/workflows/sample.yml",
            workflow,
            &ArtifactChecksConfig::default(),
        );
        let actual: Vec<_> = findings.iter().filter(|finding| {
            matches!(finding.source.rule_id.as_deref(), Some(id) if [PR_TARGET.id, WORKFLOW_RUN.id].contains(&id))
        }).map(|finding| finding.location.range.start_line).collect();
        let expected: Vec<_> = workflow
            .lines()
            .enumerate()
            .filter_map(|(line, text)| text.ends_with("# finding").then_some(line as u32 + 1))
            .collect();
        assert_eq!(actual, expected);

        let disabled = workflow.replace(
            "on: [pull_request_target, workflow_run]",
            "on: {pull_request_target: {types: []}}",
        );
        assert!(check_workflow(
            ".github/workflows/sample.yml",
            &disabled,
            &ArtifactChecksConfig::default(),
        )
        .is_empty());
    }
}
