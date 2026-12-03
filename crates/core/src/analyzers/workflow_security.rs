use std::path::Path;

use autoreview_schema::{AgentFinding, ArtifactChecksConfig, Location, LocationRange, Side};

use super::artifact_policy::Rule;
use super::workflow_policy::review_workflows;

mod declarations;
mod downloads;
mod expression;
mod head_checkout;
mod inputs;
mod unsecure_commands;

use super::marked_yaml::{document, Node};
pub use declarations::run_github_ci_declarations;
pub(super) use declarations::{DEPENDABOT_COOLDOWN, INHERITED_SECRETS, PUSH_BRANCHES, ROOT_SECRET_ENV};
pub(super) use downloads::RULE as DOWNLOAD_EXECUTION;
pub(super) use head_checkout::{PR_TARGET, WORKFLOW_RUN};
use inputs::Sources;
pub(super) use unsecure_commands::RULE as INSECURE_COMMANDS;

pub(super) const SCRIPT_INPUT: Rule = Rule {
    id: "github-actions-script-input",
    category: "security",
    subcategory: "build.script-injection",
    tool: "autoreview-workflow-policy",
    title: "GitHub event text is substituted directly into a workflow script",
    reference: "https://docs.github.com/en/actions/concepts/security/script-injections",
    enabled_by: "artifactChecks.githubActionsScriptInputs",
};

pub(super) const WRITE_ALL: Rule = Rule {
    id: "github-actions-write-all",
    category: "security",
    subcategory: "build.least-privilege",
    tool: "autoreview-workflow-policy",
    title: "GitHub Actions job requests write-all token permissions",
    reference: "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions",
    enabled_by: "artifactChecks.githubActionsLeastPrivilege",
};

fn script_step(step: &Node) -> Option<(&Node, &Node, Option<&Node>)> {
    if let Some((key, run)) = step.field("run") {
        return Some((key, run, None));
    }
    let (uses, action) = step.field("uses")?;
    let (owner, revision) = action.text()?.rsplit_once('@')?;
    if !owner.eq_ignore_ascii_case("actions/github-script") || revision.is_empty() {
        return None;
    }
    let (_, inputs) = step.field("with")?;
    let (key, script) = inputs.field("script")?;
    Some((key, script, Some(uses)))
}

struct WorkflowSource<'a> {
    path: &'a str,
    lines: Vec<&'a str>,
}

impl WorkflowSource<'_> {
    fn finding(&self, rule: &Rule, key: &Node, end: u32, message: String) -> AgentFinding {
        let range = LocationRange {
            start_line: key.line,
            end_line: Some(end),
            ..Default::default()
        };
        let snippet = self
            .lines
            .get(key.line.saturating_sub(1) as usize)
            .copied()
            .unwrap_or_default();
        rule.finding(self.path, range, snippet, message)
    }

    fn script_findings(&self, workflow: &Node, jobs: &Node) -> Vec<AgentFinding> {
        let mut findings = Vec::new();
        let workflow_sources = Sources::workflow(workflow);
        for (name, job) in jobs.fields() {
            let Some(name) = name.text() else { continue };
            let Some((_, steps)) = job.field("steps") else {
                continue;
            };
            let job_sources = workflow_sources.with_environment(job);
            for step in steps.sequence() {
                let Some((key, script, action)) = script_step(step) else {
                    continue;
                };
                let sources = job_sources.with_environment(step);
                let Some(input) = script.text().and_then(|text| sources.in_script(text)) else {
                    continue;
                };
                let mut finding = self.finding(
                    &SCRIPT_INPUT, key, script.end_line,
                    format!("Job {name} substitutes {} before the script runs. Pass the value through an environment variable and read it as data in the script.", input.field),
                );
                let evidence = input
                    .declarations
                    .into_iter()
                    .map(|(start, end)| (start, end, "Environment value carries untrusted text"))
                    .chain(
                        action
                            .map(|uses| (uses.line, uses.line, "Selects the github-script action")),
                    );
                let locations: Vec<_> = evidence
                    .map(|(start, end, snippet)| Location {
                        path: self.path.into(),
                        range: LocationRange {
                            start_line: start,
                            end_line: Some(end),
                            ..Default::default()
                        },
                        snippet: snippet.into(),
                        side: Side::New,
                    })
                    .collect();
                finding.related_locations = (!locations.is_empty()).then_some(locations);
                findings.push(finding);
            }
        }
        findings
    }

    fn permission_findings(&self, workflow: &Node, jobs: &Node) -> Vec<AgentFinding> {
        let mut findings = Vec::new();
        let mut inheriting = Vec::new();
        for (job_key, job) in jobs
            .fields()
            .iter()
            .filter(|(_, job)| !job.fields().is_empty())
        {
            let Some(name) = job_key.text() else { continue };
            match job.field("permissions") {
                Some((key, value)) if value.text() == Some("write-all") => {
                    findings.push(self.finding(&WRITE_ALL, key, value.line,
                        format!("Job {name} requests write access to every available token scope. Declare the permissions required by this job.")));
                }
                None if !job
                    .fields()
                    .iter()
                    .any(|(key, _)| key.text() == Some("permissions")) =>
                {
                    inheriting.push(Location {
                        path: self.path.into(),
                        range: LocationRange {
                            start_line: job_key.line,
                            ..Default::default()
                        },
                        snippet: name.into(),
                        side: Side::New,
                    });
                }
                _ => {}
            }
        }
        if let Some((key, value)) = workflow
            .field("permissions")
            .filter(|(_, value)| !inheriting.is_empty() && value.text() == Some("write-all"))
        {
            let mut inherited = self.finding(&WRITE_ALL, key, value.line,
                "Jobs without a permissions override inherit write access to every available token scope. Declare the permissions required by those jobs.".into());
            inherited.related_locations = Some(inheriting);
            findings.push(inherited);
        }
        findings
    }
}

fn check_workflow(path: &str, source: &str, checks: &ArtifactChecksConfig) -> Vec<AgentFinding> {
    let inspect_legacy = source.contains(unsecure_commands::FLAG);
    let inspect_downloads = source.contains("curl") || source.contains("wget");
    let inspect_checkout =
        source.contains("pull_request_target") || source.contains("workflow_run");
    if !inspect_legacy
        && !inspect_downloads
        && !inspect_checkout
        && !checks.github_actions_script_inputs
        && !checks.github_actions_least_privilege
    {
        return Vec::new();
    }
    let Some(workflow) = document(source) else {
        return Vec::new();
    };
    let Some((_, jobs)) = workflow.field("jobs") else {
        return Vec::new();
    };
    let source = WorkflowSource {
        path,
        lines: source.lines().collect(),
    };
    let mut findings = Vec::new();
    if inspect_legacy {
        findings.extend(unsecure_commands::findings(path, &workflow, jobs));
    }
    if inspect_downloads {
        findings.extend(downloads::findings(&source, &workflow, jobs));
    }
    if inspect_checkout {
        findings.extend(head_checkout::findings(&source, &workflow, jobs));
    }
    if checks.github_actions_script_inputs {
        findings.extend(source.script_findings(&workflow, jobs));
    }
    if checks.github_actions_least_privilege {
        findings.extend(source.permission_findings(&workflow, jobs));
    }
    findings
}

pub fn run_workflow_security(
    root: &Path,
    files: &[String],
    checks: &ArtifactChecksConfig,
) -> Vec<AgentFinding> {
    review_workflows(root, files, |path, source| {
        check_workflow(path, source, checks)
    })
}

#[cfg(test)]
mod tests {
    use super::{check_workflow, ArtifactChecksConfig, SCRIPT_INPUT};

    #[test]
    fn checks_shell_and_github_script_with_scoped_input_evidence() {
        let workflow = r#"
on:
  workflow_dispatch:
    inputs:
      gate: {type: boolean}
      limit: {type: number}
      text: {type: string}
env:
  TITLE: ${{ github.event.issue.title }}
jobs:
  review:
    steps:
      - run: echo "${{ env.title }}" # finding
      - uses: actions/github-script@v7
        with:
          # Comments before the script are outside its key range.
          script: console.log("${{ format('{0}', inputs.text) }}") # finding
      - run: echo "$TITLE"
      - run: echo "${{ inputs.gate }} ${{ github.event.inputs.limit }}"
      - run: echo "${{ github.sha }} ${{ github.event.issue.number }}"
      - run: echo "${{ env.title }}"
        env:
          TITLE: fixed
      - uses: vendor/github-script@v7
        with:
          script: console.log("${{ github.event.issue.title }}")
  alternate:
    env:
      TITLE: ${{ github.event.review.body }}
    steps:
      - run: echo "${{ env.TITLE || 'default' }}" # finding
"#;
        let path = ".github/workflows/review.yml";
        let checks = ArtifactChecksConfig {
            github_actions_script_inputs: true,
            ..ArtifactChecksConfig::default()
        };
        let findings = check_workflow(path, workflow, &checks);
        let actual: Vec<_> = findings
            .iter()
            .map(|finding| {
                assert_eq!(finding.source.rule_id.as_deref(), Some(SCRIPT_INPUT.id));
                finding.location.range.start_line
            })
            .collect();
        let expected: Vec<_> = workflow
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("# finding"))
            .map(|(index, _)| index as u32 + 1)
            .collect();
        assert_eq!(actual, expected, "{findings:#?}");
        for (finding, marker) in findings.iter().zip([
            "  TITLE: ${{ github.event.issue.title }}",
            "      - uses: actions/github-script@v7",
            "      TITLE: ${{ github.event.review.body }}",
        ]) {
            let line = workflow.lines().position(|line| line == marker).unwrap() as u32 + 1;
            assert!(finding
                .related_locations
                .iter()
                .flatten()
                .any(|related| related.path == path && related.range.start_line == line));
        }
    }
}
