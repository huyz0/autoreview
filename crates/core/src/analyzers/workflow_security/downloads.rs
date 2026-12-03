use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::{Node, Rule, WorkflowSource};
use crate::analyzers::bash;

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "github-actions-download-output-executed",
    category: "security",
    subcategory: "build.script-injection",
    tool: "autoreview-workflow-policy",
    title: "GitHub Actions run step executes downloaded content directly",
    reference: "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepsshell",
    enabled_by: "GitHub Actions workflow shell steps",
};

pub(super) fn findings(
    source: &WorkflowSource<'_>,
    workflow: &Node,
    jobs: &Node,
) -> Vec<AgentFinding> {
    if !workflow.has_unique_direct_fields() || !jobs.has_unique_direct_fields() {
        return Vec::new();
    }
    let Some(workflow_shell) = default_shell(workflow) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for (_, job) in jobs
        .fields()
        .iter()
        .filter(|(_, job)| job.has_unique_direct_fields())
    {
        let Some((_, steps)) = job.field("steps") else {
            continue;
        };
        let Some(job_shell) = default_shell(job) else {
            continue;
        };
        for step in steps
            .sequence()
            .iter()
            .filter(|step| step.has_unique_direct_fields())
        {
            let Some((key, run)) = step.field("run") else {
                continue;
            };
            if step.field("uses").is_some() {
                continue;
            }
            let Some((shell, bash_shell)) = step_shell(step, job, job_shell.or(workflow_shell))
            else {
                continue;
            };
            if !run
                .string_text()
                .is_some_and(|script| bash::executes_download(script, bash_shell))
            {
                continue;
            }
            let mut finding = source.finding(
                &RULE,
                key,
                run.end_line,
                "Download the artifact in a separate step, verify its pinned checksum or signature, and execute the verified local file.".into(),
            );
            finding.location.snippet =
                "Run step passes downloaded content directly to a shell".into();
            finding.related_locations = Some(vec![Location {
                path: source.path.into(),
                range: LocationRange {
                    start_line: shell.line,
                    end_line: Some(shell.end_line),
                    ..Default::default()
                },
                snippet: "Selects the run step shell".into(),
                side: Side::New,
            }]);
            findings.push(finding);
        }
    }
    findings
}

fn default_shell(scope: &Node) -> Option<Option<&Node>> {
    let Some((_, defaults)) = scope.field("defaults") else {
        return Some(None);
    };
    if !defaults.has_unique_direct_fields() {
        return None;
    }
    let Some((_, run)) = defaults.field("run") else {
        return Some(None);
    };
    run.has_unique_direct_fields()
        .then(|| run.field("shell").map(|(_, value)| value))
}

fn step_shell<'a>(
    step: &'a Node,
    job: &'a Node,
    inherited: Option<&'a Node>,
) -> Option<(&'a Node, bool)> {
    let windows = job.field("runs-on").is_some_and(|(_, runner)| {
        let labels = runner.field("labels").map_or(runner, |(_, labels)| labels);
        labels.string_text().is_some_and(windows_label)
            || labels
                .sequence()
                .iter()
                .any(|label| label.string_text().is_some_and(windows_label))
    });
    if let Some(shell) = step.field("shell").map(|(_, value)| value).or(inherited) {
        return match shell.string_text() {
            Some("bash") => Some((shell, true)),
            Some("sh") if !windows => Some((shell, false)),
            _ => None,
        };
    }
    if let Some((_, container)) = job.field("container") {
        if windows {
            return None;
        }
        let image = if container.has_unique_direct_fields() {
            container.field("image")?.1.string_text()?
        } else {
            container.string_text()?
        };
        return (!image.trim().is_empty() && !image.contains("${{")).then_some((container, false));
    }
    let (_, runner) = job.field("runs-on")?;
    hosted_unix(runner.string_text()?).then_some((runner, true))
}

fn hosted_unix(label: &str) -> bool {
    let Some(release) = label
        .strip_prefix("ubuntu-")
        .or_else(|| label.strip_prefix("macos-"))
    else {
        return false;
    };
    release == "latest"
        || (!release.is_empty()
            && release
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())))
}

fn windows_label(label: &str) -> bool {
    label.eq_ignore_ascii_case("windows") || label.starts_with("windows-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::workflow_security::check_workflow;
    use autoreview_schema::ArtifactChecksConfig;

    #[test]
    fn checks_only_run_steps_with_a_supported_shell() {
        let workflow = r#"jobs:
  linux:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://example.invalid/artifact | bash # finding
      - run: curl https://example.invalid/artifact | tee artifact
      - shell: python
        run: "curl https://example.invalid/artifact | bash"
      - uses: actions/github-script@v7
        with:
          script: "curl https://example.invalid/artifact | bash"
  windows:
    runs-on: windows-latest
    steps:
      - run: curl https://example.invalid/artifact | bash
      - shell: bash
        run: curl https://example.invalid/artifact | bash # finding
      - shell: sh
        run: curl https://example.invalid/artifact | bash
  container:
    runs-on: ubuntu-latest
    container:
      image: alpine:3
    steps:
      - run: wget -qO- https://example.invalid/artifact | sh # finding
      - run: bash <(curl https://example.invalid/artifact)
  overridden:
    runs-on: ubuntu-latest
    defaults:
      run:
        shell: pwsh
    steps:
      - run: curl https://example.invalid/artifact | bash
  unknown:
    runs-on: ${{ matrix.runner }}
    steps:
      - run: curl https://example.invalid/artifact | bash
"#;
        let findings = check_workflow(
            ".github/workflows/sample.yml",
            workflow,
            &ArtifactChecksConfig::default(),
        );
        let actual: Vec<_> = findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .map(|finding| finding.location.range.start_line)
            .collect();
        let expected: Vec<_> = workflow
            .lines()
            .enumerate()
            .filter_map(|(line, text)| text.ends_with("# finding").then_some(line as u32 + 1))
            .collect();
        assert_eq!(actual, expected);
        assert!(findings.iter().all(|finding| finding
            .related_locations
            .as_ref()
            .is_some_and(|locations| locations.len() == 1)));
    }
}
