use std::collections::BTreeMap;
use std::path::Path;

use autoreview_schema::{AgentFinding, LocationRange};
use serde_yaml::Value;

use super::artifact_policy::{read_snapshot_file, Rule};
use super::marked_yaml::document;

pub(super) const RULE: Rule = Rule {
    id: "github-actions-mutable-reference",
    category: "security",
    subcategory: "build.dependency-integrity",
    tool: "autoreview-workflow-policy",
    title: "GitHub Actions dependency uses a mutable reference",
    reference:
        "https://docs.github.com/en/actions/reference/security/secure-use#using-third-party-actions",
    enabled_by: "artifactChecks.immutableGithubActionRefs",
};

pub(super) const DOCKER_IMAGE: Rule = Rule {
    id: "github-actions-docker-image-mutable-reference",
    title: "GitHub Actions step selects a Docker image without a digest",
    reference: "https://docs.docker.com/reference/cli/docker/image/pull/#pull-an-image-by-digest-immutable-identifier",
    ..RULE
};

pub fn run_workflow_policy(root: &Path, files: &[String]) -> Vec<AgentFinding> {
    review_workflows(root, files, check_workflow)
}

pub(super) fn review_workflows(
    root: &Path,
    files: &[String],
    analyze: impl Fn(&str, &str) -> Vec<AgentFinding>,
) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    files
        .iter()
        .filter(|path| workflow_path(Path::new(path)))
        .flat_map(|path| {
            let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
                return Vec::new();
            };
            let mut findings = analyze(path, &source);
            findings.sort_by_key(|finding| finding.location.range.start_line);
            findings
        })
        .collect()
}

fn workflow_path(path: &Path) -> bool {
    path.parent() == Some(Path::new(".github/workflows"))
        && matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("yml" | "yaml")
        )
}

fn check_workflow(path: &str, source: &str) -> Vec<AgentFinding> {
    let Ok(workflow) = serde_yaml::from_str::<Value>(source) else {
        return Vec::new();
    };
    let Some(jobs) = workflow.get("jobs").and_then(Value::as_mapping) else {
        return Vec::new();
    };
    let mut counts = BTreeMap::new();
    for job in jobs.values() {
        for reference in job_references(job).filter(|reference| mutable_github_ref(reference)) {
            *counts.entry(reference).or_insert(0usize) += 1;
        }
    }
    let mut sites = BTreeMap::<_, Vec<_>>::new();
    for (line, content) in source.lines().enumerate() {
        let Some(reference) = uses_on_line(content) else {
            continue;
        };
        if counts.contains_key(reference.as_str()) {
            sites.entry(reference).or_default().push((line, content));
        }
    }
    let mut findings = docker_image_findings(path, source);
    for (reference, locations) in sites {
        // Match whole scalar values and count occurrences to avoid assigning
        // a parsed action to an unrelated key with the same spelling.
        if counts.get(reference.as_str()) != Some(&locations.len()) {
            continue;
        }
        findings.extend(
            locations
                .into_iter()
                .map(|(line, source)| finding(path, &reference, line, source)),
        );
    }
    findings
}

fn job_references(job: &Value) -> impl Iterator<Item = &str> {
    let reusable_job = job.get("uses").and_then(Value::as_str);
    let steps = job
        .get("steps")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten();
    reusable_job
        .into_iter()
        .chain(steps.filter_map(|step| step.get("uses").and_then(Value::as_str)))
}

fn docker_image_findings(path: &str, source: &str) -> Vec<AgentFinding> {
    if !source.contains("docker://") {
        return Vec::new();
    }
    let Some(workflow) = document(source).filter(|node| node.has_unique_direct_fields()) else {
        return Vec::new();
    };
    let Some((_, jobs)) = workflow
        .field("jobs")
        .filter(|(_, node)| node.has_unique_direct_fields())
    else {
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
        for step in steps
            .sequence()
            .iter()
            .filter(|step| step.has_unique_direct_fields())
        {
            let Some((key, image)) = step.field("uses") else {
                continue;
            };
            if step.field("run").is_some() || !image.string_text().is_some_and(mutable_docker_ref) {
                continue;
            }
            findings.push(DOCKER_IMAGE.finding(
                path,
                LocationRange { start_line: key.line, end_line: Some(image.end_line), ..Default::default() },
                "Workflow uses a Docker image tag or an implicit tag",
                "Pin the Docker image to the digest of the intended release. Update that digest when you review a new image.".into(),
            ));
        }
    }
    findings
}

fn mutable_docker_ref(value: &str) -> bool {
    let Some(image) = value.strip_prefix("docker://") else {
        return false;
    };
    // A digest-shaped selector belongs to digest validation, even when it is malformed.
    if image.contains('@') {
        return false;
    }
    let image = match image.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => {
            let mut bytes = tag.bytes();
            if tag.len() > 128
                || !bytes
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || !bytes
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            {
                return false;
            }
            name
        }
        _ => image,
    };
    let mut components = image.split('/');
    let Some(first) = components.next() else {
        return false;
    };
    if let Some((host, port)) = first.split_once(':') {
        return port.parse::<u16>().is_ok_and(|port| port > 0)
            && host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            && components.clone().next().is_some()
            && components.all(docker_path_component);
    }
    docker_path_component(first) && components.all(docker_path_component)
}

fn docker_path_component(value: &str) -> bool {
    let name = |character: char| character.is_ascii_lowercase() || character.is_ascii_digit();
    let mut rest = value.trim_start_matches(name);
    if rest.len() == value.len() {
        return false;
    }
    while !rest.is_empty() {
        let after_separator = if rest.starts_with('-') {
            rest.trim_start_matches('-')
        } else {
            let Some(next) = rest
                .strip_prefix("__")
                .or_else(|| rest.strip_prefix(['_', '.']))
            else {
                return false;
            };
            next
        };
        rest = after_separator.trim_start_matches(name);
        if rest.len() == after_separator.len() {
            return false;
        }
    }
    true
}

fn mutable_github_ref(value: &str) -> bool {
    let Some((repository, reference)) = value.rsplit_once('@') else {
        return false;
    };
    let mut parts = repository.split('/');
    let valid_segment = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else {
        return false;
    };
    owner != "."
        && owner != ".."
        && valid_segment(owner)
        && valid_segment(repo)
        && !reference.is_empty()
        && !(reference.len() == 40 && reference.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn uses_on_line(line: &str) -> Option<String> {
    let line = line.trim_start();
    let key = line.strip_prefix("- ").unwrap_or(line).trim_start();
    let scalar = key.strip_prefix("uses:")?;
    serde_yaml::from_str::<String>(scalar).ok()
}

fn finding(path: &str, reference: &str, line: usize, source: &str) -> AgentFinding {
    RULE.finding(
        path,
        LocationRange {
            start_line: line as u32 + 1,
            ..Default::default()
        },
        source,
        format!("Pin {reference} to the full commit SHA for the intended revision."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_workflow_steps_that_pull_a_docker_image_without_a_digest() {
        let digest = "a".repeat(64);
        let source = format!(
            r#"jobs:
  docker:
    steps:
      - uses: docker://alpine # finding
      - uses: "docker://registry.example:5000/team/image:stable" # finding
      - {{uses: docker://alpine:3.22}} # finding
      - uses: docker://alpine:3.22@sha256:{digest}
      - uses: docker://alpine@sha256:abc
      - uses: docker:///alpine
      - uses: docker://https://example.invalid/alpine
      - uses: docker://alpine?version=3.22
      - uses: ./.github/actions/local
      - run: |
          printf 'uses: docker://alpine'
  reusable:
    uses: docker://alpine
"#
        );
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| text.ends_with("# finding").then_some(line as u32 + 1))
            .collect();
        let findings = check_workflow(".github/workflows/sample.yml", &source);
        assert!(findings
            .iter()
            .all(|finding| finding.source.rule_id.as_deref() == Some(DOCKER_IMAGE.id)));
        let actual: Vec<_> = findings
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(actual, expected);
    }
}
