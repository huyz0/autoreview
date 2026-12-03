use std::{collections::BTreeSet, path::Path};

use anyhow::Result;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Side};

use super::artifact_policy::{read_snapshot_file, Rule};
use super::container_paths::is_docker_unix_socket;
use super::marked_yaml::{document, Aliases, Node, Resolved, Unresolved};

const TOOL: &str = "autoreview-docker-compose";
const REFERENCE: &str = "https://docs.docker.com/reference/compose-file/container-spec/";

pub(super) const HOST_DOCKER_SOCKET: Rule = Rule {
    id: "docker-compose-host-docker-socket",
    category: "security",
    subcategory: "containers.least-privilege",
    tool: TOOL,
    title: "Compose service can access the host Docker API socket",
    reference: REFERENCE,
    enabled_by: "Docker Compose file",
};

pub(super) const PRIVILEGED_SERVICE: Rule = Rule {
    id: "docker-compose-privileged-service",
    title: "Compose service enables privileged mode",
    ..HOST_DOCKER_SOCKET
};

pub(super) const SECCOMP_UNCONFINED: Rule = Rule {
    id: "docker-compose-seccomp-unconfined",
    title: "Compose service disables seccomp confinement",
    reference: "https://docs.docker.com/engine/security/seccomp/",
    ..HOST_DOCKER_SOCKET
};

pub(super) const SELINUX_DISABLED: Rule = Rule {
    id: "docker-compose-selinux-disabled",
    title: "Compose service disables SELinux separation",
    reference: "https://docs.docker.com/reference/cli/docker/container/run/#security-opt",
    ..HOST_DOCKER_SOCKET
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    let mut files = paths
        .iter()
        .filter(|path| is_compose(Path::new(path)))
        .peekable();
    let mut review = Review::default();
    if files.peek().is_none() {
        return Ok(review);
    }
    let root = root.canonicalize()?;
    for path in files {
        if let Some(source) = read_snapshot_file(&root, Path::new(path)) {
            inspect(path, &source, &mut review);
        }
    }
    Ok(review)
}

fn is_compose(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("yml" | "yaml")
    ) && path
        .file_stem()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let (stem, variant) = name.split_once('.').unwrap_or((name, ""));
            matches!(stem, "compose" | "docker-compose") && (stem == name || !variant.is_empty())
        })
}

fn inspect(path: &str, source: &str, review: &mut Review) {
    let Some(root) = document(source) else {
        review.coverage.push(issue(
            path,
            None,
            "parse_failed",
            "Could not parse the YAML",
        ));
        return;
    };
    let aliases = Aliases::new(&root);
    let services = match aliases.field(Resolved::new(&root), "services") {
        Ok(None) => return,
        Ok(Some(value)) if value.node.is_mapping() => value,
        _ => {
            review.coverage.push(issue(
                path,
                None,
                "unresolved_configuration",
                "Could not resolve the services mapping",
            ));
            return;
        }
    };
    let mut names = BTreeSet::new();
    if services
        .node
        .fields()
        .iter()
        .any(|(key, _)| key.is_merge_key() || !key.text().is_some_and(|name| names.insert(name)))
    {
        review.coverage.push(issue(
            path,
            Some(services.node.line),
            "unresolved_configuration",
            "Could not enumerate the declared services",
        ));
        return;
    }

    for (key, node) in services.node.fields() {
        let service = Service {
            path,
            key,
            name: key.text().unwrap_or_default(),
            aliases: &aliases,
        };
        let value = services.child(node);
        for (field, result) in [
            ("privileged", service.check_boolean(value.clone(), "privileged", &PRIVILEGED_SERVICE,
                "Remove privileged mode and grant only the capabilities and devices the service requires.", &mut review.findings)),
            ("use_api_socket", service.check_boolean(value.clone(), "use_api_socket", &HOST_DOCKER_SOCKET,
                "Remove the Docker API socket from the service or isolate and restrict its Docker API access.", &mut review.findings)),
            ("volumes", service.check_volumes(value.clone(), &mut review.findings)),
            ("security_opt", service.check_options(value, &mut review.findings)),
        ] {
            if result.is_err() {
                review.coverage.push(issue(path, Some(key.line), "unresolved_configuration",
                    &format!("Could not resolve {field} for service {}", service.name)));
            }
        }
    }
}

fn issue(path: &str, line: Option<u32>, reason: &str, detail: &str) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.into()),
        line,
        rule: None,
        detail: format!("{detail} in Compose file {path}."),
    }
}

struct Service<'a> {
    path: &'a str,
    key: &'a Node,
    name: &'a str,
    aliases: &'a Aliases<'a>,
}

impl<'a> Service<'a> {
    fn finding(
        &self,
        rule: &Rule,
        value: Resolved<'a>,
        setting: &str,
        guidance: &str,
    ) -> AgentFinding {
        let range = line_range(value.node.line);
        let mut finding = rule.finding(
            self.path,
            range,
            &format!("{}: {setting}", self.name),
            format!("Service {} uses {setting}. {guidance}", self.name),
        );
        let mut lines = BTreeSet::from([value.node.line]);
        let related: Vec<_> = std::iter::once((self.key, "Service using this setting"))
            .chain(
                value
                    .evidence
                    .into_iter()
                    .map(|node| (node, "Setting declaration or YAML reference")),
            )
            .filter(|(node, _)| lines.insert(node.line))
            .map(|(node, label)| Location {
                path: self.path.into(),
                range: line_range(node.line),
                snippet: label.into(),
                side: Side::New,
            })
            .collect();
        finding.related_locations = (!related.is_empty()).then_some(related);
        finding
    }

    fn check_boolean(
        &self,
        service: Resolved<'a>,
        field: &str,
        rule: &Rule,
        guidance: &str,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        if let Some(value) = self.aliases.field(service, field)? {
            let text = value.node.text().ok_or(Unresolved)?;
            if text.eq_ignore_ascii_case("true") {
                findings.push(self.finding(rule, value, &format!("{field}: true"), guidance));
            }
        }
        Ok(())
    }

    fn list(&self, service: Resolved<'a>, field: &str) -> Result<Vec<Resolved<'a>>, Unresolved> {
        let Some(value) = self.aliases.field(service, field)? else {
            return Ok(Vec::new());
        };
        if !value.node.is_sequence() {
            return Err(Unresolved);
        }
        Ok(value
            .node
            .sequence()
            .iter()
            .map(|node| value.child(node))
            .collect())
    }

    fn check_volumes(
        &self,
        service: Resolved<'a>,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        let mut result = Ok(());
        for item in self.list(service, "volumes")? {
            match self.socket_mount(item) {
                Ok(Some(source)) => findings.push(self.finding(&HOST_DOCKER_SOCKET, source,
                    "a host Docker socket mount",
                    "Remove the socket mount or isolate and restrict the service's Docker API access.")),
                Ok(None) => {}
                Err(error) => result = Err(error),
            }
        }
        result
    }

    fn socket_mount(&self, item: Resolved<'a>) -> Result<Option<Resolved<'a>>, Unresolved> {
        let item = self.aliases.resolve(item)?;
        if let Some(text) = item.node.text() {
            let Some((source, destination)) = text.split_once(':') else {
                return Ok(None);
            };
            let target = destination.split(':').next().unwrap_or_default();
            return Ok((!target.is_empty()
                && (is_docker_unix_socket(source) || is_docker_pipe(source)))
            .then_some(item));
        }
        let Some(kind) = self.aliases.field(item.clone(), "type")? else {
            return Ok(None);
        };
        let Some(source) = self.aliases.field(item.clone(), "source")? else {
            return Ok(None);
        };
        let Some(source_text) = source.node.text() else {
            return Err(Unresolved);
        };
        let is_socket = match kind.node.text() {
            Some("bind") => is_docker_unix_socket(source_text),
            Some("npipe") => is_docker_pipe(source_text),
            _ => false,
        };
        if !is_socket {
            return Ok(None);
        }
        let Some(target) = self.aliases.field(item, "target")? else {
            return Ok(None);
        };
        let has_target = target.node.text().is_some_and(|text| !text.is_empty());
        let mut source = source;
        source.evidence.extend(kind.evidence);
        source.evidence.extend(target.evidence);
        Ok(has_target.then_some(source))
    }

    fn check_options(
        &self,
        service: Resolved<'a>,
        findings: &mut Vec<AgentFinding>,
    ) -> Result<(), Unresolved> {
        let mut result = Ok(());
        for item in self.list(service, "security_opt")? {
            let Ok(item) = self.aliases.resolve(item) else {
                result = Err(Unresolved);
                continue;
            };
            let Some(text) = item.node.text() else {
                result = Err(Unresolved);
                continue;
            };
            match text.split_once(['=', ':']) {
                Some(("seccomp", "unconfined")) => findings.push(self.finding(
                    &SECCOMP_UNCONFINED,
                    item,
                    "seccomp=unconfined",
                    "Keep the default seccomp profile or use a narrower custom profile.",
                )),
                Some(("label", "disable")) => findings.push(self.finding(
                    &SELINUX_DISABLED,
                    item,
                    "label=disable",
                    "Keep SELinux separation and configure the labels the service requires.",
                )),
                _ => {}
            }
        }
        result
    }
}

fn line_range(line: u32) -> LocationRange {
    LocationRange {
        start_line: line,
        end_line: Some(line),
        ..Default::default()
    }
}

fn is_docker_pipe(path: &str) -> bool {
    path.replace('\\', "/")
        .eq_ignore_ascii_case("//./pipe/docker_engine")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn review(source: &str) -> Review {
        let mut review = Review::default();
        inspect("services/compose.dev.yaml", source, &mut review);
        review
    }

    #[test]
    fn detects_compose_filenames() {
        for name in [
            "compose.yaml",
            "infra/docker-compose.yml",
            "compose.override.yml",
            "docker-compose.prod.yaml",
        ] {
            assert!(is_compose(Path::new(name)), "{name}");
        }
        for name in [
            "unrelated.yaml",
            "compose.toml",
            "compose-file.yml",
            "compose..yaml",
        ] {
            assert!(!is_compose(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn detects_host_mounts_and_preserves_clean_target_only_volumes() {
        let review = review(
            r"services:
  short:
    volumes:
      - /var//run/./docker.sock:/broker:ro
  rootless:
    volumes:
      - type: bind
        source: /run/user/1000/docker.sock
        target: /broker
        read_only: true
  windows:
    volumes:
      - type: npipe
        source: '\\.\pipe\docker_engine'
        target: '//./pipe/docker_engine'
  modern:
    use_api_socket: true
  clean:
    use_api_socket: false
    volumes:
      - /run/docker.sock
      - /tmp/broker:/run/docker.sock
      - type: volume
        source: broker
        target: /run/docker.sock
      - source: /run/docker.sock
        target: /broker
",
        );
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        assert_eq!(review.findings.len(), 4);
        let lines: Vec<_> = review
            .findings
            .iter()
            .map(|f| f.location.range.start_line)
            .collect();
        assert_eq!(lines, [4, 8, 14, 17]);
        assert!(review
            .findings
            .iter()
            .all(|f| f.source.rule_id.as_deref() == Some(HOST_DOCKER_SOCKET.id)));
    }

    #[test]
    fn honors_merge_precedence_and_keeps_alias_evidence() {
        let review = review(
            r"version: '3.9'
x-unsafe: &unsafe
  privileged: true
  security_opt: &options
    - seccomp:unconfined
    - label=disable
x-safe: &safe
  privileged: false
  security_opt:
    - seccomp=local.json
    - label:type:container_t
services:
  inherited:
    <<: [*unsafe, *safe]
    build: .
  aliased:
    privileged: false
    security_opt: *options
  protected:
    <<: [*safe, *unsafe]
  overridden:
    <<: *unsafe
    privileged: false
    security_opt: []
",
        );
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let expected = [
            (PRIVILEGED_SERVICE.id, 3, 14),
            (SECCOMP_UNCONFINED.id, 5, 14),
            (SELINUX_DISABLED.id, 6, 14),
            (SECCOMP_UNCONFINED.id, 5, 18),
            (SELINUX_DISABLED.id, 6, 18),
        ];
        assert_eq!(review.findings.len(), expected.len());
        for (finding, (id, declaration, reference)) in review.findings.iter().zip(expected) {
            assert_eq!(finding.source.rule_id.as_deref(), Some(id));
            assert_eq!(finding.location.range.start_line, declaration);
            assert!(finding
                .related_locations
                .as_ref()
                .unwrap()
                .iter()
                .any(|l| l.range.start_line == reference));
        }
    }

    #[test]
    fn reports_parse_and_resolution_gaps_and_checks_other_services() {
        let malformed = review("services: [");
        assert!(malformed.findings.is_empty());
        assert_eq!(malformed.coverage[0].reason, "parse_failed");

        let ambiguous = review("services:\n  bad:\n    privileged: true\n    privileged: false\n  peer:\n    privileged: true\n");
        assert_eq!(ambiguous.findings.len(), 1);
        assert_eq!(ambiguous.findings[0].location.range.start_line, 6);
        assert_eq!(ambiguous.coverage.len(), 1);
        assert_eq!(ambiguous.coverage[0].reason, "unresolved_configuration");

        let cyclic = review("x-loop: &loop\n  <<: *loop\nservices:\n  bad:\n    <<: *loop\n");
        assert!(cyclic.findings.is_empty());
        assert!(!cyclic.coverage.is_empty());
    }
}
