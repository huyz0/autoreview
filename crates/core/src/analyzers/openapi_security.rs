use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use autoreview_schema::{
    artifact_config::ArtifactChecksConfig, AgentFinding, AnalysisCoverageIssue, Location,
    LocationRange, Side,
};
use semver::Version;

use super::artifact_policy::{match_policy_paths, read_snapshot_file, Rule};
use super::marked_yaml::{document, Node};

pub(super) const QUERY_API_KEY: Rule = Rule {
    id: "openapi-query-api-key",
    category: "security",
    subcategory: "transport.credential-exposure",
    tool: "autoreview-openapi-security",
    title: "OpenAPI security scheme declares an API key in the URL query",
    reference: "https://www.rfc-editor.org/rfc/rfc9110.html#section-17.9",
    enabled_by: "OpenAPI 3 security scheme",
};

pub(super) const BASIC_AUTH_IN_USE: Rule = Rule {
    id: "openapi-basic-authentication-in-use",
    subcategory: "authentication.scheme-policy",
    title: "OpenAPI operation allows Basic authentication under a restricted contract",
    reference: "https://spec.openapis.org/oas/v3.1.0.html#security-requirement-object",
    enabled_by: "artifactChecks.openApiBasicAuthenticationDenied",
    ..QUERY_API_KEY
};

pub(super) const ACTIONS_CONFIRMATION: Rule = Rule {
    id: "openai-actions-confirmation-required",
    subcategory: "api.action-confirmation",
    title: "Selected OpenAI action does not require confirmation",
    reference: "https://platform.openai.com/docs/actions/consequential-flag",
    enabled_by: "artifactChecks.openAiActionsConfirmation",
    ..QUERY_API_KEY
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    run_with_config(root, paths, &ArtifactChecksConfig::default()).findings
}

pub fn run_with_config(root: &Path, paths: &[String], config: &ArtifactChecksConfig) -> Review {
    let mut review = Review::default();
    let Ok(root) = root.canonicalize() else {
        return review;
    };
    let basic_paths = match_policy_paths(
        &config.open_api_basic_authentication_denied,
        &BASIC_AUTH_IN_USE,
        &mut review.coverage,
    );
    let action_scopes = config
        .open_ai_actions_confirmation
        .iter()
        .map(|scope| {
            (
                match_policy_paths(&scope.paths, &ACTIONS_CONFIRMATION, &mut review.coverage),
                &scope.operation_ids,
            )
        })
        .collect::<Vec<_>>();
    for path in paths {
        let file = Path::new(path);
        let Some(extension @ ("json" | "yaml" | "yml")) =
            file.extension().and_then(|ext| ext.to_str())
        else {
            continue;
        };
        let Some(source) = read_snapshot_file(&root, file) else {
            continue;
        };
        let check_basic = basic_paths.is_match(path);
        let action_ids = action_scopes
            .iter()
            .filter(|(paths, _)| paths.is_match(path))
            .flat_map(|(_, ids)| ids.iter().map(String::as_str))
            .collect::<HashSet<_>>();
        if !source.contains("openapi")
            || !source.contains("securitySchemes") && action_ids.is_empty()
        {
            continue;
        }
        if extension == "json" && serde_json::from_str::<serde::de::IgnoredAny>(&source).is_err() {
            continue;
        }
        let Some(root) = document(&source) else {
            continue;
        };
        if openapi_document(&root).is_none() {
            continue;
        }
        let schemes = security_schemes(&root);
        if let Some(schemes) = schemes {
            review.findings.extend(query_keys(path, schemes));
        }
        if check_basic || !action_ids.is_empty() {
            inspect_operations(
                path,
                &root,
                schemes.filter(|_| check_basic),
                &action_ids,
                &mut review.findings,
            );
        }
    }
    review
}

fn query_keys<'a>(path: &'a str, schemes: &'a Node) -> impl Iterator<Item = AgentFinding> + 'a {
    schemes.fields().iter().filter_map(|(key, scheme)| {
            let name = typed_string(key)?;
            if !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                || !scheme.has_unique_direct_fields()
                || scheme.field("$ref").is_some()
                || typed_string(scheme.field("type")?.1) != Some("apiKey")
            {
                return None;
            }
            typed_string(scheme.field("name")?.1)?;
            let (direction, value) = scheme.field("in")?;
            if typed_string(value) != Some("query") {
                return None;
            }
            let mut finding = QUERY_API_KEY.finding(
                path,
                line_range(direction),
                "in: query",
                "Clients using this scheme put the API key in the URL, where logs and intermediaries can retain it. Declare a header-based scheme where clients can migrate.".into(),
            );
            finding.related_locations = Some(vec![Location {
                path: path.into(),
                range: line_range(key),
                snippet: "Security scheme declaration".into(),
                side: Side::New,
            }]);
            Some(finding)
        })
}

fn openapi_document(root: &Node) -> Option<()> {
    if !root.has_unique_direct_fields() {
        return None;
    }
    let version = Version::parse(typed_string(root.field("openapi")?.1)?).ok()?;
    if version.major != 3
        || version.minor > 2
        || !version.pre.is_empty()
        || !version.build.is_empty()
    {
        return None;
    }
    if version.minor == 0 && !root.field("paths")?.1.has_unique_direct_fields() {
        return None;
    }
    let (_, info) = root.field("info")?;
    if !info.has_unique_direct_fields() {
        return None;
    }
    typed_string(info.field("title")?.1)?;
    typed_string(info.field("version")?.1)?;
    Some(())
}

fn security_schemes(root: &Node) -> Option<&Node> {
    let (_, components) = root.field("components")?;
    if !components.has_unique_direct_fields() {
        return None;
    }
    let (_, schemes) = components.field("securitySchemes")?;
    schemes.has_unique_direct_fields().then_some(schemes)
}

fn inspect_operations(
    path: &str,
    root: &Node,
    schemes: Option<&Node>,
    selected_ids: &HashSet<&str>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((_, paths)) = root
        .field("paths")
        .filter(|(_, node)| node.has_unique_direct_fields())
    else {
        return;
    };
    let operations = paths
        .fields()
        .iter()
        .filter(|(route, item)| {
            typed_string(route).is_some_and(|route| route.starts_with('/'))
                && item.has_unique_direct_fields()
                && item.field("$ref").is_none()
        })
        .flat_map(|(_, item)| item.fields())
        .filter(|(method, operation)| {
            typed_string(method).is_some_and(|name| {
                matches!(
                    name,
                    "get" | "put" | "post" | "delete" | "options" | "head" | "patch" | "trace"
                )
            }) && operation.has_unique_direct_fields()
        })
        .collect::<Vec<_>>();
    let mut id_counts = HashMap::new();
    if !selected_ids.is_empty() {
        for (_, operation) in &operations {
            if let Some(id) = operation
                .field("operationId")
                .and_then(|(_, value)| typed_string(value))
            {
                *id_counts.entry(id).or_insert(0usize) += 1;
            }
        }
    }
    let inherited = root.field("security");
    for (method, operation) in operations {
        if let Some((_, security)) = operation.field("security").or(inherited) {
            if let Some(setting) = schemes.and_then(|schemes| basic_requirement(security, schemes))
            {
                findings.push(operation_finding(
                    &BASIC_AUTH_IN_USE, path, method, "OpenAPI operation",
                    "A Basic authentication scheme is available for this operation. Use a scheme permitted by the selected repository policy.",
                    setting, "Basic authentication scheme",
                ));
            }
        }
        let Some((id_key, id)) = operation.field("operationId") else {
            continue;
        };
        let Some(id) = typed_string(id) else { continue };
        if !selected_ids.contains(id) || id_counts.get(id) != Some(&1) {
            continue;
        }
        let setting = match operation.field("x-openai-isConsequential") {
            Some((key, value))
                if value.is_plain_scalar()
                    && !value.is_tagged()
                    && value
                        .text()
                        .is_some_and(|value| value.eq_ignore_ascii_case("false")) =>
            {
                key
            }
            None if typed_string(method) == Some("get") => method,
            _ => continue,
        };
        findings.push(operation_finding(
            &ACTIONS_CONFIRMATION, path, setting, "OpenAI action confirmation setting",
            "Set x-openai-isConsequential to true on this selected operation to require confirmation.",
            id_key, "Selected action operationId",
        ));
    }
}

fn basic_requirement<'a>(security: &Node, schemes: &'a Node) -> Option<&'a Node> {
    if !security.is_sequence() || security.is_tagged() {
        return None;
    }
    security
        .sequence()
        .iter()
        .filter(|requirement| {
            requirement.has_unique_direct_fields()
                && requirement.fields().iter().all(|(name, scopes)| {
                    typed_string(name).is_some_and(|name| schemes.field(name).is_some())
                        && scopes.is_sequence()
                        && !scopes.is_tagged()
                        && scopes
                            .sequence()
                            .iter()
                            .all(|scope| typed_string(scope).is_some())
                })
        })
        .flat_map(|requirement| requirement.fields())
        .find_map(|(name, _)| {
            let (_, scheme) = schemes.field(typed_string(name)?)?;
            if !scheme.has_unique_direct_fields()
                || scheme.field("$ref").is_some()
                || typed_string(scheme.field("type")?.1) != Some("http")
            {
                return None;
            }
            let (key, value) = scheme.field("scheme")?;
            typed_string(value)?
                .eq_ignore_ascii_case("basic")
                .then_some(key)
        })
}

fn operation_finding(
    rule: &Rule,
    path: &str,
    site: &Node,
    snippet: &str,
    message: &str,
    related: &Node,
    related_label: &str,
) -> AgentFinding {
    let mut finding = rule.finding(path, line_range(site), snippet, message.into());
    finding.related_locations = Some(vec![Location {
        path: path.into(),
        range: line_range(related),
        snippet: related_label.into(),
        side: Side::New,
    }]);
    finding
}

fn typed_string(value: &Node) -> Option<&str> {
    value.string_text().filter(|text| !text.trim().is_empty())
}

fn line_range(node: &Node) -> LocationRange {
    LocationRange {
        start_line: node.line,
        end_line: Some(node.line),
        ..LocationRange::default()
    }
}

#[cfg(test)]
mod tests {
    use super::{run, QUERY_API_KEY};

    #[test]
    fn openapi_query_keys_require_a_direct_typed_scheme_declaration() {
        let root = tempfile::tempdir().unwrap();
        let yaml = r#"
openapi: 3.1.0
info:
  title: Test API
  version: 1.0.0
components:
  securitySchemes:
    x-api-key: # scheme
      type: apiKey
      in: query # expected
      name: on
    true:
      type: apiKey
      in: query
      name: boolean_key
    numeric:
      type: apiKey
      in: query
      name: 0
    other:
      type: apiKey
      in: header
      name: X-Key
    ref:
      $ref: '#/components/securitySchemes/x-api-key'
      type: apiKey
      in: query
      name: shadow
"#;
        let json = r#"{
  "openapi": "3.2.1",
  "info": {"title": "Test API", "version": "1.0"},
  "components": {"securitySchemes": {
    "query-key": {
      "type": "apiKey",
      "in": "query",
      "name": "false"
    }
  }}
}"#;
        let paths = [
            "sample.yaml".into(),
            "other.json".into(),
            "invalid.json".into(),
            "missing_paths.yml".into(),
        ];
        std::fs::write(root.path().join(&paths[0]), yaml).unwrap();
        std::fs::write(root.path().join(&paths[1]), json).unwrap();
        std::fs::write(root.path().join(&paths[2]), yaml).unwrap();
        std::fs::write(root.path().join(&paths[3]), yaml.replace("3.1.0", "3.0.4")).unwrap();
        let findings = run(root.path(), &paths);
        assert_eq!(findings.len(), 2);
        let line = |marker| {
            yaml.lines()
                .position(|value| value.ends_with(marker))
                .unwrap() as u32
                + 1
        };
        let expected = [
            (&paths[0], line("# expected"), line("# scheme")),
            (&paths[1], 7, 5),
        ];
        for (finding, (path, source_line, scheme_line)) in findings.iter().zip(expected) {
            assert_eq!(finding.source.rule_id.as_deref(), Some(QUERY_API_KEY.id));
            assert_eq!(&finding.location.path, path);
            assert_eq!(finding.location.range.start_line, source_line);
            let related = finding.related_locations.as_deref().unwrap();
            assert_eq!(related.len(), 1);
            assert_eq!(related[0].range.start_line, scheme_line);
        }
    }
}
