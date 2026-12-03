use std::path::Path;

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use semver::Version;

use super::artifact_policy::{read_snapshot_file, Rule};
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

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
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
        if !source.contains("openapi") || !source.contains("securitySchemes") {
            continue;
        }
        if extension == "json" && serde_json::from_str::<serde::de::IgnoredAny>(&source).is_err() {
            continue;
        }
        let Some(root) = document(&source) else {
            continue;
        };
        let Some(schemes) = security_schemes(&root) else {
            continue;
        };
        findings.extend(schemes.fields().iter().filter_map(|(key, scheme)| {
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
                path: path.clone(),
                range: line_range(key),
                snippet: "Security scheme declaration".into(),
                side: Side::New,
            }]);
            Some(finding)
        }));
    }
    findings
}

fn security_schemes(root: &Node) -> Option<&Node> {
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
    let (_, components) = root.field("components")?;
    if !components.has_unique_direct_fields() {
        return None;
    }
    let (_, schemes) = components.field("securitySchemes")?;
    schemes.has_unique_direct_fields().then_some(schemes)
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
