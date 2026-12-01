use std::path::Path;

use anyhow::Result;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, Side};
use roxmltree::{Attribute, Document, Node};

use super::artifact_policy::{snapshot_file_path, source_lines, Rule};

const TOOL: &str = "autoreview-aspnet-web-config";
const CONFIG_NAMESPACE: &str = "http://schemas.microsoft.com/.NetConfiguration/v2.0";

pub(super) const DEBUG: Rule = Rule {
    id: "aspnet-web-config-debug-enabled",
    category: "security",
    subcategory: "configuration.debug",
    tool: TOOL,
    title: "ASP.NET Web.config enables debug compilation",
    reference: "https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/aspnet/performance/debug-mode-applications",
    enabled_by: "Web.config",
};

pub(super) const TRACE: Rule = Rule {
    id: "aspnet-web-config-trace-enabled",
    title: "ASP.NET Web.config enables application tracing",
    reference: "https://learn.microsoft.com/en-us/iis/wmi-provider/tracesection-class",
    ..DEBUG
};

pub(super) const COOKIE_SSL: Rule = Rule {
    id: "aspnet-web-config-cookie-ssl-disabled",
    subcategory: "web.cookie-security",
    title: "ASP.NET Web.config disables the Secure cookie requirement",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.web.configuration.httpcookiessection.requiressl",
    ..DEBUG
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn is_target(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("Web.config"))
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    let mut targets = paths.iter().filter(|path| is_target(path)).peekable();
    if targets.peek().is_none() {
        return Ok(Review::default());
    }
    let root = root.canonicalize()?;
    let mut review = Review::default();
    for path in targets {
        let Some(source) = read_config(&root, Path::new(path)) else {
            review.coverage.push(AnalysisCoverageIssue {
                analyzer: TOOL.into(),
                reason: "read_failed".into(),
                scope: "file".into(),
                path: Some(path.clone()),
                line: None,
                rule: None,
                detail: "Could not read the ASP.NET Web.config from the checked snapshot.".into(),
            });
            continue;
        };
        match Document::parse(&source) {
            Ok(document) => inspect(path, &source, &document, &mut review.findings),
            Err(error) => review.coverage.push(AnalysisCoverageIssue {
                analyzer: TOOL.into(),
                reason: "parse_failed".into(),
                scope: "file".into(),
                path: Some(path.clone()),
                line: Some(error.pos().row),
                rule: None,
                detail: "Could not parse the ASP.NET Web.config as XML.".into(),
            }),
        }
    }
    Ok(review)
}

fn read_config(root: &Path, path: &Path) -> Option<String> {
    let bytes = std::fs::read(snapshot_file_path(root, path)?).ok()?;
    let (body, decode_unit) = match bytes.as_slice() {
        [0xff, 0xfe, body @ ..] => (body, u16::from_le_bytes as fn([u8; 2]) -> u16),
        [0xfe, 0xff, body @ ..] => (body, u16::from_be_bytes as fn([u8; 2]) -> u16),
        _ => return String::from_utf8(bytes).ok(),
    };
    let (pairs, remainder) = body.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    String::from_utf16(&pairs.iter().copied().map(decode_unit).collect::<Vec<_>>()).ok()
}

fn inspect(path: &str, source: &str, document: &Document<'_>, findings: &mut Vec<AgentFinding>) {
    let root = document.root_element();
    if !matches!(root.tag_name().namespace(), None | Some(CONFIG_NAMESPACE))
        || !element(root, "configuration")
    {
        return;
    }
    let sections = root
        .children()
        .filter(|child| element(*child, "system.web"))
        .chain(
            root.children()
                .filter(|child| element(*child, "location"))
                .flat_map(|location| {
                    location
                        .children()
                        .filter(|child| element(*child, "system.web"))
                }),
        );
    for section in sections {
        for child in section.children().filter(Node::is_element) {
            let finding = if element(child, "compilation") {
                explicit_boolean(child, "debug", true).map(|attribute| {
                    configuration_finding(&DEBUG, path, source, child, attribute,
                        "This Web.config enables debug compilation for this scope. Disable debug compilation in production.")
                })
            } else if element(child, "trace") {
                explicit_boolean(child, "enabled", true).map(|attribute| {
                    configuration_finding(&TRACE, path, source, child, attribute,
                        "This Web.config enables application tracing for this scope. Disable tracing in production or enable it only during authorized diagnostics.")
                })
            } else {
                None
            };
            findings.extend(finding);
            inspect_cookies(path, source, child, findings);
        }
    }
}

fn inspect_cookies(path: &str, source: &str, node: Node<'_, '_>, findings: &mut Vec<AgentFinding>) {
    if element(node, "httpCookies") {
        if let Some(attribute) = explicit_boolean(node, "requireSSL", false) {
            findings.push(configuration_finding(&COOKIE_SSL, path, source, node, attribute,
                "This httpCookies setting allows cookies without the Secure flag. Require HTTPS for cookies in this scope."));
        }
    } else if element(node, "roleManager")
        && explicit_boolean(node, "enabled", false).is_none()
        && explicit_boolean(node, "cacheRolesInCookie", false).is_none()
    {
        if let Some(attribute) = explicit_boolean(node, "cookieRequireSSL", false) {
            let mut finding = configuration_finding(&COOKIE_SSL, path, source, node, attribute,
                "This roleManager setting permits a cached role cookie without the Secure flag. Require HTTPS when roles are cached in a cookie.");
            add_controls(
                path,
                source,
                node,
                &["enabled", "cacheRolesInCookie"],
                &mut finding,
            );
            findings.push(finding);
        }
    } else if element(node, "authentication")
        && node
            .attribute("mode")
            .is_none_or(|mode| mode.trim().eq_ignore_ascii_case("Forms"))
    {
        for forms in node.children().filter(|child| element(*child, "forms")) {
            if forms
                .attribute("cookieless")
                .is_some_and(|mode| mode.trim().eq_ignore_ascii_case("UseUri"))
            {
                continue;
            }
            if let Some(attribute) = explicit_boolean(forms, "requireSSL", false) {
                let mut finding = configuration_finding(&COOKIE_SSL, path, source, forms, attribute,
                    "This Forms Authentication setting permits its cookie without the Secure flag. Require HTTPS for Forms Authentication cookies.");
                add_controls(path, source, node, &["mode"], &mut finding);
                add_controls(path, source, forms, &["cookieless"], &mut finding);
                findings.push(finding);
            }
        }
    }
}

fn element(node: Node<'_, '_>, name: &str) -> bool {
    node.is_element()
        && node.tag_name().namespace() == node.document().root_element().tag_name().namespace()
        && node.tag_name().name() == name
}

fn explicit_boolean<'a, 'input>(
    node: Node<'a, 'input>,
    name: &str,
    expected: bool,
) -> Option<Attribute<'a, 'input>> {
    let attribute = node.attribute_node(name)?;
    attribute
        .value()
        .trim()
        .eq_ignore_ascii_case(if expected { "true" } else { "false" })
        .then_some(attribute)
}

fn configuration_finding(
    rule: &Rule,
    path: &str,
    source: &str,
    owner: Node<'_, '_>,
    attribute: Attribute<'_, '_>,
    message: &str,
) -> AgentFinding {
    rule.finding(
        path,
        source_lines(source, &attribute.range()),
        &format!(
            "{} {}=\"{}\"",
            owner.tag_name().name(),
            attribute.name(),
            attribute.value().trim()
        ),
        message.into(),
    )
}

fn add_controls(
    path: &str,
    source: &str,
    owner: Node<'_, '_>,
    names: &[&str],
    finding: &mut AgentFinding,
) {
    let controls = names
        .iter()
        .filter_map(|name| owner.attribute_node(*name))
        .map(|attribute| Location {
            path: path.into(),
            range: source_lines(source, &attribute.range()),
            snippet: attribute.name().into(),
            side: Side::New,
        })
        .collect::<Vec<_>>();
    if !controls.is_empty() {
        finding
            .related_locations
            .get_or_insert_with(Vec::new)
            .extend(controls);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_config_checks_use_explicit_scoped_values() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"<configuration>
  <system.web>
    <compilation debug="true" />
    <trace enabled="true" localOnly="true" />
    <httpCookies requireSSL="false" />
    <roleManager enabled="true" cacheRolesInCookie="false" cookieRequireSSL="false" />
    <authentication mode="Windows"><forms requireSSL="false"/></authentication>
  </system.web>
  <location path="app">
    <system.web>
      <authentication mode="Forms"><forms requireSSL="false" /></authentication>
      <roleManager enabled="true" cacheRolesInCookie="true" cookieRequireSSL="false" />
    </system.web>
  </location>
  <system.webServer><compilation debug="true" /></system.webServer>
</configuration>"#;
        std::fs::write(root.path().join("Web.config"), source).unwrap();
        std::fs::write(root.path().join("Web.Release.config"), source).unwrap();
        std::fs::create_dir(root.path().join("broken")).unwrap();
        std::fs::write(root.path().join("broken/Web.config"), "<configuration>").unwrap();
        let result = run(
            root.path(),
            &[
                "Web.config".into(),
                "Web.Release.config".into(),
                "broken/Web.config".into(),
            ],
        )
        .unwrap();
        let rows: Vec<_> = result
            .findings
            .iter()
            .map(|finding| {
                assert_eq!(finding.location.path, "Web.config");
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                (3, DEBUG.id),
                (4, TRACE.id),
                (5, COOKIE_SSL.id),
                (11, COOKIE_SSL.id),
                (12, COOKIE_SSL.id)
            ]
        );
        assert_eq!(result.coverage.len(), 1);
        assert_eq!(
            result.coverage[0].path.as_deref(),
            Some("broken/Web.config")
        );
        assert_eq!(result.coverage[0].reason, "parse_failed");
        assert_eq!(
            result.findings[4].related_locations.as_ref().unwrap().len(),
            2
        );
    }
}
