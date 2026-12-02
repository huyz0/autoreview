use std::{collections::HashSet, path::Path};

use anyhow::Result;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Severity};
use roxmltree::{Attribute, Document, Node};

use super::artifact_policy::{read_xml_snapshot, source_lines, Rule};

const TOOL: &str = "autoreview-android-config";
const ANDROID: &str = "http://schemas.android.com/apk/res/android";
const TOOLS: &str = "http://schemas.android.com/tools";

pub(super) const MANIFEST_CLEARTEXT: Rule = Rule {
    id: "android-manifest-explicit-cleartext",
    category: "security",
    subcategory: "transport.cleartext",
    tool: TOOL,
    title: "Android manifest explicitly allows cleartext traffic",
    reference: "https://developer.android.com/guide/topics/manifest/application-element#usesCleartextTraffic",
    enabled_by: "AndroidManifest.xml",
};

pub(super) const NSC_CLEARTEXT: Rule = Rule {
    id: "android-nsc-base-explicit-cleartext",
    title: "Android Network Security Config explicitly allows cleartext by default",
    enabled_by: "Android Network Security Config",
    reference: "https://developer.android.com/privacy-and-security/security-config",
    ..MANIFEST_CLEARTEXT
};

pub(super) const NSC_BASE_USER_CA: Rule = Rule {
    id: "android-nsc-base-user-ca",
    subcategory: "crypto.tls",
    title: "Android Network Security Config adds user-installed CAs to base trust",
    ..NSC_CLEARTEXT
};

pub(super) const NSC_DOMAIN_USER_CA: Rule = Rule {
    id: "android-nsc-domain-user-ca",
    title: "Android Network Security Config adds user-installed CAs for a domain",
    ..NSC_BASE_USER_CA
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    let mut xml = paths
        .iter()
        .filter(|path| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("xml"))
        })
        .peekable();
    if xml.peek().is_none() {
        return Ok(Review::default());
    }
    let root = root.canonicalize()?;
    let mut review = Review::default();
    for path in xml {
        let file = Path::new(path);
        let manifest = file
            .file_name()
            .is_some_and(|name| name == "AndroidManifest.xml");
        let Some(source) = read_xml_snapshot(&root, file) else {
            if manifest && root.join(file).symlink_metadata().is_ok() {
                review.coverage.push(issue(path, "read_failed", None));
            }
            continue;
        };
        if !manifest && !source.contains("network-security-config") {
            continue;
        }
        match Document::parse(&source) {
            Ok(document) => {
                let root = document.root_element();
                if manifest && named(root, "manifest") {
                    if let Some((_, attribute)) = explicit_cleartext(
                        root,
                        "application",
                        Some(ANDROID),
                        "usesCleartextTraffic",
                    ) {
                        review.findings.push(finding(&MANIFEST_CLEARTEXT, path, &source, attribute,
                            "Use encrypted endpoints and turn off the manifest opt-in when the app no longer needs it. Check the selected Network Security Config and Android version for effective behavior."));
                    }
                } else if named(root, "network-security-config") {
                    if let Some((_, attribute)) =
                        explicit_cleartext(root, "base-config", None, "cleartextTrafficPermitted")
                            .filter(|(node, _)| !ignored(*node, "InsecureBaseConfiguration"))
                    {
                        review.findings.push(finding(&NSC_CLEARTEXT, path, &source, attribute,
                            "Keep cleartext disabled by default. If an exception is still necessary, scope it to the required domain."));
                    }
                    inspect_user_cas(path, &source, root, &mut review.findings);
                }
            }
            Err(error) if manifest || looks_like_nsc(&source) => {
                review
                    .coverage
                    .push(issue(path, "parse_failed", Some(error.pos().row)));
            }
            Err(_) => {}
        }
    }
    Ok(review)
}

fn named(node: Node<'_, '_>, local: &str) -> bool {
    node.is_element() && node.tag_name().name() == local && node.tag_name().namespace().is_none()
}

fn looks_like_nsc(source: &str) -> bool {
    let mut root = source.trim_start_matches('\u{feff}').trim_start();
    while let Some((body, closing)) = root
        .strip_prefix("<?")
        .map(|body| (body, "?>"))
        .or_else(|| root.strip_prefix("<!--").map(|body| (body, "-->")))
    {
        let Some((_, rest)) = body.split_once(closing) else {
            return false;
        };
        root = rest.trim_start();
    }
    root.strip_prefix("<network-security-config")
        .is_some_and(|tail| {
            tail.is_empty()
                || tail.starts_with(|ch: char| matches!(ch, '>' | '/') || ch.is_ascii_whitespace())
        })
}

fn explicit_cleartext<'a, 'source>(
    root: Node<'a, 'source>,
    element: &str,
    namespace: Option<&str>,
    attribute: &str,
) -> Option<(Node<'a, 'source>, Attribute<'a, 'source>)> {
    let mut nodes = root.children().filter(|node| named(*node, element));
    let node = nodes.next()?;
    if nodes.next().is_some() {
        return None;
    }
    let attribute = node.attributes().find(|value| {
        value.name() == attribute
            && value.namespace() == namespace
            && matches!(value.value().trim(), "true" | "True" | "TRUE")
    })?;
    Some((node, attribute))
}

fn ignored(node: Node<'_, '_>, lint: &str) -> bool {
    node.ancestors().any(|ancestor| {
        ancestor.attribute((TOOLS, "ignore")).is_some_and(|value| {
            value
                .split(',')
                .any(|item| matches!(item.trim(), "all") || item.trim() == lint)
        })
    })
}

fn inspect_user_cas(
    path: &str,
    source: &str,
    root: Node<'_, '_>,
    findings: &mut Vec<AgentFinding>,
) {
    let mut base = root.children().filter(|node| named(*node, "base-config"));
    let base_config = base.next();
    if base.next().is_some() {
        return;
    }
    let mut domains = HashSet::new();
    let mut pending: Vec<_> = root
        .children()
        .filter(|node| named(*node, "domain-config"))
        .rev()
        .collect();
    let mut configurations = Vec::new();
    if let Some(base) = base_config {
        configurations.push((base, &NSC_BASE_USER_CA));
    }
    while let Some(config) = pending.pop() {
        let mut domain = config
            .children()
            .filter(|node| named(*node, "domain"))
            .peekable();
        if domain.peek().is_none() {
            return;
        }
        for node in domain {
            let Some(value) = node.text().map(str::trim).filter(|value| !value.is_empty()) else {
                return;
            };
            if !domains.insert(value.to_ascii_lowercase()) {
                return;
            }
        }
        configurations.push((config, &NSC_DOMAIN_USER_CA));
        pending.extend(
            config
                .children()
                .filter(|node| named(*node, "domain-config"))
                .rev(),
        );
    }
    let mut declarations = Vec::new();
    for (config, rule) in configurations {
        let mut anchors = config
            .children()
            .filter(|node| named(*node, "trust-anchors"));
        let Some(trust) = anchors.next() else {
            continue;
        };
        if anchors.next().is_some() {
            return;
        }
        for certificate in trust.children().filter(|node| named(*node, "certificates")) {
            if let Some(attribute) = certificate
                .attributes()
                .find(|value| {
                    value.name() == "src" && value.namespace().is_none() && value.value() == "user"
                })
                .filter(|_| !ignored(certificate, "AcceptsUserCertificates"))
            {
                declarations.push((rule, attribute));
            }
        }
    }
    for (rule, attribute) in declarations {
        findings.push(rule.finding(
            path,
            source_lines(source, &attribute.range()),
            "certificates src=user",
            "Use system or explicitly required trust anchors. Put testing-only trust anchors under debug-overrides.".into(),
        ));
    }
}

fn finding(
    rule: &Rule,
    path: &str,
    source: &str,
    attribute: Attribute<'_, '_>,
    message: &str,
) -> AgentFinding {
    let range = attribute.range();
    let mut finding = rule.finding(
        path,
        source_lines(source, &range),
        attribute.name(),
        message.into(),
    );
    finding.severity = Severity::Info;
    finding
}

fn issue(path: &str, reason: &str, line: Option<u32>) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.to_owned()),
        line,
        rule: None,
        detail: "Could not fully inspect the Android XML configuration.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_explicit_release_trust_without_inherited_or_debug_findings() {
        let source = r#"<network-security-config xmlns:t="http://schemas.android.com/tools">
  <base-config>
    <trust-anchors>
      <certificates overridePins="false" src="user" />
    </trust-anchors>
  </base-config>
  <domain-config>
    <domain>example.org</domain>
    <trust-anchors><certificates src="user" /></trust-anchors>
    <domain-config><domain>child.example.org</domain></domain-config>
    <domain-config>
      <domain>quiet.example.org</domain>
      <trust-anchors><certificates src="system" /></trust-anchors>
    </domain-config>
  </domain-config>
  <domain-config t:ignore="AcceptsUserCertificates">
    <domain>ignored.example.org</domain>
    <trust-anchors><certificates src="user" /></trust-anchors>
  </domain-config>
  <debug-overrides>
    <trust-anchors><certificates src="user" /></trust-anchors>
  </debug-overrides>
</network-security-config>"#;
        let doc = Document::parse(source).unwrap();
        let mut findings = Vec::new();
        inspect_user_cas("rules.xml", source, doc.root_element(), &mut findings);
        let anchors: Vec<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            anchors,
            [
                (Some(NSC_BASE_USER_CA.id), 4),
                (Some(NSC_DOMAIN_USER_CA.id), 9)
            ]
        );

        let duplicate = source.replace("child.example.org", "EXAMPLE.org");
        let doc = Document::parse(&duplicate).unwrap();
        findings.clear();
        inspect_user_cas("rules.xml", &duplicate, doc.root_element(), &mut findings);
        assert!(findings.is_empty());
    }

    #[test]
    fn checks_real_android_settings_and_honors_the_tools_namespace() {
        let directory = tempfile::tempdir().unwrap();
        let manifest = r#"<manifest xmlns:a="http://schemas.android.com/apk/res/android">
  <application a:usesCleartextTraffic=" TRUE " />
</manifest>"#;
        let base = r#"<network-security-config>
  <base-config cleartextTrafficPermitted="true" />
</network-security-config>"#;
        let cases = [
            ("AndroidManifest.xml", manifest),
            ("example.xml", manifest),
            (
                "secure.xml",
                r#"<network-security-config xmlns:l="http://schemas.android.com/tools" l:ignore="Other, InsecureBaseConfiguration">
  <base-config cleartextTrafficPermitted="true" />
</network-security-config>"#,
            ),
            (
                "namespaced.xml",
                r#"<network-security-config xmlns:l="https://example.org/tools" l:ignore="InsecureBaseConfiguration">
  <base-config cleartextTrafficPermitted="true" />
</network-security-config>"#,
            ),
            (
                "domains.xml",
                r#"<network-security-config>
  <domain-config cleartextTrafficPermitted="true"><domain>example.org</domain></domain-config>
</network-security-config>"#,
            ),
            ("site.xml", base),
            (
                "ignore-all.xml",
                r#"<network-security-config xmlns:t="http://schemas.android.com/tools" t:ignore="all">
  <base-config cleartextTrafficPermitted="true" />
</network-security-config>"#,
            ),
            (
                "unrelated-malformed.xml",
                "<network-security-configuration><",
            ),
        ];
        let mut paths = Vec::new();
        for (path, contents) in cases {
            std::fs::write(directory.path().join(path), contents).unwrap();
            paths.push(path.into());
        }
        let review = run(directory.path(), &paths).unwrap();
        assert!(review.coverage.is_empty());
        let anchors: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            anchors,
            [
                ("AndroidManifest.xml", 2),
                ("namespaced.xml", 2),
                ("site.xml", 2)
            ]
        );
    }
}
