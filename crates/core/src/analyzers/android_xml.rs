use std::{collections::HashSet, path::Path};

use anyhow::Result;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, Severity, Side};
use roxmltree::{Attribute, Document, Node};

use super::artifact_policy::{match_policy_paths, read_xml_snapshot, source_lines, Rule};

mod precedence;
pub(super) use precedence::MANIFEST_CLEARTEXT_IGNORED;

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

pub(super) const NSC_SINGLE_PIN: Rule = Rule {
    id: "android-nsc-single-pin",
    title: "Android domain pin set declares one distinct certificate pin",
    ..NSC_BASE_USER_CA
};

pub(super) const NSC_PIN_EXPIRATION: Rule = Rule {
    id: "android-nsc-pin-expiration-required",
    title: "Selected Android pin set omits an expiration date",
    enabled_by: "artifactChecks.androidPinExpirationPaths",
    ..NSC_BASE_USER_CA
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    run_with_pin_expiration_policy(root, paths, &[])
}

pub fn run_with_pin_expiration_policy(
    root: &Path,
    paths: &[String],
    pin_expiration_paths: &[String],
) -> Result<Review> {
    let precedence_candidates = precedence::candidate_manifests(paths);
    let mut xml = paths
        .iter()
        .filter(|path| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("xml"))
        })
        .peekable();
    if xml.peek().is_none() && precedence_candidates.is_empty() {
        return Ok(Review::default());
    }
    let root = root.canonicalize()?;
    let mut review = Review::default();
    let pin_expiration = match_policy_paths(
        pin_expiration_paths,
        &NSC_PIN_EXPIRATION,
        &mut review.coverage,
    );
    let precedence_findings = precedence::inspect(&root, &precedence_candidates, &pin_expiration);
    let precedence_manifests: HashSet<_> = precedence_findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(MANIFEST_CLEARTEXT_IGNORED.id))
        .map(|finding| Path::new(&finding.location.path))
        .collect();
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
                    )
                    .filter(|_| !precedence_manifests.contains(file))
                    {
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
                    if let Some(configurations) = trust_configurations(root) {
                        inspect_user_cas(path, &source, &configurations, &mut review.findings);
                        inspect_pins(path, &source, &configurations, &mut review.findings);
                    }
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
    review.findings.extend(precedence_findings);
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

fn trust_configurations<'a, 'source>(
    root: Node<'a, 'source>,
) -> Option<Vec<(Node<'a, 'source>, &'static Rule)>> {
    let mut base = root.children().filter(|node| named(*node, "base-config"));
    let base_config = base.next();
    if base.next().is_some() {
        return None;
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
        domain.peek()?;
        for node in domain {
            let value = simple_text(node).filter(|value| !value.is_empty())?;
            if !domains.insert(value.to_ascii_lowercase()) {
                return None;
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
    Some(configurations)
}

fn inspect_user_cas(
    path: &str,
    source: &str,
    configurations: &[(Node<'_, '_>, &Rule)],
    findings: &mut Vec<AgentFinding>,
) {
    let mut declarations = Vec::new();
    for &(config, rule) in configurations {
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

fn unique_pin_set<'a, 'source>(config: Node<'a, 'source>) -> Option<Node<'a, 'source>> {
    if !named(config, "domain-config") {
        return None;
    }
    let mut sets = config.children().filter(|node| named(*node, "pin-set"));
    let set = sets.next()?;
    sets.next().is_none().then_some(set)
}

fn inspect_pins(
    path: &str,
    source: &str,
    configurations: &[(Node<'_, '_>, &Rule)],
    findings: &mut Vec<AgentFinding>,
) {
    for &(config, _) in configurations {
        let Some(set) = unique_pin_set(config) else {
            continue;
        };
        if set
            .attribute("expiration")
            .is_some_and(|date| !valid_pin_date(date))
        {
            continue;
        }
        let mut pins = set.children().filter(|node| named(*node, "pin"));
        let Some(first) = pins.next() else {
            continue;
        };
        let Some(digest) = canonical_pin(first) else {
            continue;
        };
        if !pins.all(|pin| canonical_pin(pin) == Some(digest)) || ignored(first, "all") {
            continue;
        }
        let mut finding = NSC_SINGLE_PIN.finding(
            path,
            source_lines(source, &first.range()),
            "one distinct SHA-256 pin",
            "If this pin set is still needed, add a separately managed backup pin so the service can rotate keys without breaking connectivity.".into(),
        );
        finding.severity = Severity::Info;
        finding.related_locations = Some(vec![Location {
            path: path.into(),
            range: source_lines(source, &set.range()),
            snippet: "domain pin set".into(),
            side: Side::New,
        }]);
        findings.push(finding);
    }
}

fn missing_pin_expiration(path: &str, source: &str, root: Node<'_, '_>) -> Vec<AgentFinding> {
    trust_configurations(root)
        .into_iter()
        .flatten()
        .filter_map(move |(config, _)| {
            let set = unique_pin_set(config)?;
            if set.has_attribute("expiration")
                || ignored(set, "all")
                || set
                    .children()
                    .any(|node| node.is_text() && node.text().is_some_and(|text| !text.trim().is_empty()))
            {
                return None;
            }
            let mut pins = set.children().filter(Node::is_element);
            let valid_pin = |pin| named(pin, "pin") && canonical_pin(pin).is_some();
            if !valid_pin(pins.next()?) || !pins.all(valid_pin) {
                return None;
            }
            let start = set.range().start;
            let mut finding = NSC_PIN_EXPIRATION.finding(
                path,
                source_lines(source, &(start..start + "<pin-set".len())),
                "pin-set without expiration",
                "Set an expiration date that matches the pin rotation plan. Android stops enforcing the pins after that date.".into(),
            );
            finding.severity = Severity::Info;
            Some(finding)
        })
        .collect()
}

fn canonical_pin<'a>(pin: Node<'a, '_>) -> Option<&'a str> {
    if pin.attribute("digest") != Some("SHA-256") {
        return None;
    }
    let text = simple_text(pin)?;
    let digest = text.strip_suffix('=').unwrap_or(text);
    // A 32-byte digest uses 43 Base64 characters. Its final two bits are padding.
    (digest.len() == 43
        && digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        && b"AEIMQUYcgkosw048".contains(&digest.as_bytes()[42]))
    .then_some(digest)
}

fn valid_pin_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (
        parse_pin_date_part(&bytes[..4]),
        parse_pin_date_part(&bytes[5..7]),
        parse_pin_date_part(&bytes[8..]),
    ) else {
        return false;
    };
    let days = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    year > 0 && (1..=days).contains(&day)
}

fn parse_pin_date_part(part: &[u8]) -> Option<u32> {
    part.iter().try_fold(0, |value, digit| {
        digit
            .is_ascii_digit()
            .then(|| value * 10 + u32::from(digit - b'0'))
    })
}

fn simple_text<'a>(element: Node<'a, '_>) -> Option<&'a str> {
    let mut content = element.children().filter(|node| !node.is_comment());
    let text = content.next().filter(Node::is_text)?.text()?;
    content
        .next()
        .is_none()
        .then(|| text.trim_matches([' ', '\t', '\r', '\n']))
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
    fn compares_distinct_canonical_pins_in_valid_domain_declarations() {
        let primary = "<pin digest=\"SHA-256\">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>";
        let backup = "<pin digest=\"SHA-256\">fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE=</pin>";
        let comment = format!("<!-- {backup} -->");
        let duplicate = primary.replace("Y=</pin>", "Y</pin>");
        let malformed = primary.replace("Y=</pin>", "Z=</pin>");
        let invalid_content = primary.replace("</pin>", "<!-- end --> junk</pin>");
        let nested = primary
            .replace("7HI", "<ignored>7HI")
            .replace("</pin>", "</ignored></pin>");
        for (expiration, pins, expected) in [
            ("", String::new(), false),
            ("", format!("{primary}{comment}{duplicate}"), true),
            ("", format!("{primary}{backup}"), false),
            ("", format!("{primary}{malformed}"), false),
            ("", invalid_content, false),
            ("", nested, false),
            (" expiration=\"2025-02-29\"", primary.into(), false),
            (" expiration=\"2000-02-29\"", primary.into(), true),
            (" expiration=\"2018-01-01\"", primary.into(), true),
        ] {
            let source = format!(
                "<network-security-config><domain-config><domain>example.org</domain>\n<pin-set{expiration}>\n{pins}\n</pin-set></domain-config></network-security-config>"
            );
            let doc = Document::parse(&source).unwrap();
            let configurations = trust_configurations(doc.root_element()).unwrap();
            let mut findings = Vec::new();
            inspect_pins("rules.xml", &source, &configurations, &mut findings);
            assert_eq!(findings.len(), usize::from(expected), "{source}");
            if let Some(finding) = findings.first() {
                assert_eq!(finding.source.rule_id.as_deref(), Some(NSC_SINGLE_PIN.id));
                assert_eq!(finding.location.range.start_line, 3);
                let set = &finding.related_locations.as_ref().unwrap()[0];
                assert_eq!((set.range.start_line, set.range.end_line), (2, Some(4)));
            }
        }
    }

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
        let configurations = trust_configurations(doc.root_element()).unwrap();
        inspect_user_cas("rules.xml", source, &configurations, &mut findings);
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
        assert!(trust_configurations(doc.root_element()).is_none());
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
