use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::artifact_config::GoTlsMinimumVersion;

use super::{
    assigned_field, children, config_binding, descendants, is_tls_type, local_names, location,
    package_alias, single_expression, text, AgentFinding, File, Node, Rule,
};
use crate::analyzers::framework_checks::go_cancel::package::{import_alias, unsigned_integer};
use crate::analyzers::{artifact_policy, framework_checks::run_sources};

pub(in crate::analyzers::framework_checks) const PROTOCOL_RULE: Rule = Rule {
    id: "go-tls-obsolete-version",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go TLS configuration sets an obsolete protocol version",
    message: "Use TLS 1.2 or newer for both explicit protocol bounds. SSLv3, TLS 1.0 and TLS 1.1 are obsolete.",
    reference: "https://www.rfc-editor.org/rfc/rfc8996.html",
};

pub(in crate::analyzers::framework_checks) const CIPHER_RULE: Rule = Rule {
    id: "go-tls-insecure-cipher-suite",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go TLS configuration lists an insecure cipher suite",
    message: "Remove these cipher suites from the configuration or leave CipherSuites unset to use Go's managed defaults.",
    reference: "https://pkg.go.dev/crypto/tls#InsecureCipherSuites",
};

pub(in crate::analyzers) const MINIMUM_POLICY: artifact_policy::Rule = artifact_policy::Rule {
    id: "go-tls-minimum-version-policy",
    category: "security",
    subcategory: "transport.tls",
    tool: "autoreview-go-tls-policy",
    title: "Go TLS configuration does not set the required protocol floor",
    reference: "https://pkg.go.dev/crypto/tls#Config",
    enabled_by: "artifactChecks.goTlsMinimumVersion",
};

const VERSIONS: [(u16, &str); 5] = [
    (0x0300, "VersionSSL30"),
    (0x0301, "VersionTLS10"),
    (0x0302, "VersionTLS11"),
    (0x0303, "VersionTLS12"),
    (0x0304, "VersionTLS13"),
];

// Names and wire IDs marked insecure by Go's crypto/tls.InsecureCipherSuites.
const INSECURE_CIPHERS: [(u16, &str); 12] = [
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0xc007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0xc011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
];

pub(in crate::analyzers::framework_checks) fn findings(file: &File) -> Vec<AgentFinding> {
    let source = &file.source;
    if !["MinVersion", "MaxVersion", "CipherSuites"]
        .iter()
        .any(|name| source.contains(name))
    {
        return Vec::new();
    }
    let Some(alias) = package_alias(file, "crypto/tls", "tls") else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for (node, (key, value)) in config_literals(file.root(), alias, source)
        .flat_map(|literal| literal_fields(literal, source).map(move |field| (literal, field)))
    {
        findings.extend(finding(file, alias, key, value, node));
    }
    for function in file
        .functions()
        .filter(|function| !local_names(*function, source).contains(alias))
    {
        findings.extend(descendants(function).filter_map(|node| {
            let (receiver, field, value) = assigned_field(node, source)?;
            if !matches!(field, "MinVersion" | "MaxVersion" | "CipherSuites") {
                return None;
            }
            let binding = config_binding(node, function, receiver, alias, source)?;
            finding(file, alias, field, value, binding)
        }));
    }
    findings
}

fn finding(
    file: &File,
    alias: &str,
    field: &str,
    value: Node<'_>,
    config: Node<'_>,
) -> Option<AgentFinding> {
    let source = &file.source;
    let related = || location(&file.path, config, source);
    let anchor = || location(&file.path, value, source);
    match field {
        "MinVersion" | "MaxVersion"
            if matches!(version(value, alias, source), Some(0x0300..=0x0302)) =>
        {
            let mut hit = PROTOCOL_RULE.finding(anchor(), vec![related()]);
            hit.message = format!("This {field} selects an obsolete protocol version. Use TLS 1.2 or newer for explicit protocol bounds.");
            Some(hit)
        }
        "CipherSuites" => {
            let list = unwrapped(value);
            if list.kind() != "composite_literal"
                || list.child_by_field_name("type")?.kind() != "slice_type"
            {
                return None;
            }
            let insecure: Vec<_> = children(list.child_by_field_name("body")?)
                .filter_map(|element| {
                    let node = element.child_by_field_name("value").unwrap_or(element);
                    let (id, name) = constant(node, alias, source, INSECURE_CIPHERS.as_slice())?;
                    let name = name.or_else(|| {
                        INSECURE_CIPHERS
                            .iter()
                            .find(|(n, _)| *n == id)
                            .map(|(_, name)| *name)
                    })?;
                    Some((location(&file.path, node, source), name))
                })
                .collect();
            if insecure.is_empty() {
                return None;
            }
            let mut names: Vec<_> = insecure.iter().map(|(_, name)| *name).collect();
            names.sort_unstable();
            names.dedup();
            let mut evidence = vec![related()];
            evidence.extend(insecure.into_iter().map(|(location, _)| location));
            let mut hit = CIPHER_RULE.finding(anchor(), evidence);
            hit.message = format!("Go classifies {} as insecure. Remove these suites or leave CipherSuites unset to use Go's defaults.", names.join(", "));
            Some(hit)
        }
        _ => None,
    }
}

pub fn run_minimum_policy(
    root: &Path,
    paths: &[String],
    minimum: GoTlsMinimumVersion,
) -> Vec<AgentFinding> {
    let (minimum_code, label) = match minimum {
        GoTlsMinimumVersion::V12 => (0x0303, "1.2"),
        GoTlsMinimumVersion::V13 => (0x0304, "1.3"),
    };
    run_sources(
        root,
        paths,
        |language| language == Language::Go,
        |path, source, root, _| {
            let Some(alias) = import_alias(root, source, "crypto/tls", "tls") else {
                return Vec::new();
            };
            config_literals(root, alias, source)
                .filter_map(|literal| {
                    let setting = literal_fields(literal, source)
                        .find(|(field, _)| *field == "MinVersion");
                    let node = match setting {
                        None => literal,
                        Some((_, value)) => match version(value, alias, source) {
                            Some(0) => value,
                            // The built-in obsolete-version rule reports deprecated floors.
                            Some(configured @ 0x0303..=0x0304) if configured < minimum_code => value,
                            _ => return None,
                        },
                    };
                    let location = location(path, node, source);
                    let message = format!("Set MinVersion explicitly to TLS {label} or newer to meet the project policy.");
                    Some(MINIMUM_POLICY.finding(path, location.range, &location.snippet, message))
                })
                .collect()
        },
    )
}

fn config_literals<'t, 's: 't>(
    root: Node<'t>,
    alias: &'s str,
    source: &'s str,
) -> impl Iterator<Item = Node<'t>> + 't {
    children(root)
        .filter(move |item| !local_names(*item, source).contains(alias))
        .flat_map(descendants)
        .filter(move |node| {
            node.kind() == "composite_literal"
                && node
                    .child_by_field_name("type")
                    .is_some_and(|ty| is_tls_type(ty, alias, source))
        })
}

fn literal_fields<'t, 's: 't>(
    node: Node<'t>,
    source: &'s str,
) -> impl Iterator<Item = (&'s str, Node<'t>)> + 't {
    node.child_by_field_name("body")
        .into_iter()
        .flat_map(children)
        .filter_map(move |element| {
            let key = unwrapped(element.child_by_field_name("key")?);
            let value = unwrapped(element.child_by_field_name("value")?);
            Some((text(key, source), value))
        })
}

fn unwrapped(mut node: Node<'_>) -> Node<'_> {
    while matches!(node.kind(), "literal_element" | "parenthesized_expression") {
        let Some(inner) = single_expression(node) else {
            break;
        };
        node = inner;
    }
    node
}

fn version(node: Node<'_>, alias: &str, source: &str) -> Option<u16> {
    Some(constant(node, alias, source, &VERSIONS)?.0)
}

fn constant<'a>(
    node: Node<'_>,
    alias: &str,
    source: &str,
    known: &[(u16, &'a str)],
) -> Option<(u16, Option<&'a str>)> {
    let node = unwrapped(node);
    if node.kind() == "selector_expression"
        && text(node.child_by_field_name("operand")?, source) == alias
    {
        let field = text(node.child_by_field_name("field")?, source);
        return known
            .iter()
            .find(|(_, name)| *name == field)
            .map(|(id, name)| (*id, Some(*name)));
    }
    Some((u16::try_from(unsigned_integer(node, source)?).ok()?, None))
}
