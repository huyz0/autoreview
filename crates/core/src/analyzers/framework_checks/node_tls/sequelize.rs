use std::{collections::HashSet, net::IpAddr, path::Path};

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::super::artifact_policy::read_snapshot_file;
use super::super::web::{
    node_calls::{literal_property, string_literal, unparenthesized, BindingWrites, NodeCalls},
    BindingScopes,
};
use super::super::{children, descendants, location, text, Rule};

const MODULES: &[&str] = &["sequelize"];

pub(in crate::analyzers::framework_checks) const CERTIFICATE: Rule = Rule {
    id: "sequelize-tls-verification-disabled",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Sequelize connection disables TLS certificate verification",
    message: "Keep certificate verification enabled and configure a trusted CA for the database.",
    reference: "https://sequelize.org/docs/v6/other-topics/dialect-specific-things/",
};

pub(in crate::analyzers::framework_checks) const MINIMUM: Rule = Rule {
    id: "sequelize-tls-legacy-minimum-version",
    title: "Sequelize connection permits a legacy TLS version",
    message: "Use TLS 1.2 or later as the minimum protocol version for the database connection.",
    ..CERTIFICATE
};

pub(in crate::analyzers::framework_checks) const EXPLICIT_SETTING: &str =
    "artifactChecks.sequelizeExplicitPostgresTlsPaths";
pub(in crate::analyzers::framework_checks) const EXPLICIT: Rule = Rule {
    id: "sequelize-postgres-explicit-tls-required",
    title: "Selected Sequelize PostgreSQL connection lacks explicit TLS",
    message: "Enable TLS in dialectOptions.ssl for this remote PostgreSQL connection.",
    ..CERTIFICATE
};

pub(in crate::analyzers::framework_checks) fn inspect(
    repo: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("rejectUnauthorized") && !source.contains("minVersion") {
        return Vec::new();
    }

    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let mut findings: Vec<_> = descendants(root)
        .filter(|node| node.kind() == "new_expression" && !node.has_error())
        .filter_map(|node| constructor_tls(node, source, &calls, &writes))
        .flat_map(|ssl| tls_findings(path, source, ssl))
        .collect();
    if cli_config(repo, Path::new(path)) {
        if let Some(exports) = cli_exports(root, source) {
            findings.extend(
                children(exports)
                    .filter_map(|profile| profile.child_by_field_name("value"))
                    .filter_map(|options| legacy_tls(options, source))
                    .flat_map(|ssl| tls_findings(path, source, ssl)),
            );
        }
    }
    findings
}

pub(in crate::analyzers::framework_checks) fn inspect_explicit_tls(
    repo: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if root.has_error() || !source.contains("postgres") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let mut findings: Vec<_> = descendants(root)
        .filter(|node| node.kind() == "new_expression")
        .filter_map(|node| {
            let args = constructor_args(node, &calls, &writes)?;
            if args
                .iter()
                .any(|argument| argument.kind() == "spread_element")
            {
                return None;
            }
            let argument = match args.as_slice() {
                [argument] => *argument,
                [database, _, _, argument]
                    if string_literal(*database, source)
                        .is_some_and(|name| !name.contains("://")) =>
                {
                    *argument
                }
                _ => return None,
            };
            let argument = unparenthesized(argument)?;
            let options = if argument.kind() == "identifier" {
                calls.single_use_const_initializer(argument)?
            } else {
                argument
            };
            explicit_tls_finding(
                path,
                source,
                options,
                node.child_by_field_name("constructor")?,
            )
        })
        .collect();
    if cli_config(repo, Path::new(path)) {
        if let Some(exports) = cli_exports(root, source) {
            findings.extend(children(exports).filter_map(|profile| {
                explicit_tls_finding(
                    path,
                    source,
                    profile.child_by_field_name("value")?,
                    profile.child_by_field_name("key")?,
                )
            }));
        }
    }
    findings
}

fn explicit_tls_finding(
    path: &str,
    source: &str,
    options: Node<'_>,
    site: Node<'_>,
) -> Option<AgentFinding> {
    let dialect = literal_property(options, "dialect", source)??;
    let host = string_literal(literal_property(options, "host", source)??, source)?;
    if string_literal(dialect, source) != Some("postgres")
        || !non_loopback_host(host)
        || ["replication", "url", "connectionString", "native"]
            .into_iter()
            .any(|name| literal_property(options, name, source) != Some(None))
    {
        return None;
    }
    let ssl = match literal_property(options, "dialectOptions", source)? {
        Some(dialect_options) => {
            if literal_property(dialect_options, "connectionString", source)?.is_some() {
                return None;
            }
            literal_property(dialect_options, "ssl", source)?
        }
        None => None,
    };
    if ssl.is_some_and(|value| value.kind() != "false") {
        return None;
    }
    let mut site = location(path, site, source);
    site.snippet = "Remote Sequelize PostgreSQL connection without explicit TLS".into();
    Some(EXPLICIT.finding(site, Vec::new()))
}

fn non_loopback_host(host: &str) -> bool {
    let name = host.trim_end_matches('.');
    if let Ok(address) = name.parse::<IpAddr>() {
        return !address.to_canonical().is_loopback() && !address.is_unspecified();
    }
    name.bytes().any(|byte| byte.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && !name.eq_ignore_ascii_case("localhost")
        && !name.to_ascii_lowercase().ends_with(".localhost")
        && !name.to_ascii_lowercase().starts_with("0x")
}

fn constructor_tls<'tree>(
    node: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let args = constructor_args(node, calls, writes)?;
    let argument = match args.as_slice() {
        [argument] | [_, argument] | [_, _, _, argument] => *argument,
        _ => return None,
    };
    legacy_tls(calls.options_object(argument, node)?, source)
}

fn constructor_args<'tree>(
    node: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Vec<Node<'tree>>> {
    let (_, constructor) = calls.stable_api_method(node, MODULES, writes)?;
    if !matches!(constructor, "Sequelize" | "default") {
        return None;
    }
    let args: Vec<_> = children(node.child_by_field_name("arguments")?)
        .filter(|argument| !argument.is_extra())
        .collect();
    Some(args)
}

fn legacy_tls<'tree>(options: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let dialect = literal_property(options, "dialect", source)??;
    matches!(
        string_literal(dialect, source),
        Some("postgres" | "mysql" | "mariadb")
    )
    .then_some(())?;
    let dialect_options = literal_property(options, "dialectOptions", source)??;
    literal_property(dialect_options, "ssl", source)?
}

fn cli_config(repo: &Path, path: &Path) -> bool {
    let Some(package) = path
        .parent()
        .filter(|dir| dir.ends_with("config"))
        .and_then(Path::parent)
    else {
        return false;
    };
    if path.file_name().and_then(|name| name.to_str()) != Some("config.js") {
        return false;
    }
    let manifest = repo
        .canonicalize()
        .ok()
        .and_then(|repo| read_snapshot_file(&repo, &package.join("package.json")))
        .and_then(|source| serde_json::from_str::<serde_json::Value>(&source).ok());
    manifest.is_some_and(|manifest| {
        ["dependencies", "devDependencies", "optionalDependencies"]
            .iter()
            .any(|key| manifest[*key]["sequelize-cli"].is_string())
    })
}

fn cli_exports<'tree>(root: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let scopes = BindingScopes::new(root, source);
    let mut references = descendants(root).filter(|node| {
        node.kind() == "identifier"
            && text(*node, source) == "module"
            && scopes.visible("module", *node).is_none()
    });
    let module = references.next()?;
    if references.next().is_some() {
        return None;
    }
    let target = module.parent()?;
    let assignment = target.parent()?;
    if assignment.parent()?.parent()?.kind() != "program" {
        return None;
    }
    if assignment.kind() != "assignment_expression"
        || assignment.child_by_field_name("left") != Some(target)
        || target.kind() != "member_expression"
        || target.child_by_field_name("object") != Some(module)
        || text(target.child_by_field_name("property")?, source) != "exports"
    {
        return None;
    }
    let exports = assignment.child_by_field_name("right")?;
    if exports.kind() != "object" {
        return None;
    }
    let mut profiles = HashSet::new();
    for profile in children(exports).filter(|child| !child.is_extra()) {
        let name = profile.child_by_field_name("key")?;
        let name = match name.kind() {
            "property_identifier" | "number" => text(name, source),
            "string" => string_literal(name, source)?,
            _ => return None,
        };
        if name == "__proto__" || !profiles.insert(name) {
            return None;
        }
    }
    Some(exports)
}

fn tls_findings(path: &str, source: &str, ssl: Node<'_>) -> impl Iterator<Item = AgentFinding> {
    let minimum = || {
        for override_key in ["secureOptions", "secureProtocol", "secureContext"] {
            if literal_property(ssl, override_key, source)?.is_some() {
                return None;
            }
        }
        let value = literal_property(ssl, "minVersion", source)??;
        matches!(string_literal(value, source), Some("TLSv1" | "TLSv1.1"))
            .then(|| MINIMUM.finding(location(path, value, source), Vec::new()))
    };
    let unverified = literal_property(ssl, "rejectUnauthorized", source)
        .flatten()
        .filter(|value| value.kind() == "false")
        .map(|value| CERTIFICATE.finding(location(path, value, source), Vec::new()));
    [unverified, minimum()].into_iter().flatten()
}
