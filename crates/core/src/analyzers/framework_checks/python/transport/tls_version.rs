use tree_sitter::Node;

use super::super::arguments::{argument_at, static_value, Argument};
use super::super::{AgentFinding, PythonBindings, Rule};
use super::{imported, member, report};

pub(in crate::analyzers::framework_checks::python) const OLD_TLS: Rule = Rule {
    id: "python-obsolete-tls-version",
    category: "security",
    subcategories: &["network.tls"],
    title: "Python TLS configuration permits an obsolete protocol version",
    message: "Use a negotiating TLS context with a minimum protocol of TLS 1.2 or higher.",
    reference: "https://docs.python.org/3/library/ssl.html#ssl.SSLContext.minimum_version",
};

pub(super) fn fixed_protocol<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    factory: &str,
    evidence: impl IntoIterator<Item = Node<'tree>>,
) -> Option<AgentFinding> {
    let (position, keyword) = match factory {
        "ssl.SSLContext" | "ssl._create_unverified_context" => (0, "protocol"),
        "ssl.wrap_socket"
            if matches!(
                argument_at(call, 0, "sock", file.source),
                Some(Argument::Value(_))
            ) =>
        {
            (5, "ssl_version")
        }
        "OpenSSL.SSL.Context" => (0, "method"),
        _ => return None,
    };
    let Argument::Value(argument) = argument_at(call, position, keyword, file.source)? else {
        return None;
    };
    old_protocol_setting(file, call, argument, evidence, |name| {
        if factory == "OpenSSL.SSL.Context" {
            matches!(
                name,
                "OpenSSL.SSL.SSLv2_METHOD"
                    | "OpenSSL.SSL.SSLv3_METHOD"
                    | "OpenSSL.SSL.TLSv1_METHOD"
                    | "OpenSSL.SSL.TLSv1_1_METHOD"
            )
        } else {
            matches!(
                name,
                "ssl.PROTOCOL_SSLv2"
                    | "ssl.PROTOCOL_SSLv3"
                    | "ssl.PROTOCOL_TLSv1"
                    | "ssl.PROTOCOL_TLSv1_1"
            )
        }
    })
}

pub(super) fn minimum_version<'tree>(
    file: &PythonBindings<'_, 'tree>,
    assignment: Node<'tree>,
    argument: Node<'tree>,
    factory: &str,
    evidence: Vec<Node<'tree>>,
) -> Option<AgentFinding> {
    if !matches!(
        factory,
        "ssl.SSLContext" | "ssl.create_default_context" | "ssl._create_unverified_context"
    ) {
        return None;
    }
    old_protocol_setting(file, assignment, argument, evidence, |name| {
        matches!(
            name,
            "ssl.TLSVersion.SSLv3" | "ssl.TLSVersion.TLSv1" | "ssl.TLSVersion.TLSv1_1"
        )
    })
}

pub(super) fn openssl_minimum<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    factory: &str,
    evidence: Vec<Node<'tree>>,
) -> Option<AgentFinding> {
    if factory != "OpenSSL.SSL.Context" {
        return None;
    }
    let Argument::Value(argument) = argument_at(call, 0, "version", file.source)? else {
        return None;
    };
    old_protocol_setting(file, call, argument, evidence, |name| {
        matches!(
            name,
            "OpenSSL.SSL.SSL3_VERSION" | "OpenSSL.SSL.TLS1_VERSION" | "OpenSSL.SSL.TLS1_1_VERSION"
        )
    })
}

fn old_protocol_setting<'tree>(
    file: &PythonBindings<'_, 'tree>,
    site: Node<'tree>,
    argument: Node<'tree>,
    evidence: impl IntoIterator<Item = Node<'tree>>,
    is_old: impl Fn(&str) -> bool,
) -> Option<AgentFinding> {
    let (value, aliases) = static_value(&file.bindings, argument);
    let protocol = imported(file, value, |write| {
        member(file, write) == Some("_create_default_https_context")
    })?;
    is_old(&protocol.name).then(|| {
        report(
            file,
            &OLD_TLS,
            site,
            std::iter::once(argument)
                .chain(aliases)
                .chain(evidence)
                .chain(protocol.import),
            "Obsolete SSL or TLS version selected",
            "CWE-327",
        )
    })
}
