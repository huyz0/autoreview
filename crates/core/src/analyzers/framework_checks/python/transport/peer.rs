use tree_sitter::Node;

use super::super::arguments::{argument_at, static_value, Argument};
use super::super::{
    children, parameter_name, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};
use super::{imported, report};

pub(in crate::analyzers::framework_checks::python) const SSH_HOST_KEY: Rule = Rule {
    id: "python-paramiko-unverified-host-key",
    category: "security",
    subcategories: &["network.ssh"],
    title: "Paramiko accepts unknown SSH host keys",
    message: "Load trusted host keys and retain RejectPolicy. Verify a new host key before adding it.",
    reference: "https://docs.paramiko.org/en/stable/api/client.html#paramiko.client.SSHClient.set_missing_host_key_policy",
};

pub(in crate::analyzers::framework_checks::python) const LOGGING_LISTENER: Rule = Rule {
    id: "python-unverified-logging-config-listener",
    subcategories: &["network.authentication"],
    title: "Python starts a logging configuration listener without verification",
    message: "Supply a verifier that rejects unauthenticated configuration data, or load logging configuration through a trusted local path.",
    reference: "https://docs.python.org/3/library/logging.config.html#logging.config.listen",
    ..SSH_HOST_KEY
};

pub(super) fn missing_host_key_policy<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    receiver_factory: &str,
    evidence: Vec<Node<'tree>>,
) -> Option<AgentFinding> {
    if !matches!(
        receiver_factory,
        "paramiko.SSHClient" | "paramiko.client.SSHClient"
    ) {
        return None;
    }
    let Argument::Value(policy) = argument_at(call, 0, "policy", file.source)? else {
        return None;
    };
    let (value, aliases) = static_value(&file.bindings, policy);
    let callee = if value.kind() == "call" {
        value.child_by_field_name("function")?
    } else {
        value
    };
    let resolved = imported(file, callee, |_| false)?;
    if !matches!(
        resolved.name.as_str(),
        "paramiko.AutoAddPolicy"
            | "paramiko.client.AutoAddPolicy"
            | "paramiko.WarningPolicy"
            | "paramiko.client.WarningPolicy"
    ) {
        return None;
    }
    Some(report(
        file,
        &SSH_HOST_KEY,
        call,
        evidence
            .into_iter()
            .chain(std::iter::once(policy))
            .chain(aliases)
            .chain(resolved.import),
        "SSH policy accepts an unknown host key",
        "CWE-295",
    ))
}

pub(super) fn logging_listener<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    receiver_factory: &str,
    factory_call: Node<'tree>,
    mut evidence: Vec<Node<'tree>>,
) -> Option<AgentFinding> {
    if receiver_factory != "logging.config.listen"
        || children(call.child_by_field_name("arguments")?).any(|node| !node.is_extra())
    {
        return None;
    }
    if let Argument::Value(argument) = argument_at(factory_call, 1, "verify", file.source)? {
        let (value, aliases) = static_value(&file.bindings, argument);
        if value.kind() != "none" && !identity_callback(file, value) {
            return None;
        }
        evidence.push(argument);
        evidence.extend(aliases);
    }
    Some(report(
        file,
        &LOGGING_LISTENER,
        call,
        evidence,
        "Unverified logging configuration listener started",
        "CWE-306",
    ))
}

fn identity_callback(file: &PythonBindings<'_, '_>, value: Node<'_>) -> bool {
    if value.kind() != "lambda" {
        return false;
    }
    let Some((parameters, body)) = value
        .child_by_field_name("parameters")
        .zip(value.child_by_field_name("body"))
    else {
        return false;
    };
    let mut parameters = children(parameters).filter(|part| !part.is_extra());
    let Some(name) = parameters.next().and_then(parameter_name) else {
        return false;
    };
    let body = unparenthesized(body);
    parameters.next().is_none()
        && body.kind() == "identifier"
        && text(body, file.source) == text(name, file.source)
}
