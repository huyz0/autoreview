use std::path::Path;

use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, Argument};
use super::bindings::Bindings;
use super::{calls, children, location, text, unparenthesized, AgentFinding, Rule};

pub(super) const HARDCODED_CREDENTIAL: Rule = Rule {
    id: "python-boto3-hardcoded-credential",
    category: "security",
    subcategories: &["credentials.hardcoded"],
    title: "Credential literal passed to Boto3",
    message: "A credential-shaped literal reaches an AWS credential parameter. Use the AWS credential provider chain or a workload role.",
    reference: "https://docs.aws.amazon.com/boto3/latest/guide/credentials.html",
};

#[derive(Clone, Copy)]
pub(super) enum Factory {
    Client,
    Resource,
    Session,
}

fn direct_factory(name: &str) -> Option<Factory> {
    match name {
        "boto3.client" => Some(Factory::Client),
        "boto3.resource" => Some(Factory::Resource),
        "boto3.Session" | "boto3.session.Session" => Some(Factory::Session),
        _ => None,
    }
}

pub(super) fn factory<'tree>(
    bindings: &Bindings<'_, 'tree>,
    callee: Node<'tree>,
    source: &str,
) -> Option<Factory> {
    let callee = origin(bindings, callee);
    if let Some(target) = bindings.resolve(callee) {
        return direct_factory(&target.name);
    }
    let method = text(callee.child_by_field_name("attribute")?, source);
    let receiver = origin(bindings, callee.child_by_field_name("object")?);
    let module = bindings.resolve(receiver)?;
    match (module.name.as_str(), method) {
        ("boto3", "client") => Some(Factory::Client),
        ("boto3", "resource") => Some(Factory::Resource),
        ("boto3" | "boto3.session", "Session") => Some(Factory::Session),
        _ => None,
    }
}

pub(super) fn inspect<'tree>(
    project: &Path,
    path: &str,
    source: &str,
    call: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
    sensitive: &mut crate::analyzers::sensitive_excerpts::SensitiveExcerpts,
) -> Option<AgentFinding> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let kind = if let Some(kind) = factory(bindings, callee, source) {
        Some(kind)
    } else {
        let method = text(callee.child_by_field_name("attribute")?, source);
        let kind = match method {
            "client" => Factory::Client,
            "resource" => Factory::Resource,
            _ => return None,
        };
        let receiver = callee.child_by_field_name("object")?;
        let session = origin(bindings, receiver);
        if session.kind() != "call" {
            return None;
        }
        let session_factory = factory(bindings, session.child_by_field_name("function")?, source)?;
        matches!(session_factory, Factory::Session).then_some(kind)
    }?;
    if calls::local_module(project, path, "boto3.Session") {
        return None;
    }
    let offset = match kind {
        Factory::Client | Factory::Resource => 6,
        Factory::Session => 0,
    };
    let mut literals = Vec::new();
    for (index, keyword) in [
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
    ]
    .into_iter()
    .enumerate()
    {
        let Some(Argument::Value(argument)) = argument_at(call, offset + index, keyword, source)
        else {
            continue;
        };
        let value = origin(bindings, argument);
        let fragments;
        let literal = if value.kind() == "concatenated_string" {
            fragments = children(value)
                .filter(|part| !part.is_extra())
                .map(|part| plain_string(part, source))
                .collect::<Option<String>>();
            fragments.as_deref()
        } else {
            plain_string(value, source)
        };
        if literal.is_some_and(|literal| credential_shape(index, literal)) {
            let mut related = location(path, value, source);
            sensitive.add(path, related.range);
            related.snippet = format!("{keyword} = [redacted]");
            literals.push(related);
        }
    }
    if literals.is_empty() {
        return None;
    }
    let mut anchor = location(path, call, source);
    anchor.snippet = "Boto3 call with a credential literal [redacted]".into();
    let mut finding = HARDCODED_CREDENTIAL.finding(anchor, literals);
    finding
        .meta
        .get_or_insert_with(Default::default)
        .insert("cwe".into(), serde_json::json!(["CWE-798"]));
    Some(finding)
}

fn origin<'tree>(bindings: &Bindings<'_, 'tree>, node: Node<'tree>) -> Node<'tree> {
    let mut value = unparenthesized(node);
    while value.kind() == "identifier" {
        let Some((initializer, _)) = bindings.value_with_module_scope(value) else {
            break;
        };
        value = initializer;
    }
    value
}

fn credential_shape(index: usize, literal: &str) -> bool {
    let shaped = match index {
        0 => {
            literal.len() == 20
                && ["AKIA", "ASIA"]
                    .into_iter()
                    .any(|prefix| literal.starts_with(prefix))
                && literal
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        }
        1 => literal.len() == 40,
        _ => literal.len() >= 32,
    };
    if !shaped {
        return false;
    }
    let mut symbols = [false; 128];
    for byte in literal.bytes() {
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')) {
            return false;
        }
        symbols[usize::from(byte)] = true;
    }
    symbols.into_iter().filter(|seen| *seen).count() >= 8
}
