use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, descendants, location, string_literal, BindingWrites, NodeCalls, Rule};
use crate::analyzers::framework_checks::web::{is_function, node_calls::unparenthesized};

pub(super) const MODULES: &[&str] = &["node:crypto", "crypto"];

pub(super) const RULE: Rule = Rule {
    id: "node-decipher-returns-before-aead-final",
    category: "security",
    subcategories: &["crypto.authenticated-encryption"],
    title: "Node decipher returns plaintext before AEAD verification",
    message: "Complete decipher.final() successfully before returning any plaintext from update().",
    reference: "https://nodejs.org/api/crypto.html#decipherupdatedata-inputencoding-outputencoding",
};

pub(in crate::analyzers::framework_checks) const TAG_LENGTH_SETTING: &str =
    "artifactChecks.nodeGcmExplicitTagLengthPaths";

pub(in crate::analyzers::framework_checks) const EXPLICIT_TAG_LENGTH: Rule = Rule {
    id: "node-gcm-explicit-tag-length-required",
    title: "Selected AES-GCM decipher omits an explicit authentication tag length",
    message: "Set authTagLength to the required authentication tag length in bytes.",
    reference: "https://nodejs.org/api/crypto.html#cryptocreatedecipherivalgorithm-key-iv-options",
    ..RULE
};

pub(in crate::analyzers::framework_checks) fn inspect_tag_length(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if root.has_error()
        || !source.contains("setAuthTag")
        || !MODULES.iter().any(|module| source.contains(module))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let mut reported = HashSet::new();
    descendants(root)
        .filter_map(|setter| {
            let (receiver, "setAuthTag") = member_call(&calls, setter)? else {
                return None;
            };
            if arguments(setter)?.len() != 1 {
                return None;
            }
            let binding = calls.unique_binding(receiver)?;
            if writes.member_changed(binding, |_| true) {
                return None;
            }
            let create = unparenthesized(calls.stable_initializer(receiver, &writes)?)?;
            if calls.stable_api_method(create, MODULES, &writes)?.1 != "createDecipheriv" {
                return None;
            }
            let [algorithm, _, _] = arguments(create)?[..] else {
                return None;
            };
            let algorithm = calls.string_value(algorithm, &writes)?;
            if !matches!(
                string_literal(algorithm, source)?,
                "aes-128-gcm" | "aes-192-gcm" | "aes-256-gcm"
            ) || !reported.insert(create.id())
            {
                return None;
            }
            let mut site = location(path, create, source);
            site.snippet = "AES-GCM createDecipheriv without explicit authTagLength".into();
            Some(EXPLICIT_TAG_LENGTH.finding(site, Vec::new()))
        })
        .collect()
}

pub(super) fn inspect<'tree>(
    path: &str,
    source: &str,
    root: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Vec<AgentFinding> {
    descendants(root)
        .filter(|node| node.kind() == "return_statement" && !node.has_error())
        .filter_map(|node| returns_before_final(path, source, node, calls, writes))
        .collect()
}

fn returns_before_final<'tree>(
    path: &str,
    source: &str,
    site: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let body = site
        .parent()?
        .parent()
        .filter(|function| is_function(*function))?
        .child_by_field_name("body")?;
    if site.parent() != Some(body) || body.has_error() {
        return None;
    }
    let result = unparenthesized(single_child(site)?)?;
    let (update, intermediate) = if result.kind() == "identifier" {
        let update = unparenthesized(calls.const_initializer(result)?)?;
        (update, Some(local_const(update, body)?))
    } else {
        (result, None)
    };
    let (decoder, method) = member_call(calls, update)?;
    if method != "update" || decoder.kind() != "identifier" {
        return None;
    }
    let binding = calls.unique_reference_binding(decoder)?;
    if writes.member_changed(binding, |_| true) {
        return None;
    }
    let create = calls.const_initializer(decoder)?;
    let declaration = local_const(create, body)?;
    if calls.stable_api_method(create, MODULES, writes)?.1 != "createDecipheriv" {
        return None;
    }
    let args = arguments(create)?;
    if !(3..=4).contains(&args.len()) {
        return None;
    }
    let algorithm = calls.string_value(*args.first()?, writes)?;
    if !matches!(
        string_literal(algorithm, source)?,
        "aes-128-gcm" | "aes-192-gcm" | "aes-256-gcm" | "chacha20-poly1305"
    ) || !(1..=3).contains(&arguments(update)?.len())
    {
        return None;
    }

    let mut statements = children(body)
        .filter(|node| node.kind() != "comment")
        .skip_while(|node| *node != declaration)
        .skip(1);
    let tag = statements.next()?;
    let call = (tag.kind() == "expression_statement").then(|| single_child(tag))??;
    let (owner, method) = member_call(calls, call)?;
    if method != "setAuthTag"
        || calls.unique_reference_binding(owner) != Some(binding)
        || arguments(call)?.len() != 1
    {
        return None;
    }
    if let Some(intermediate) = intermediate {
        if statements.next()? != intermediate {
            return None;
        }
    }
    if statements.next()? != site {
        return None;
    }
    let mut related = vec![
        location(path, create, source),
        location(path, call, source),
        location(path, update, source),
    ];
    if !create.byte_range().contains(&algorithm.start_byte()) {
        related.push(location(path, algorithm, source));
    }
    Some(RULE.finding(location(path, site, source), related))
}

fn member_call<'tree, 'source>(
    calls: &NodeCalls<'tree, 'source>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, &'source str)> {
    if call.kind() != "call_expression" {
        return None;
    }
    let member = call.child_by_field_name("function")?;
    let (receiver, method) = calls.member(member)?;
    (member.kind() == "member_expression"
        && children(member).all(|node| node.kind() != "optional_chain")
        && children(call).all(|node| node.kind() != "optional_chain"))
    .then_some((receiver, method))
}

fn local_const<'tree>(value: Node<'tree>, body: Node<'tree>) -> Option<Node<'tree>> {
    let binding = value.parent()?;
    let declaration = binding.parent()?;
    (binding.kind() == "variable_declarator"
        && binding.child_by_field_name("value") == Some(value)
        && declaration.kind() == "lexical_declaration"
        && declaration
            .child(0)
            .is_some_and(|token| token.kind() == "const")
        && declaration.parent() == Some(body)
        && single_child(declaration) == Some(binding))
    .then_some(declaration)
}

fn single_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut elements = children(node).filter(|node| node.kind() != "comment");
    let first = elements.next()?;
    elements.next().is_none().then_some(first)
}

fn arguments(call: Node<'_>) -> Option<Vec<Node<'_>>> {
    let args = children(call.child_by_field_name("arguments")?)
        .filter(|node| node.kind() != "comment")
        .collect::<Vec<_>>();
    args.iter()
        .all(|argument| argument.kind() != "spread_element")
        .then_some(args)
}
