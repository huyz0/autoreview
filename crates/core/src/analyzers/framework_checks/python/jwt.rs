use tree_sitter::Node;

use super::arguments::{argument_at, literal_has_content, plain_string, static_value, Argument};
use super::bindings::Target;
use super::{
    children, descendants, location, scopes, text, unparenthesized, AgentFinding, PythonBindings,
    Rule, Scope,
};

pub(super) const SIGNATURE_DISABLED: Rule = Rule {
    id: "python-pyjwt-signature-verification-disabled",
    category: "security",
    subcategories: &["authentication.token-validation"],
    title: "PyJWT decodes a token with signature verification disabled",
    message: "Verify the signature with a trusted key and configured algorithms before relying on token claims.",
    reference: "https://pyjwt.readthedocs.io/en/stable/api.html#jwt.types.Options.verify_signature",
};

pub(super) const UNSIGNED_TOKEN: Rule = Rule {
    id: "python-pyjwt-unsigned-token",
    title: "PyJWT creates an unsigned token",
    message: "Sign tokens that recipients will trust. Configure the signing algorithm and keep the key outside source code.",
    reference: "https://pyjwt.readthedocs.io/en/stable/api.html#jwt.encode",
    ..SIGNATURE_DISABLED
};

pub(super) const HARDCODED_KEY: Rule = Rule {
    id: "python-pyjwt-hardcoded-signing-key",
    subcategories: &["credentials.hardcoded"],
    title: "PyJWT signs a token with a key literal",
    message: "Load the signing key from an approved secret source. Rotate any active key that was committed.",
    reference: "https://pyjwt.readthedocs.io/en/stable/api.html#jwt.encode",
    ..SIGNATURE_DISABLED
};

pub(super) const PASSWORD_CLAIM: Rule = Rule {
    id: "python-pyjwt-password-in-payload",
    subcategories: &["credentials.exposure"],
    title: "PyJWT includes a password in a token payload",
    message: "Keep passwords out of token claims. Signing protects integrity and leaves the payload readable.",
    reference: "https://pyjwt.readthedocs.io/en/stable/api.html#jwt.encode",
    ..SIGNATURE_DISABLED
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &Target<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    match target.name.as_str() {
        "jwt.decode"
        | "jwt.api_jwt.decode"
        | "jwt.decode_complete"
        | "jwt.api_jwt.decode_complete" => {
            if let Some(disabled) = signature_disabled(file, call, target) {
                findings.push(disabled);
            }
        }
        "jwt.encode" | "jwt.api_jwt.encode" => inspect_encode(file, call, target, findings),
        _ => {}
    }
}

fn signature_disabled<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &Target<'tree>,
) -> Option<AgentFinding> {
    let Argument::Value(options) = argument_at(call, 3, "options", file.source)? else {
        return None;
    };
    let (options, mut declarations) = dictionary_origin(file, options, call.end_byte())?;
    let value = dictionary_value(options, "verify_signature", file.source)??;
    let (setting, aliases) = static_value(&file.bindings, value);
    declarations.extend(aliases);
    (setting.kind() == "false").then(|| {
        redacted_finding(
            file,
            &SIGNATURE_DISABLED,
            call,
            value,
            declarations,
            target,
            "CWE-347",
        )
    })
}

fn inspect_encode<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &Target<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let unsigned = unsigned_algorithm(file, call);
    if let Some((algorithm, declarations)) = unsigned {
        findings.push(redacted_finding(
            file,
            &UNSIGNED_TOKEN,
            call,
            algorithm,
            declarations,
            target,
            "CWE-345",
        ));
    } else if let Some(finding) = hardcoded_key(file, call, target) {
        findings.push(finding);
    }
    if let Some(finding) = password_claim(file, call, target) {
        findings.push(finding);
    }
}

fn unsigned_algorithm<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
    // PyJWT takes the algorithm from the JOSE header when it has an alg entry.
    if let Argument::Value(headers) = argument_at(call, 3, "headers", file.source)? {
        if unparenthesized(headers).kind() != "none" {
            let (headers, mut declarations) = dictionary_origin(file, headers, call.end_byte())?;
            if let Some(algorithm) = dictionary_value(headers, "alg", file.source)? {
                let (value, aliases) = static_value(&file.bindings, algorithm);
                declarations.extend(aliases);
                if value.kind() != "none" {
                    return (plain_string(value, file.source) == Some("none"))
                        .then_some((algorithm, declarations));
                }
            }
        }
    }
    let Argument::Value(algorithm) = argument_at(call, 2, "algorithm", file.source)? else {
        return None;
    };
    let (value, mut declarations) = static_value(&file.bindings, algorithm);
    if plain_string(value, file.source) == Some("none") {
        return Some((algorithm, declarations));
    }
    if value.kind() != "none" {
        return None;
    }
    // An explicit None uses the unsigned algorithm unless the key supplies an algorithm.
    let Argument::Value(key) = argument_at(call, 1, "key", file.source)? else {
        return None;
    };
    let (key, aliases) = static_value(&file.bindings, key);
    declarations.extend(aliases);
    (key.kind() == "none").then_some((algorithm, declarations))
}

fn hardcoded_key<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &Target<'tree>,
) -> Option<AgentFinding> {
    let Argument::Value(key) = argument_at(call, 1, "key", file.source)? else {
        return None;
    };
    let (value, declarations) = static_value(&file.bindings, key);
    (literal_has_content(value, file.source) == Some(true)).then(|| {
        redacted_finding(
            file,
            &HARDCODED_KEY,
            call,
            key,
            declarations,
            target,
            "CWE-798",
        )
    })
}

fn password_claim<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &Target<'tree>,
) -> Option<AgentFinding> {
    let Argument::Value(payload) = argument_at(call, 0, "payload", file.source)? else {
        return None;
    };
    let (payload, declarations) = dictionary_origin(file, payload, call.end_byte())?;
    let password = dictionary_value(payload, "password", file.source)??;
    let (value, _) = static_value(&file.bindings, password);
    (value.kind() != "none" && literal_has_content(value, file.source) != Some(false)).then(|| {
        redacted_finding(
            file,
            &PASSWORD_CLAIM,
            call,
            password,
            declarations,
            target,
            "CWE-522",
        )
    })
}

fn dictionary_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    until: usize,
) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
    let mut value = unparenthesized(value);
    let mut declarations = Vec::new();
    while value.kind() == "identifier" {
        let (body, _) = scopes(value)
            .next()
            .filter(|(_, scope)| matches!(scope, Scope::Function(_)))?;
        let name = text(value, file.source);
        if descendants(body).any(|node| {
            node.kind() == "identifier"
                && node.start_byte() < until
                && text(node, file.source) == name
                && scopes(node)
                    .find(|(_, scope)| matches!(scope, Scope::Function(_) | Scope::Lambda))
                    .is_some_and(|(scope, _)| scope != body)
        }) {
            return None;
        }
        let (initializer, declaration) = file
            .bindings
            .private_local_binding(value, until)
            .or_else(|| file.bindings.preceding_assignment(value, until))?;
        declarations.push(declaration);
        value = initializer;
    }
    (value.kind() == "dictionary").then_some((value, declarations))
}

fn dictionary_value<'tree>(
    dictionary: Node<'tree>,
    field: &str,
    source: &str,
) -> Option<Option<Node<'tree>>> {
    for pair in children(dictionary).rev().filter(|node| !node.is_extra()) {
        // Unknown keys or unpacks can override the field.
        let key = plain_string(pair.child_by_field_name("key")?, source)?;
        if key == field {
            return Some(Some(pair.child_by_field_name("value")?));
        }
    }
    Some(None)
}

fn redacted_finding(
    file: &PythonBindings<'_, '_>,
    rule: &Rule,
    call: Node<'_>,
    value: Node<'_>,
    declarations: Vec<Node<'_>>,
    target: &Target<'_>,
    cwe: &str,
) -> AgentFinding {
    let mut anchor = location(file.path, call, file.source);
    anchor.snippet = format!("{} [redacted]", rule.title);
    let mut related = location(file.path, value, file.source);
    related.snippet = "Selected argument [redacted]".into();
    let mut evidence = vec![related];
    evidence.extend(declarations.into_iter().map(|node| {
        let mut declaration = location(file.path, node, file.source);
        declaration.snippet = "Argument value defined here [redacted]".into();
        declaration
    }));
    evidence.extend(
        target
            .import
            .map(|node| location(file.path, node, file.source)),
    );
    let mut finding = rule.finding(anchor, evidence);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!([cwe]));
    }
    finding
}
