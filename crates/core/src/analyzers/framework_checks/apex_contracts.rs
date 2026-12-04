use tree_sitter::Node;

use super::apex_loops::platform_calls::{Owner, PlatformCalls};
use super::web_cleartext::remote_url;
use super::{children, descendants, location, text, AgentFinding, Rule};

mod named_credentials;
pub(super) use named_credentials::{
    findings as named_credential_findings, RULE as NAMED_CREDENTIAL,
    SETTING as NAMED_CREDENTIAL_SETTING,
};

pub(super) const INSTANCE_URL: Rule = Rule {
    id: "apex-fixed-salesforce-instance-url",
    category: "correctness",
    subcategories: &["correctness.portability"],
    title: "Apex embeds a Salesforce instance URL",
    message: "Use an org-relative path or build the URL from the active org domain so the same code works across Salesforce instances.",
    reference: "https://developer.salesforce.com/docs/atlas.en-us.apexref.meta/apexref/apex_methods_system_url.htm",
};

pub(super) const CLEARTEXT: Rule = Rule {
    id: "apex-http-request-cleartext-endpoint",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Apex HttpRequest is configured with a cleartext endpoint",
    message: "Configure this Salesforce callout with HTTPS or a named credential backed by HTTPS.",
    reference: "https://developer.salesforce.com/docs/atlas.en-us.apexref.meta/apexref/apex_classes_restful_http_httprequest.htm",
};

pub(super) const FIXED_KEY: Rule = Rule {
    id: "apex-crypto-hardcoded-encryption-key",
    category: "security",
    subcategories: &["cryptography.hardcoded-material"],
    title: "Apex Crypto uses a hard-coded encryption key",
    message: "Load the key from protected key storage and keep it out of source code.",
    reference: "https://developer.salesforce.com/docs/atlas.en-us.apexref.meta/apexref/apex_classes_restful_crypto.htm",
};

pub(super) const FIXED_IV: Rule = Rule {
    id: "apex-crypto-hardcoded-initialization-vector",
    title: "Apex Crypto uses a fixed initialization vector",
    message: "Use a fresh IV for encryption and recover the matching IV when decrypting. Consider the managed IV APIs for new ciphertext.",
    ..FIXED_KEY
};

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    platform: &PlatformCalls,
) -> Vec<AgentFinding> {
    if test_path(path) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for node in descendants(root).filter(|node| {
        matches!(node.kind(), "string_literal" | "method_invocation")
            && !node.is_extra()
            && !in_test_scope(*node, source)
    }) {
        if apex_string(node, source).is_some_and(is_instance_url) {
            let mut site = location(path, node, source);
            site.snippet = "Salesforce instance URL literal".into();
            findings.push(INSTANCE_URL.finding(site, vec![]));
        }
        if node.kind() == "method_invocation" {
            findings.extend(cleartext_request(path, source, node, platform));
            crypto_material(path, source, node, platform, &mut findings);
        }
    }
    findings
}

fn cleartext_request(
    path: &str,
    source: &str,
    call: Node<'_>,
    platform: &PlatformCalls,
) -> Option<AgentFinding> {
    if !named(call, "setEndpoint", source) {
        return None;
    }
    let receiver = local_value(call.child_by_field_name("object")?, source)?;
    if receiver.value.kind() != "object_creation_expression"
        || platform.type_owner(receiver.value.child_by_field_name("type")?, source)
            != Some(Owner::HttpRequest)
        || call_arguments(receiver.value)?.next().is_some()
        || children(call).any(|node| node.kind() == "safe_navigation_operator")
    {
        return None;
    }
    let endpoint = local_value(single_argument(call)?, source)?;
    remote_url(apex_string(endpoint.value, source)?, "http")?;
    let mut primary = location(path, call, source);
    primary.snippet = "Salesforce HttpRequest cleartext endpoint".into();
    let mut origin = location(path, receiver.site, source);
    origin.snippet = "Salesforce HttpRequest construction".into();
    let mut related = vec![origin];
    if endpoint.site != endpoint.value {
        let mut endpoint = location(path, endpoint.site, source);
        endpoint.snippet = "Cleartext endpoint declaration".into();
        related.push(endpoint);
    }
    Some(CLEARTEXT.finding(primary, related))
}

fn crypto_material(
    path: &str,
    source: &str,
    call: Node<'_>,
    platform: &PlatformCalls,
    findings: &mut Vec<AgentFinding>,
) {
    if platform.call_owner(call, source) != Some(Owner::Crypto) {
        return;
    }
    let Some(name) = call.child_by_field_name("name") else {
        return;
    };
    let method = text(name, source).to_ascii_lowercase();
    let Some(args) = call_arguments(call) else {
        return;
    };
    let args: Vec<_> = args.collect();
    let (algorithm, key, iv) = match (method.as_str(), args.as_slice()) {
        ("encrypt" | "decrypt", [algorithm, key, iv, _]) => (*algorithm, *key, Some(*iv)),
        ("encryptwithmanagediv" | "decryptwithmanagediv", [algorithm, key, _]) => {
            (*algorithm, *key, None)
        }
        _ => return,
    };
    if !apex_string(algorithm, source).is_some_and(|value| {
        ["AES128", "AES192", "AES256"]
            .iter()
            .any(|name| value.eq_ignore_ascii_case(name))
    }) {
        return;
    }
    for (argument, rule, label) in std::iter::once((key, &FIXED_KEY, "Fixed key declaration"))
        .chain(iv.map(|iv| (iv, &FIXED_IV, "Fixed IV declaration")))
    {
        let Some(binding) = local_value(argument, source) else {
            continue;
        };
        if binding.value.kind() != "method_invocation"
            || platform.call_owner(binding.value, source) != Some(Owner::Blob)
            || !named(binding.value, "valueOf", source)
            || !single_argument(binding.value)
                .and_then(|literal| apex_string(literal, source))
                .is_some_and(|literal| !literal.is_empty())
        {
            continue;
        }
        let mut primary = location(path, binding.site, source);
        primary.snippet = label.into();
        let mut operation = location(path, call, source);
        operation.snippet = "Salesforce Crypto operation".into();
        findings.push(rule.finding(primary, vec![operation]));
    }
}

struct LocalValue<'tree> {
    value: Node<'tree>,
    site: Node<'tree>,
}

fn local_value<'tree>(node: Node<'tree>, source: &str) -> Option<LocalValue<'tree>> {
    let value = unparenthesized(node);
    if value.kind() != "identifier" {
        return Some(LocalValue { value, site: value });
    }
    let name = text(value, source);
    let statement = std::iter::successors(Some(value), |node| node.parent())
        .find(|node| node.parent().is_some_and(|parent| parent.kind() == "block"))?;
    for prior in std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    }) {
        if prior.kind() == "local_variable_declaration" {
            let mut cursor = prior.walk();
            let declaration = prior
                .children_by_field_name("declarator", &mut cursor)
                .find(|declaration| named(*declaration, name, source));
            if let Some(declaration) = declaration {
                return Some(LocalValue {
                    value: unparenthesized(declaration.child_by_field_name("value")?),
                    site: declaration,
                });
            }
        }
        if descendants(prior).any(|node| writes_local(node, name, source)) {
            return None;
        }
    }
    None
}

fn writes_local(node: Node<'_>, name: &str, source: &str) -> bool {
    let field = match node.kind() {
        "assignment_expression" => "left",
        "update_expression" => "operand",
        "variable_declarator" => "name",
        _ => return false,
    };
    node.child_by_field_name(field).is_some_and(|target| {
        target.kind() == "identifier" && text(target, source).eq_ignore_ascii_case(name)
    })
}

fn named(node: Node<'_>, name: &str, source: &str) -> bool {
    node.child_by_field_name("name")
        .is_some_and(|target| text(target, source).eq_ignore_ascii_case(name))
}

fn unparenthesized(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = children(node).find(|child| !child.is_extra()) else {
            break;
        };
        node = inner;
    }
    node
}

fn call_arguments(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra()))
}

fn single_argument(call: Node<'_>) -> Option<Node<'_>> {
    let mut args = call_arguments(call)?;
    let argument = unparenthesized(args.next()?);
    args.next().is_none().then_some(argument)
}

fn apex_string<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    if node.kind() != "string_literal" {
        return None;
    }
    let value = text(node, source).strip_prefix('\'')?.strip_suffix('\'')?;
    (!value.contains('\\')).then_some(value)
}

fn is_instance_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        || remote_url(value, scheme).is_none()
    {
        return false;
    }
    let Some(end) = rest.find(['/', '?', '#']) else {
        return false;
    };
    let (authority, path) = rest.split_at(end);
    if !path.starts_with('/') || path.split(['?', '#']).next() == Some("/") {
        return false;
    }
    let hostname = authority
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if [
        ".my.salesforce.com",
        ".visualforce.com",
        ".visual.force.com",
        ".vf.force.com",
        ".lightning.force.com",
    ]
    .iter()
    .any(|suffix| hostname.ends_with(suffix))
    {
        return true;
    }
    hostname
        .strip_suffix(".salesforce.com")
        .is_some_and(|label| {
            let Some(index) = label.find(|character: char| character.is_ascii_digit()) else {
                return false;
            };
            let (prefix, digits) = label.split_at(index);
            !prefix.is_empty()
                && prefix.bytes().all(|byte| byte.is_ascii_lowercase())
                && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(super) fn test_path(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|file| file.eq_ignore_ascii_case("test.cls"))
        || path.ends_with("Test.cls")
        || path.ends_with("Tests.cls")
        || path
            .split('/')
            .any(|part| part.eq_ignore_ascii_case("test") || part.eq_ignore_ascii_case("tests"))
}

pub(super) fn in_test_scope(node: Node<'_>, source: &str) -> bool {
    std::iter::successors(Some(node), |owner| owner.parent())
        .filter(|owner| matches!(owner.kind(), "class_declaration" | "method_declaration"))
        .filter_map(|owner| children(owner).find(|node| node.kind() == "modifiers"))
        .any(|modifiers| {
            text(modifiers, source)
                .split(|character: char| character.is_ascii_whitespace() || character == '(')
                .any(|word| {
                    word.eq_ignore_ascii_case("@isTest") || word.eq_ignore_ascii_case("testMethod")
                })
        })
}
