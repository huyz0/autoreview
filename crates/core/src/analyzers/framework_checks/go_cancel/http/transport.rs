mod third_party;

pub(in crate::analyzers::framework_checks::go_cancel) use third_party::findings as third_party_findings;
pub(in crate::analyzers::framework_checks) use third_party::RULE as THIRD_PARTY_SEND;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::super::{children, descendants, grpc_target, location, text, Rule};
use super::super::package::{
    declaration_names, local_names, package_alias, package_dot_import, File,
};
use super::super::package_calls::{selector, string};
use super::qualified;

pub(in crate::analyzers::framework_checks) const SEND: Rule = Rule {
    id: "go-http-client-cleartext-request",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go HTTP client sends to a remote plaintext URL",
    message: "Use an HTTPS URL so the HTTP client can verify the remote service and protect the request in transit.",
    reference: "https://pkg.go.dev/net/http#Client",
};

pub(in crate::analyzers::framework_checks) const CONSTRUCT: Rule = Rule {
    id: "go-http-request-constructed-with-cleartext-url",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go constructs an HTTP request with a remote plaintext URL",
    message:
        "Use an HTTPS URL when constructing this request if it will be sent to the remote service.",
    reference: "https://pkg.go.dev/net/http#NewRequestWithContext",
};

pub(in crate::analyzers::framework_checks::go_cancel) fn findings(
    file: &File,
    peers: &[&File],
) -> Vec<AgentFinding> {
    if !file.source.contains("://") {
        return Vec::new();
    }
    let Some(alias) = package_alias(file, "net/http", "http") else {
        return Vec::new();
    };
    let source = &file.source;
    let modified_defaults = peers.iter().any(|peer| has_opaque_http_defaults(peer));
    file.functions()
        .filter(|function| {
            !local_names(*function, source).contains(alias)
                && !declaration_names(*function)
                    .into_iter()
                    .any(|name| text(name, source) == alias)
        })
        .flat_map(|function| {
            descendants(function).filter_map(|call| {
                let (callee, rule, target) =
                    cleartext_call(call, alias, source, modified_defaults)?;
                let mut evidence = location(&file.path, target, source);
                evidence.snippet = "Remote HTTP URL".into();
                Some(rule.finding(location(&file.path, callee, source), vec![evidence]))
            })
        })
        .collect()
}

fn has_opaque_http_defaults(file: &File) -> bool {
    if !file.source.contains("DefaultClient") && !file.source.contains("DefaultTransport") {
        return false;
    }
    if package_dot_import(file, "net/http") {
        return true;
    }
    let Some(alias) = package_alias(file, "net/http", "http") else {
        return false;
    };
    descendants(file.root()).any(|node| {
        let Some((owner, field)) = selector(node, &file.source) else {
            return false;
        };
        if owner != alias || !matches!(field, "DefaultClient" | "DefaultTransport") {
            return false;
        }
        if field == "DefaultTransport" {
            return true;
        }
        // A direct Client method does not expose the pointer as a mutable value.
        let direct_client_call = node.parent().is_some_and(|method| {
            method.kind() == "selector_expression"
                && method.child_by_field_name("operand") == Some(node)
                && matches!(
                    method
                        .child_by_field_name("field")
                        .map(|field| text(field, &file.source)),
                    Some("Get" | "Head" | "Post" | "PostForm" | "Do" | "CloseIdleConnections")
                )
                && method.parent().is_some_and(|call| {
                    call.kind() == "call_expression"
                        && call.child_by_field_name("function") == Some(method)
                })
        });
        !direct_client_call
    })
}

fn cleartext_call<'t>(
    call: Node<'t>,
    alias: &str,
    source: &str,
    modified_defaults: bool,
) -> Option<(Node<'t>, &'static Rule, Node<'t>)> {
    if call.kind() != "call_expression" || call.has_error() {
        return None;
    }
    let callee = unparenthesized(call.child_by_field_name("function")?)?;
    if callee.kind() != "selector_expression" {
        return None;
    }
    let method = text(callee.child_by_field_name("field")?, source);
    let receiver = unparenthesized(callee.child_by_field_name("operand")?)?;
    let package_call = receiver.kind() == "identifier" && text(receiver, source) == alias;
    let (rule, slot, argc) = match method {
        "NewRequest" if package_call => (&CONSTRUCT, 1, 3),
        "NewRequestWithContext" if package_call => (&CONSTRUCT, 2, 4),
        "Get" | "Head" if !modified_defaults => (&SEND, 0, 1),
        "Post" if !modified_defaults => (&SEND, 0, 3),
        "PostForm" if !modified_defaults => (&SEND, 0, 2),
        _ => return None,
    };
    let arguments = call.child_by_field_name("arguments")?;
    let target = unparenthesized(parts(arguments).nth(slot)?)?;
    if parts(arguments).count() != argc
        || parts(arguments).any(|argument| argument.kind() == "variadic_argument")
        || !remote_cleartext_url(&string(target, source)?)
    {
        return None;
    }
    if !package_call && !plain_client(receiver, call, arguments, alias, source) {
        return None;
    }
    Some((callee, rule, target))
}

fn plain_client(
    receiver: Node<'_>,
    call: Node<'_>,
    arguments: Node<'_>,
    alias: &str,
    source: &str,
) -> bool {
    if receiver.kind() != "identifier" {
        return receiver.kind() == "unary_expression" && client_literal(receiver, alias, source);
    }
    let name = text(receiver, source);
    if descendants(arguments).any(|part| part.kind() == "identifier" && text(part, source) == name)
    {
        return false;
    }
    let statement = std::iter::successors(call.parent(), |node| node.parent())
        .take_while(|node| node.kind() != "func_literal")
        .find(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "statement_list")
        });
    let previous = statement
        .filter(|statement| direct_statement_call(*statement, call))
        .and_then(|statement| {
            std::iter::successors(statement.prev_named_sibling(), |node| {
                node.prev_named_sibling()
            })
            .find(|node| node.kind() != "comment")
        });
    let Some(previous) = previous else {
        return false;
    };
    match previous.kind() {
        "short_var_declaration" => {
            let local = previous
                .child_by_field_name("left")
                .and_then(single_expression);
            let value = previous
                .child_by_field_name("right")
                .and_then(single_expression);
            local.is_some_and(|local| local.kind() == "identifier" && text(local, source) == name)
                && value.is_some_and(|value| client_literal(value, alias, source))
        }
        "var_declaration" => single_expression(previous).is_some_and(|spec| {
            if spec.kind() != "var_spec" || spec.child_by_field_name("value").is_some() {
                return false;
            }
            let mut cursor = spec.walk();
            let mut names = spec.children_by_field_name("name", &mut cursor);
            names
                .next()
                .is_some_and(|local| text(local, source) == name)
                && names.next().is_none()
                && spec
                    .child_by_field_name("type")
                    .is_some_and(|ty| qualified(ty, source, alias, "Client"))
        }),
        _ => false,
    }
}

fn direct_statement_call(statement: Node<'_>, call: Node<'_>) -> bool {
    let value = match statement.kind() {
        "assignment_statement"
            if statement
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "=")
                && statement.child_by_field_name("left").is_some_and(|left| {
                    parts(left).all(|target| target.kind() == "identifier")
                }) =>
        {
            statement
                .child_by_field_name("right")
                .and_then(single_expression)
        }
        "short_var_declaration" => statement
            .child_by_field_name("right")
            .and_then(single_expression),
        "expression_statement" => single_expression(statement),
        "return_statement" => single_expression(statement).and_then(|result| {
            if result.kind() == "expression_list" {
                single_expression(result)
            } else {
                Some(result)
            }
        }),
        _ => None,
    };
    value.and_then(unparenthesized) == Some(call)
}

fn client_literal(value: Node<'_>, alias: &str, source: &str) -> bool {
    let inspect = || {
        let mut value = unparenthesized(value)?;
        if value.kind() == "unary_expression"
            && value.child_by_field_name("operator")?.kind() == "&"
        {
            value = unparenthesized(value.child_by_field_name("operand")?)?;
        }
        if value.kind() != "composite_literal"
            || !qualified(value.child_by_field_name("type")?, source, alias, "Client")
        {
            return None;
        }
        parts(value.child_by_field_name("body")?)
            .next()
            .is_none()
            .then_some(())
    };
    inspect().is_some()
}

fn remote_cleartext_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http")
        || value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || byte == b'\\')
        || value.match_indices('%').any(|(index, _)| {
            !value
                .as_bytes()
                .get(index + 1..index + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = if let Some((credentials, endpoint)) = authority.rsplit_once('@') {
        if !credentials
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=:".contains(&byte))
        {
            return false;
        }
        endpoint
    } else {
        authority
    };
    if !host.starts_with('[') && host.bytes().filter(|byte| *byte == b':').count() > 1 {
        return false;
    }
    if !host.contains(':') || host.ends_with(']') {
        return grpc_target::remote_tcp_endpoint(&format!("{host}:80"));
    }
    grpc_target::remote_tcp_endpoint(host)
}

fn unparenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = single_expression(node)?;
    }
    Some(node)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| part.kind() != "comment")
}

fn single_expression(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = parts(node);
    let first = parts.next()?;
    parts.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    use super::{CONSTRUCT, SEND};
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn go_plaintext_http_distinguishes_sending_construction_and_stable_clients() {
        let normal = r#"
package normal
import (
    h "net/http"
    "context"
)
func review(ctx context.Context, transport h.RoundTripper) {
    _, _ = h.Get("http://svc.example/private?token=dont-echo") // send
    _, _ = h.Head(`HTTP://[2001:db8::1]/`) // send
    _, _ = h.PostForm("http://user:private@svc.example/path", nil) // send
    client := &h.Client{}
    _, _ = client.Get("http://svc.example/one") // send
    var zero h.Client
    _, _ = zero.Head("http://svc.example/direct") // send
    _, _ = (&h.Client{}).Get("http://svc.example/inline") // send
    _, _ = h.NewRequest(h.MethodGet, "http://svc.example/", nil) // construct
    _, _ = h.NewRequestWithContext(ctx, h.MethodPost, "http://svc.example:8080/", nil) // construct
    _, _ = h.Get("https://svc.example/")
    _, _ = h.Get("http://localhost:80/")
    _, _ = h.Get("http://[::ffff:127.0.0.1]/")
    _, _ = h.Get("http://svc.example:99999/")
    _, _ = h.Get("http://2001:db8::1:8080/")
    _, _ = h.Get("http://svc.example/path%zz")
    _, _ = h.Get("http:///relative")
    _, _ = h.Get("//svc.example/path")
    _, _ = h.Get("http://svc.example\not-a-normal-uri")
    custom := &h.Client{Transport: transport}
    _, _ = custom.Get("http://svc.example/")
    rebound := &h.Client{}
    rebound.Transport = transport
    _, _ = rebound.Get("http://svc.example/")
    delayed := &h.Client{}
    defer delayed.Get("http://svc.example/")
    delayed.Transport = transport
    concurrent := &h.Client{}
    go concurrent.Get("http://svc.example/")
    concurrent.Transport = transport
}
func unstableAssignment(setup func(*h.Client) int, responses []*h.Response) {
    pending := &h.Client{}
    responses[setup(pending)], _ = pending.Get("http://svc.example/")
}
type local string
func (local) Get() (*h.Response, error) { return nil, nil }
func shadowedType() {
    type h = local
    _, _ = h.Get("http://svc.example/")
}
"#;
        let rewritten = r#"
package modified
import h "net/http"
func rewrite(transport h.RoundTripper) {
    defaultClient := h.DefaultClient
    defaultClient.Transport = transport
    _, _ = h.Get("http://svc.example/")
    client := &h.Client{}
    _, _ = client.Get("http://svc.example/")
    _, _ = h.NewRequest("GET", "http://svc.example/", nil) // construct
}
"#;
        let root = tempfile::tempdir().unwrap();
        let paths: [String; 2] = ["normal/client.go".into(), "modified/client.go".into()];
        for (path, code) in paths.iter().zip([normal, rewritten]) {
            let file = root.path().join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, code).unwrap();
        }
        let expected: Vec<_> = [normal, rewritten]
            .into_iter()
            .zip(&paths)
            .flat_map(|(code, path)| {
                code.lines().enumerate().filter_map(move |(line, text)| {
                    let rule = match text.rsplit_once("// ")?.1 {
                        "send" => SEND.id,
                        "construct" => CONSTRUCT.id,
                        _ => return None,
                    };
                    Some((path.as_str(), line as u32 + 1, rule))
                })
            })
            .collect();
        let findings = run_framework_checks(root.path(), &paths);
        let mut actual: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let rule = finding.source.rule_id.as_deref()?;
                if rule != SEND.id && rule != CONSTRUCT.id {
                    return None;
                }
                let related = finding.related_locations.as_deref().unwrap();
                assert_eq!(related.len(), 1);
                assert_eq!(related[0].snippet, "Remote HTTP URL");
                assert!(!finding.location.snippet.contains("svc.example"));
                Some((
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    rule,
                ))
            })
            .collect();
        actual.sort_unstable();
        let mut expected = expected;
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }
}
