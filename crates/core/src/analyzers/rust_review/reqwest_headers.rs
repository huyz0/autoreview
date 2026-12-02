use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::syntax::{arguments, attributes, descendants, direct_result_call, method_call, Source};
use super::{Review, RustReviewRule};

pub(super) const RULE: RustReviewRule = RustReviewRule {
    id: "rust-reqwest-authorization-header-not-sensitive",
    category: "security",
    severity: Severity::Low,
    semantic: false,
    title: "Reqwest Authorization header value is not marked sensitive",
    message: "Call HeaderValue::set_sensitive(true) on the Authorization value before adding it to the header map. The flag masks the value in Debug output and informs components that handle sensitive headers.",
    reference: "https://docs.rs/reqwest/latest/reqwest/header/struct.HeaderValue.html#method.set_sensitive",
    cwe: Some("CWE-532"),
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, call: Node<'t>) {
    let source = &review.source;
    let Some((map, method)) = method_call(call) else {
        return;
    };
    if !matches!(source.text(method), "insert" | "append") {
        return;
    }
    let mut args = arguments(call);
    let (Some(key), Some(value), None) = (args.next(), args.next(), args.next()) else {
        return;
    };
    if !is_authorization(source, key) {
        return;
    }
    if let Some((constructor, last_reset)) = prove_unmasked(source, call, map, value) {
        let mut evidence = vec![constructor];
        evidence.extend(last_reset);
        review.report_related(&RULE, method, &evidence);
    }
}

fn prove_unmasked<'t>(
    source: &Source<'t, '_>,
    call: Node<'t>,
    map: Node<'t>,
    value: Node<'t>,
) -> Option<(Node<'t>, Option<Node<'t>>)> {
    let statement = call.parent()?;
    let valid_statement = statement.kind() == "expression_statement"
        || statement.kind() == "let_declaration"
            && statement.child_by_field_name("value") == Some(call);
    if !valid_statement || attributes(statement).next().is_some() {
        return None;
    }
    let block = statement
        .parent()
        .filter(|parent| parent.kind() == "block")?;
    let map = source.local_binding(map)?;
    let value = source.local_binding(value)?;
    if map.parent() != Some(block)
        || value.parent() != Some(block)
        || [map, value]
            .into_iter()
            .any(|declaration| attributes(declaration).next().is_some())
    {
        return None;
    }

    let map_initializer = map.child_by_field_name("value")?;
    match (
        call_path(source, map_initializer)?.as_str(),
        arguments(map_initializer).count(),
    ) {
        ("reqwest::header::HeaderMap::new", 0)
        | ("reqwest::header::HeaderMap::with_capacity", 1) => {}
        _ => return None,
    }
    let initializer = value.child_by_field_name("value")?;
    let wrapped = direct_result_call(source, initializer);
    let initializer = wrapped.unwrap_or(initializer);
    let returns_result = match call_path(source, initializer)?.as_str() {
        "reqwest::header::HeaderValue::from_static" => false,
        "reqwest::header::HeaderValue::from_str"
        | "reqwest::header::HeaderValue::from_bytes"
        | "reqwest::header::HeaderValue::from_maybe_shared" => true,
        _ => return None,
    };
    if returns_result != wrapped.is_some() || arguments(initializer).count() != 1 {
        return None;
    }

    let uses = |declaration| {
        std::iter::successors(statement.prev_named_sibling(), |node| {
            node.prev_named_sibling()
        })
        .take_while(move |node| *node != declaration)
        .filter(move |node| refers_to(source, *node, declaration))
    };
    for prior in uses(map) {
        let (invocation, operation) = direct_mutation(source, prior, map)?;
        if !matches!(source.text(operation), "insert" | "append" | "remove")
            || arguments(invocation).any(|argument| refers_to(source, argument, map))
        {
            return None;
        }
    }

    let mut last = None;
    for prior in uses(value) {
        let (invocation, operation) = direct_mutation(source, prior, value)?;
        if source.text(operation) != "set_sensitive" {
            return None;
        }
        let mut args = arguments(invocation);
        let argument = args.next()?;
        if args.next().is_some() || refers_to(source, argument, value) {
            return None;
        }
        last.get_or_insert((argument, operation));
    }
    let reset = match last {
        Some((argument, method))
            if argument.kind() == "boolean_literal" && source.text(argument) == "false" =>
        {
            Some(method)
        }
        Some(_) => return None,
        None => None,
    };
    Some((initializer.child_by_field_name("function")?, reset))
}

fn is_authorization<'t>(source: &Source<'t, '_>, key: Node<'t>) -> bool {
    source.external_path(key).as_deref() == Some("reqwest::header::AUTHORIZATION")
        || (key.kind() == "string_literal"
            && serde_json::from_str::<String>(source.text(key))
                .is_ok_and(|name| name.eq_ignore_ascii_case("authorization")))
}

fn direct_mutation<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
    declaration: Node<'t>,
) -> Option<(Node<'t>, Node<'t>)> {
    if statement.kind() != "expression_statement" || attributes(statement).next().is_some() {
        return None;
    }
    let call = statement.named_child(0)?;
    let (receiver, method) = method_call(call)?;
    (source.local_binding(receiver) == Some(declaration)).then_some((call, method))
}

fn refers_to<'t>(source: &Source<'t, '_>, root: Node<'t>, declaration: Node<'t>) -> bool {
    std::iter::once(root)
        .chain(descendants(root))
        .any(|node| source.local_binding(node) == Some(declaration))
}

#[cfg(test)]
mod tests {
    use super::super::analyze_file;
    use super::RULE;

    #[test]
    fn reqwest_reports_unmasked_authorization_values_without_echoing_them() {
        let source = r#"
use reqwest::header::{HeaderMap as Map, HeaderValue as Value, AUTHORIZATION as AUTH};
fn headers(flag: bool) {
    let mut headers = Map::new();
    let mut value = Value::from_static("fixture-value-private");
    value.set_sensitive(true);
    value.set_sensitive(false);
    headers.insert(AUTH, value); // report

    let value = Value::from_bytes(b"fixture-value-private").unwrap();
    headers.append("Authorization", value); // report

    let mut value = Value::from_static("fixture-value-private");
    value.set_sensitive(true);
    headers.insert("Authorization", value);

    let mut value = Value::from_static("fixture-value-private");
    value.set_sensitive(flag);
    headers.insert("Authorization", value);

    let mut value = Value::from_static("fixture-value-private");
    replace_value(&mut value);
    headers.insert("Authorization", value);

    let value = Value::from_static("fixture-value-private");
    headers.insert("X-Request-Id", value);
}
"#;
        let findings = analyze_file("headers.rs", source);
        let actual: Vec<_> = findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .map(|finding| {
                let related = finding.related_locations.as_ref().unwrap();
                assert!(related
                    .iter()
                    .all(|site| !site.snippet.contains("fixture-value-private")));
                assert!(!finding.location.snippet.contains("fixture-value-private"));
                (finding.location.range.start_line, related.len())
            })
            .collect();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("// report"))
            .zip([2, 1])
            .map(|((offset, _), count)| ((offset + 1) as u32, count))
            .collect();
        assert_eq!(actual, expected);
    }
}
