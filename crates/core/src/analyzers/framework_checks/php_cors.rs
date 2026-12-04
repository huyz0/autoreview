use tree_sitter::Node;

use super::{children, descendants, location, text, AgentFinding, Rule, Severity};

pub(super) const WILDCARD_ORIGIN: Rule = Rule {
    id: "php-permissive-cors-wildcard-origin",
    category: "security",
    subcategories: &["web.cors"],
    title: "Review wildcard PHP CORS origin",
    message: "This declaration sets Access-Control-Allow-Origin to *. That permits any origin to read responses to noncredentialed browser requests. Public resources may intentionally allow this; review whether this endpoint returns data that should be restricted. Browsers do not permit credentialed CORS responses with a wildcard origin.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source
        .to_ascii_lowercase()
        .contains("access-control-allow-origin")
    {
        return Vec::new();
    }
    let has_namespaced_header = descendants(root).any(|node| {
        node.kind() == "function_definition"
            && node
                .child_by_field_name("name")
                .is_some_and(|name| text(name, source).eq_ignore_ascii_case("header"))
    });
    let has_function_import = descendants(root)
        .filter(|node| node.kind() == "namespace_use_declaration")
        .any(|declaration| {
            is_function_import(declaration, source)
                || descendants(declaration)
                    .filter(|node| node.kind() == "namespace_use_clause")
                    .any(|clause| is_function_import(clause, source))
        });

    descendants(root)
        .filter(|node| node.kind() == "function_call_expression")
        .filter_map(|call| {
            let function = call.child_by_field_name("function")?;
            let function_name = text(function, source).trim();
            let explicitly_global = function_name.starts_with('\\');
            if !function_name
                .trim_start_matches('\\')
                .eq_ignore_ascii_case("header")
                || (!explicitly_global && (has_namespaced_header || has_function_import))
            {
                return None;
            }
            let arguments = children(call.child_by_field_name("arguments")?)
                .filter(|argument| argument.kind() == "argument")
                .collect::<Vec<_>>();
            if !(1..=3).contains(&arguments.len()) {
                return None;
            }
            let header = literal_argument(arguments[0], source)?;
            let (name, value) = header.split_once(':')?;
            if !name.eq_ignore_ascii_case("Access-Control-Allow-Origin") || value.trim() != "*" {
                return None;
            }
            let mut finding = WILDCARD_ORIGIN.finding(location(path, call, source), Vec::new());
            finding.severity = Severity::Low;
            Some(finding)
        })
        .collect()
}

fn is_function_import(node: Node<'_>, source: &str) -> bool {
    node.child_by_field_name("type")
        .is_some_and(|kind| text(kind, source).eq_ignore_ascii_case("function"))
}

pub(super) fn literal_argument<'source>(argument: Node<'_>, source: &'source str) -> Option<&'source str> {
    if argument.child_by_field_name("name").is_some() {
        return None;
    }
    let values = children(argument).collect::<Vec<_>>();
    let [value] = values.as_slice() else {
        return None;
    };
    let mut value = *value;
    while value.kind() == "parenthesized_expression" {
        let children = children(value).collect::<Vec<_>>();
        let [inner] = children.as_slice() else {
            return None;
        };
        value = *inner;
    }
    if !matches!(value.kind(), "string" | "encapsed_string") {
        return None;
    }
    let raw = text(value, source).trim();
    let quote = raw.chars().next()?;
    if !matches!(quote, '\'' | '"') || !raw.ends_with(quote) {
        return None;
    }
    let contents = raw.get(1..raw.len().checked_sub(1)?)?;
    (!contents.contains('\\') && (quote == '\'' || !contents.contains('$'))).then_some(contents)
}
