use tree_sitter::Node;

use super::{children, descendants, location, text, AgentFinding, Rule};

pub(super) const DISCARDED_NONCE_CHECK: Rule = Rule {
    id: "wp-csrf-audit",
    category: "security",
    subcategories: &["web.csrf"],
    title: "WordPress AJAX nonce check discards its result",
    message: "Passing false as the third argument lets the AJAX callback continue when nonce verification fails. Keep WordPress's default failure handling or reject a false result before performing the protected action.",
    reference: "https://developer.wordpress.org/reference/functions/check_ajax_referer/",
};

const CHECK: &str = "check_ajax_referer";

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !path
        .split('/')
        .zip(path.split('/').skip(1))
        .any(|parts| parts == ("wp-content", "plugins"))
    {
        return Vec::new();
    }

    let shadowed = descendants(root).any(|node| match node.kind() {
        "function_definition" => node
            .child_by_field_name("name")
            .is_some_and(|name| text(name, source).eq_ignore_ascii_case(CHECK)),
        "namespace_use_declaration" => imports_nonce_check(node, source),
        _ => false,
    });
    descendants(root)
        .filter(|node| node.kind() == "expression_statement")
        .filter_map(|statement| {
            let call = unwrap_expression(expression_child(statement)?);
            if call.kind() != "function_call_expression" {
                return None;
            }
            let function = text(call.child_by_field_name("function")?, source);
            let global = function
                .strip_prefix('\\')
                .is_some_and(|name| name.eq_ignore_ascii_case(CHECK));
            if !global && (shadowed || !function.eq_ignore_ascii_case(CHECK)) {
                return None;
            }

            let arguments = call.child_by_field_name("arguments")?;
            let mut arguments = children(arguments).filter(|node| !node.is_extra());
            positional_argument(arguments.next()?)?;
            positional_argument(arguments.next()?)?;
            let stop = unwrap_expression(positional_argument(arguments.next()?)?);
            if arguments.next().is_some()
                || stop.kind() != "boolean"
                || !text(stop, source).eq_ignore_ascii_case("false")
            {
                return None;
            }
            Some(DISCARDED_NONCE_CHECK.finding(location(path, call, source), Vec::new()))
        })
        .collect()
}

fn expression_child(node: Node<'_>) -> Option<Node<'_>> {
    children(node).find(|child| !child.is_extra())
}

fn unwrap_expression(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "parenthesized_expression" | "error_suppression_expression"
    ) {
        let Some(inner) = expression_child(node) else {
            break;
        };
        node = inner;
    }
    node
}

fn positional_argument(argument: Node<'_>) -> Option<Node<'_>> {
    if argument.kind() != "argument"
        || argument.child_by_field_name("name").is_some()
        || argument.child_by_field_name("reference_modifier").is_some()
    {
        return None;
    }
    let value = expression_child(argument)?;
    (!matches!(value.kind(), "variadic_unpacking" | "argument_placeholder")).then_some(value)
}

fn imports_nonce_check(declaration: Node<'_>, source: &str) -> bool {
    let is_function = |node: Node<'_>| {
        node.child_by_field_name("type")
            .is_some_and(|kind| kind.kind() == "function")
    };
    descendants(declaration)
        .filter(|node| node.kind() == "namespace_use_clause")
        .filter(|clause| is_function(declaration) || is_function(*clause))
        .any(|clause| {
            clause
                .child_by_field_name("alias")
                .or_else(|| expression_child(clause))
                .is_some_and(|name| {
                    text(name, source)
                        .rsplit('\\')
                        .next()
                        .is_some_and(|name| name.eq_ignore_ascii_case(CHECK))
                })
        })
}
