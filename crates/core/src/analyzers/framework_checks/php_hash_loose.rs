use tree_sitter::Node;

use super::{children, descendants, digest_policy::is_224_algorithm, location, php_cors::literal_argument, text, AgentFinding, Rule};

pub(super) const LOOSE_HASH_EQUALITY: Rule = Rule {
    id: "md5-loose-equality",
    category: "security",
    subcategories: &["cryptography.hash-comparison"],
    title: "PHP hash value is compared with loose equality",
    message: "Loose equality can coerce hash strings during comparison. Use strict equality after validating the expected value and representation.",
    reference: "https://www.php.net/manual/en/language.operators.comparison.php",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let shadowed = shadowed_hash_functions(root, source);
    descendants(root)
        .filter(|node| node.kind() == "binary_expression")
        .filter_map(|comparison| {
            let operator = text(comparison.child_by_field_name("operator")?, source);
            if !matches!(operator, "==" | "!=" | "<>") {
                return None;
            }
            let left = comparison.child_by_field_name("left")?;
            let right = comparison.child_by_field_name("right")?;
            if hash_expression(left, source, &shadowed)
                || hash_expression(right, source, &shadowed)
            {
                return Some(LOOSE_HASH_EQUALITY.finding(
                    location(path, comparison, source),
                    Vec::new(),
                ));
            }
            let scope = nearest_scope(comparison)?;
            let candidate = variable_name(left, source)
                .filter(|name| local_hash_assignment(scope, comparison, name, source, &shadowed))
                .or_else(|| {
                    variable_name(right, source).filter(|name| {
                        local_hash_assignment(scope, comparison, name, source, &shadowed)
                    })
                });
            candidate.map(|_| {
                LOOSE_HASH_EQUALITY.finding(location(path, comparison, source), Vec::new())
            })
        })
        .collect()
}

pub(super) fn digest_224_sites<'tree>(root: Node<'tree>, source: &str) -> Vec<Node<'tree>> {
    let shadowed = shadowed_hash_functions(root, source);
    descendants(root)
        .filter(|node| node.kind() == "function_call_expression" && !node.has_error())
        .filter_map(|node| {
            let name = text(node.child_by_field_name("function")?, source);
            if !["hash", "hash_file", "hash_hmac", "hash_hmac_file"].iter().any(|builtin| {
                name.strip_prefix('\\').unwrap_or(name).eq_ignore_ascii_case(builtin)
            }) || !hash_expression(node, source, &shadowed)
            {
                return None;
            }
            let arguments = node.child_by_field_name("arguments")?;
            let algorithm = children(arguments).find(|argument| !argument.is_extra())?;
            is_224_algorithm(literal_argument(algorithm, source)?).then_some(node)
        })
        .collect()
}

fn hash_expression(node: Node<'_>, source: &str, shadowed: &[String]) -> bool {
    let node = strip_transparent(node);
    if node.kind() != "function_call_expression" {
        return false;
    }
    let Some(function) = node.child_by_field_name("function") else {
        return false;
    };
    let name = text(function, source).trim();
    let explicit_global = name.starts_with('\\');
    let name = name.trim_start_matches('\\');
    is_hash_name(name)
        && (explicit_global || !shadowed.iter().any(|item| item.eq_ignore_ascii_case(name)))
        && has_valid_hash_arity(node, name)
}

fn has_valid_hash_arity(call: Node<'_>, name: &str) -> bool {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    let args = children(arguments)
        .filter(|child| child.kind() == "argument" || child.kind() == "variadic_placeholder")
        .collect::<Vec<_>>();
    if args.iter().any(|arg| arg.kind() == "variadic_placeholder") {
        return false;
    }
    let count = args.len();
    let (minimum, maximum) = match name.to_ascii_lowercase().as_str() {
        "md5" | "md5_file" | "sha1" | "sha1_file" => (1, 1),
        "hash" | "hash_file" => (2, 3),
        "hash_hmac" | "hash_hmac_file" => (3, 4),
        _ => return false,
    };
    (minimum..=maximum).contains(&count)
}

fn is_hash_name(name: &str) -> bool {
    [
        "md5",
        "md5_file",
        "sha1",
        "sha1_file",
        "hash",
        "hash_file",
        "hash_hmac",
        "hash_hmac_file",
    ]
    .iter()
    .any(|known| name.eq_ignore_ascii_case(known))
}

fn shadowed_hash_functions(root: Node<'_>, source: &str) -> Vec<String> {
    let mut names = descendants(root)
        .filter(|node| node.kind() == "function_definition")
        .filter_map(|node| node.child_by_field_name("name"))
        .map(|name| text(name, source).to_ascii_lowercase())
        .filter(|name| is_hash_name(name))
        .collect::<Vec<_>>();
    let has_function_import = descendants(root)
        .filter(|node| node.kind() == "namespace_use_declaration")
        .any(|declaration| {
            is_function_import(declaration, source)
                || descendants(declaration)
                    .filter(|node| node.kind() == "namespace_use_clause")
                    .any(|clause| is_function_import(clause, source))
        });
    if has_function_import {
        names.extend(
            [
                "md5",
                "md5_file",
                "sha1",
                "sha1_file",
                "hash",
                "hash_file",
                "hash_hmac",
                "hash_hmac_file",
            ]
            .into_iter()
            .map(str::to_owned),
        );
    }
    names
}

fn is_function_import(node: Node<'_>, source: &str) -> bool {
    node.child_by_field_name("type")
        .is_some_and(|kind| text(kind, source).eq_ignore_ascii_case("function"))
}

fn variable_name<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    let node = strip_transparent(node);
    let name = text(node, source).trim();
    let body = name.strip_prefix('$')?;
    (!body.is_empty()
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
    .then_some(name)
}

fn strip_transparent(mut node: Node<'_>) -> Node<'_> {
    loop {
        if !matches!(node.kind(), "expression" | "primary_expression" | "parenthesized_expression") {
            return node;
        }
        let mut parts = children(node).filter(|child| !child.is_extra());
        let Some(inner) = parts.next() else {
            return node;
        };
        if parts.next().is_some() {
            return node;
        }
        node = inner;
    }
}

fn nearest_scope(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        node = parent;
        if matches!(node.kind(), "program" | "compound_statement") {
            return Some(node);
        }
    }
    None
}

fn local_hash_assignment(
    scope: Node<'_>,
    comparison: Node<'_>,
    name: &str,
    source: &str,
    shadowed: &[String],
) -> bool {
    let mut writes = Vec::new();
    for node in descendants(scope).filter(|node| {
        matches!(node.kind(), "assignment_expression" | "augmented_assignment_expression")
            && node.start_byte() < comparison.start_byte()
    }) {
        let Some(left) = node.child_by_field_name("left") else {
            continue;
        };
        if variable_name(left, source) == Some(name) {
            writes.push(node);
        }
    }
    let [assignment] = writes.as_slice() else {
        return false;
    };
    if assignment.kind() != "assignment_expression"
        || !is_direct_statement_assignment(*assignment, scope)
        || assignment
            .child_by_field_name("operator")
            .is_some_and(|operator| text(operator, source) != "=")
    {
        return false;
    }
    assignment.child_by_field_name("right").is_some_and(|right| {
        if !hash_expression(right, source, shadowed) {
            return false;
        }
        !descendants(scope).any(|node| {
            node.start_byte() >= assignment.end_byte()
                && node.start_byte() < comparison.start_byte()
                && variable_name(node, source) == Some(name)
                && !is_read_only_strlen_use(node, source, scope)
        })
    })
}

fn is_read_only_strlen_use(mut node: Node<'_>, source: &str, scope: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "expression"
            | "primary_expression"
            | "argument"
            | "arguments"
            | "variable"
            | "simple_variable"
            | "variable_name" => node = parent,
            "function_call_expression" => {
                let Some(function) = parent.child_by_field_name("function") else {
                    return false;
                };
                if text(function, source).trim() != "strlen"
                    || !has_exact_argument_count(parent, 1)
                    || descendants(scope).any(|candidate| {
                        candidate.kind() == "function_definition"
                            && candidate
                                .child_by_field_name("name")
                                .is_some_and(|name| text(name, source).eq_ignore_ascii_case("strlen"))
                    })
                    || descendants(scope)
                        .any(|candidate| candidate.kind() == "namespace_use_declaration")
                {
                    return false;
                }
                return true;
            }
            _ => return false,
        }
    }
    false
}

fn has_exact_argument_count(call: Node<'_>, expected: usize) -> bool {
    call.child_by_field_name("arguments").is_some_and(|arguments| {
        children(arguments)
            .filter(|child| child.kind() == "argument")
            .count()
            == expected
    })
}

fn is_direct_statement_assignment(mut node: Node<'_>, scope: Node<'_>) -> bool {
    while node.id() != scope.id() {
        let Some(parent) = node.parent() else {
            return false;
        };
        if !matches!(
            parent.kind(),
            "expression_statement" | "expression" | "parenthesized_expression"
        ) && parent.id() != scope.id()
        {
            return false;
        }
        node = parent;
    }
    true
}
