mod gorilla;

pub(in crate::analyzers::framework_checks) use gorilla::{
    findings as gorilla_findings, RULE as GORILLA_RULE,
};

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    super::{children, descendants, location, text, Rule},
    package::{local_names, package_alias, File},
};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-insecure-cookie",
    category: "security",
    subcategories: &["auth.session-cookie"],
    title: "Go session cookie is emitted without a protection flag",
    message: "This session cookie is emitted without the Secure or HttpOnly flag. Enable both flags for an HTTPS session cookie.",
    reference: "https://pkg.go.dev/net/http#SetCookie",
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    let source = &file.source;
    if !source.contains("SetCookie") {
        return Vec::new();
    }
    let Some(http) = package_alias(file, "net/http", "http") else {
        return Vec::new();
    };
    // Go's boolean identifiers can be shadowed, including by a package peer.
    if package_shadows_bool(peers) {
        return Vec::new();
    }
    file.functions()
        .filter(|function| {
            !local_names(*function, source).contains(http) && !shadows_bool(*function, source)
        })
        .flat_map(|function| {
            descendants(function).filter_map(move |call| inspect(file, call, http))
        })
        .collect()
}

fn inspect(file: &File, call: Node<'_>, http: &str) -> Option<AgentFinding> {
    let source = &file.source;
    let callee = call
        .child_by_field_name("function")
        .filter(|node| node.kind() == "selector_expression")?;
    if call.kind() != "call_expression"
        || text(callee.child_by_field_name("operand")?, source) != http
        || text(callee.child_by_field_name("field")?, source) != "SetCookie"
    {
        return None;
    }
    let argument = children(call.child_by_field_name("arguments")?)
        .filter(|node| node.kind() != "comment")
        .nth(1)?;
    let argument = unwrap(argument);
    let (origin, fields) = match argument.kind() {
        "composite_literal" => (argument, literal(argument, http, source)?),
        "identifier" => {
            let statement = call
                .parent()
                .filter(|node| node.kind() == "expression_statement")?;
            binding(statement, text(argument, source), http, source)?
        }
        _ => return None,
    };
    let name = text(
        fields[0].filter(|node| {
            matches!(
                node.kind(),
                "interpreted_string_literal" | "raw_string_literal"
            )
        })?,
        source,
    );
    if !matches!(
        name.trim_matches(['"', '`']),
        "session" | "session_id" | "sessionid" | "sid"
    ) {
        return None;
    }
    let mut flags = Vec::new();
    let mut cwes = Vec::new();
    for (value, flag, cwe) in [
        (fields[1], "Secure", "CWE-614"),
        (fields[2], "HttpOnly", "CWE-1004"),
    ] {
        if value.is_none_or(|node| node.kind() == "false") {
            flags.push(flag);
            cwes.push(cwe);
        }
    }
    if flags.is_empty() {
        return None;
    }
    let mut related = vec![location(&file.path, origin, source)];
    related.extend(
        fields[1..]
            .iter()
            .flatten()
            .filter(|node| node.kind() == "false")
            .map(|node| location(&file.path, *node, source)),
    );
    let mut finding = RULE.finding(location(&file.path, call, source), related);
    finding.message = format!("This session cookie is emitted without {}. Enable both Secure and HttpOnly for an HTTPS session cookie.", flags.join(" and "));
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(cwes));
    }
    Some(finding)
}

type Fields<'t> = [Option<Node<'t>>; 3];

fn binding<'t>(
    statement: Node<'t>,
    receiver: &str,
    http: &str,
    source: &str,
) -> Option<(Node<'t>, Fields<'t>)> {
    if statement.parent()?.kind() != "statement_list" {
        return None;
    }
    let mut overrides = [None; 3];
    for node in std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    }) {
        if let Some(value) = bound_value(node, receiver, source) {
            let origin = unwrap(value);
            let mut fields = literal(origin, http, source)?;
            for (field, latest) in fields.iter_mut().zip(overrides) {
                *field = latest.or(*field);
            }
            return Some((origin, fields));
        }
        if let Some((key, value)) = assigned_field(node, receiver, source) {
            if uses_receiver(value, receiver, source) {
                return None;
            }
            if let Some(index) = field_index(key) {
                overrides[index].get_or_insert(unwrap(value));
            }
        } else if uses_receiver(node, receiver, source) {
            // Calls, branches and aliases may write flags through this value.
            return None;
        }
    }
    None
}

fn bound_value<'t>(node: Node<'t>, receiver: &str, source: &str) -> Option<Node<'t>> {
    match node.kind() {
        "short_var_declaration" | "assignment_statement" => {
            if node.kind() == "assignment_statement"
                && node.child_by_field_name("operator")?.kind() != "="
            {
                return None;
            }
            let lhs = single(node.child_by_field_name("left")?)?;
            (lhs.kind() == "identifier" && text(lhs, source) == receiver)
                .then(|| single(node.child_by_field_name("right")?))
                .flatten()
        }
        "var_declaration" => {
            let spec = single(node).filter(|node| node.kind() == "var_spec")?;
            let name = spec.child_by_field_name("name")?;
            (text(name, source) == receiver
                && children(spec)
                    .filter(|node| node.kind() == "identifier")
                    .count()
                    == 1)
                .then(|| single(spec.child_by_field_name("value")?))
                .flatten()
        }
        _ => None,
    }
}

fn assigned_field<'t, 's>(
    node: Node<'t>,
    receiver: &str,
    source: &'s str,
) -> Option<(&'s str, Node<'t>)> {
    if node.kind() != "assignment_statement" || node.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let lhs = single(node.child_by_field_name("left")?)
        .filter(|node| node.kind() == "selector_expression")?;
    let operand = lhs.child_by_field_name("operand")?;
    if operand.kind() != "identifier" || text(operand, source) != receiver {
        return None;
    }
    let field = text(lhs.child_by_field_name("field")?, source);
    Some((field, single(node.child_by_field_name("right")?)?))
}

fn uses_receiver(node: Node<'_>, receiver: &str, source: &str) -> bool {
    descendants(node).any(|node| node.kind() == "identifier" && text(node, source) == receiver)
}

fn literal<'t>(node: Node<'t>, http: &str, source: &str) -> Option<Fields<'t>> {
    literal_fields(node, http, "Cookie", ["Name", "Secure", "HttpOnly"], source)
}

fn literal_fields<'t, const N: usize>(
    node: Node<'t>,
    package: &str,
    name: &str,
    keys: [&str; N],
    source: &str,
) -> Option<[Option<Node<'t>>; N]> {
    let ty = node
        .child_by_field_name("type")
        .filter(|node| node.kind() == "qualified_type")?;
    if node.kind() != "composite_literal"
        || text(ty.child_by_field_name("package")?, source) != package
        || text(ty.child_by_field_name("name")?, source) != name
    {
        return None;
    }
    let mut fields = [None; N];
    for item in children(node.child_by_field_name("body")?).filter(|node| node.kind() != "comment")
    {
        let key = single(item.child_by_field_name("key")?)?;
        if let Some(index) = keys
            .iter()
            .position(|key_name| *key_name == text(key, source))
        {
            fields[index] = Some(unwrap(single(item.child_by_field_name("value")?)?));
        }
    }
    Some(fields)
}

fn field_index(key: &str) -> Option<usize> {
    match key {
        "Name" => Some(0),
        "Secure" => Some(1),
        "HttpOnly" => Some(2),
        _ => None,
    }
}

fn single(node: Node<'_>) -> Option<Node<'_>> {
    let mut values = children(node).filter(|node| node.kind() != "comment");
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn unwrap(mut node: Node<'_>) -> Node<'_> {
    loop {
        let next = match node.kind() {
            "parenthesized_expression" => single(node),
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "&") =>
            {
                node.child_by_field_name("operand")
            }
            _ => None,
        };
        let Some(next) = next else { return node };
        node = next;
    }
}

fn shadows_bool(node: Node<'_>, source: &str) -> bool {
    descendants(node).any(|node| {
        let declared = match node.kind() {
            "short_var_declaration" | "range_clause" => node.child_by_field_name("left"),
            "type_switch_statement" => node.child_by_field_name("alias"),
            "var_spec"
            | "const_spec"
            | "parameter_declaration"
            | "variadic_parameter_declaration" => Some(node),
            _ => None,
        };
        declared.is_some_and(|node| {
            children(node).any(|part| matches!(text(part, source), "true" | "false"))
        })
    })
}

fn package_shadows_bool(peers: &[&File]) -> bool {
    peers.iter().any(|peer| {
        children(peer.root())
            .filter(|node| matches!(node.kind(), "var_declaration" | "const_declaration"))
            .any(|node| shadows_bool(node, &peer.source))
    })
}
