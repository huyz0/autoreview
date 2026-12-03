use super::{
    direct_child, elixir_call, end_line, line, AgentFinding, ComplexityThresholds, Language,
    MakeFinding, Node, SyntaxLanguage,
};

pub(super) fn dispatch_finding(
    node: Node<'_>,
    path: &str,
    source: &str,
    limits: &ComplexityThresholds,
    make_finding: &MakeFinding<'_>,
) -> Option<AgentFinding> {
    let (body, kinds): (_, &[_]) = match node.kind() {
        "switch_statement" => (
            node.child_by_field_name("body")?,
            &["case_statement", "default_statement", "switch_section"],
        ),
        "switch_expression" => (node, &["switch_expression_arm"]),
        "case" => (node, &["when", "else"]),
        "case_match" => (node, &["in_clause", "else"]),
        "case_statement" if direct_child(node, "case_item").is_some() => (node, &["case_item"]),
        "match_statement" => (node.child_by_field_name("body")?, &["case_clause"]),
        "match_expression" => (
            direct_child(node, "match_block").unwrap_or(node),
            &[
                "match_case",
                "match_conditional_expression",
                "match_default_expression",
            ],
        ),
        "call" if matches!(elixir_call(node, source), Some("case" | "cond" | "receive")) => {
            (direct_child(node, "do_block")?, &["stab_clause"])
        }
        _ => return None,
    };
    let count = body
        .named_children(&mut body.walk())
        .filter(|arm| kinds.contains(&arm.kind()))
        .count();
    (count > limits.large_switch).then(|| {
        make_finding(
            "large-switch",
            path,
            line(node),
            end_line(node),
            format!("Large multi-way conditional ({count} branches)"),
            format!(
                "This conditional has {count} direct branches, above the configured limit of {}.",
                limits.large_switch
            ),
        )
    })
}

pub(super) fn owner_finding(
    language: SyntaxLanguage,
    node: Node<'_>,
    path: &str,
    limits: &ComplexityThresholds,
    make_finding: &MakeFinding<'_>,
) -> Option<AgentFinding> {
    let (body, methods) = match language {
        SyntaxLanguage::Source(Language::Ocaml) if node.kind() == "object_expression" => {
            (node, &["method_definition"][..])
        }
        SyntaxLanguage::Source(Language::Ocaml) => return None, // The object body owns the methods.
        SyntaxLanguage::Source(Language::Python) => (
            node.child_by_field_name("body")?,
            &["function_definition"][..],
        ),
        SyntaxLanguage::Source(Language::Ruby) => (
            node.child_by_field_name("body")?,
            &["method", "singleton_method"][..],
        ),
        SyntaxLanguage::Source(Language::Solidity) => (
            node.child_by_field_name("body")?,
            &["function_definition"][..],
        ),
        _ => (
            node.child_by_field_name("body")?,
            &["method_declaration"][..],
        ),
    };
    let count = body
        .named_children(&mut body.walk())
        .filter(|part| {
            methods.contains(&part.kind())
                || part.kind() == "decorated_definition"
                    && part
                        .child_by_field_name("definition")
                        .is_some_and(|def| methods.contains(&def.kind()))
        })
        .count();
    let (rule, limit, noun) = match node.kind() {
        "interface_declaration" => ("complex-interface", limits.complex_interface, "interface"),
        "contract_declaration" => ("god-class", limits.god_class, "contract"),
        "library_declaration" | "module" => ("god-class", limits.god_class, "module"),
        "object_expression" | "singleton_class" => ("god-class", limits.god_class, "object"),
        "trait_declaration" => ("god-class", limits.god_class, "trait"),
        _ => ("god-class", limits.god_class, "class"),
    };
    (count > limit).then(|| make_finding(
        rule, path, line(node), end_line(node),
        format!("Large {noun} ({count} methods)"),
        format!("This {noun} declares {count} direct methods, above the configured limit of {limit}."),
    ))
}
