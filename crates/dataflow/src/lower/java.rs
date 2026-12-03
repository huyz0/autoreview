//! Java CST → `Cfg` lowering. Grammar shapes verified empirically via
//! `ast-grep --debug-query=ast` against `tree-sitter-java` — meaningfully
//! different from Go's grammar in several places worth calling out
//! explicitly rather than assuming parity:
//! - A `block`'s statements are *direct* named children (no
//!   `statement_list` wrapper the way Go's `block` has one).
//! - `if_statement`'s `consequence`/`alternative` are named fields
//!   directly on the node (Go's equivalent needs the same field names,
//!   but Java's `alternative` can be either a `block` or another bare
//!   statement for an `else if` chain — handled the same way Go's
//!   `lower_if` already does for that case).
//! - `return_statement`'s value is a *direct* child (an `identifier`),
//!   not nested inside an `expression_list` the way Go's is — this
//!   project's own Go lowering had a bug here in an earlier phase from
//!   assuming Go's shape without checking; verified separately for Java
//!   here rather than reusing that assumption.
//! - Java has no `:=` — all assignment is `assignment_expression` inside
//!   an `expression_statement`, and local declarations are
//!   `local_variable_declaration -> declarator: variable_declarator ->
//!   name`/`value`.
//! - `null` is its own grammar node kind (`null_literal`), matching Go's
//!   `nil` being its own kind rather than a regular identifier.
//!
//! Scope: no dataflow rule targets Java yet (Phase 6 is architectural
//! completion of the CFG core across all three languages, not new rule
//! surface) — this module covers the same statement shapes Go's does
//! (assignment, return, if/else, for, while) so the generic
//! `cfg`/`lattice`/`solver` core is proven to generalize, verified via
//! this module's own lowering tests rather than an end-to-end rule.

use tree_sitter::Node;

use crate::cfg::{Cfg, EdgeKind, NodeId, RhsShape, Stmt};

fn text<'a>(node: Node, source: &'a [u8]) -> &'a str {
    node.utf8_text(source).unwrap_or("").trim()
}

/// The method/constructor's own bare name — used to key interprocedural
/// summaries for same-package/cross-package NPE-risk resolution, same
/// convention as Go's `function_name` (also bare, not receiver/class-
/// qualified — two same-named methods on different classes in the same
/// package already conflate in Go's own summary map, an accepted
/// imprecision this mirrors rather than improves on).
pub fn function_name(fn_node: Node, source: &[u8]) -> Option<String> {
    fn_node
        .child_by_field_name("name")
        .map(|n| text(n, source).to_string())
}

fn classify_rhs(node: Node, source: &[u8]) -> RhsShape {
    match node.kind() {
        "null_literal" => RhsShape::NilLiteral,
        "identifier" => RhsShape::Var(text(node, source).to_string()),
        _ => RhsShape::Unknown,
    }
}

fn call_arg_identifiers(call: Node, source: &[u8]) -> Vec<String> {
    call.child_by_field_name("arguments")
        .map(|args| {
            let mut cursor = args.walk();
            args.named_children(&mut cursor)
                .filter(|n| n.kind() == "identifier")
                .map(|n| text(n, source).to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Resolves a `method_invocation`'s target name for `CallTarget::Named`:
/// `f(...)` when there's no `object` field, `recv.f(...)` when there is
/// one and it's a plain identifier — matching Kotlin's own qualified-
/// selector convention (`call_target_name` in `lower/kotlin.rs`) so a rule
/// needing "is this a dereference of variable X" can check either
/// language's lowered target text via a `"X."` prefix. Safe for existing
/// taint rules: `NamePattern::Suffix` already matches a bare name OR any
/// `X.name` qualified form, precisely because Kotlin's lowering already
/// produced qualified names before this. An `object` that isn't a plain
/// identifier (a chained call, `this`, a field access) is dropped rather
/// than guessed — precision over recall, same as everywhere else in this
/// module.
pub(super) fn method_invocation_target_name(call: Node, source: &[u8]) -> Option<String> {
    let name = call.child_by_field_name("name")?;
    match call.child_by_field_name("object") {
        Some(obj) if matches!(obj.kind(), "identifier" | "field_access") => {
            Some(format!("{}.{}", text(obj, source), text(name, source)))
        }
        _ => Some(text(name, source).to_string()),
    }
}

/// Lowers `local_variable_declaration` (`Type x = expr;` or `Type x;`).
/// Only the single-declarator case is modeled, same precision-over-
/// generality tradeoff as the Go lowering.
fn lower_local_variable_declaration(node: Node, source: &[u8]) -> Stmt {
    let mut cursor = node.walk();
    let declarators: Vec<Node> = node
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "variable_declarator")
        .collect();
    if declarators.len() != 1 {
        return Stmt::Other(text(node, source).to_string());
    }
    let Some(name_node) = declarators[0].child_by_field_name("name") else {
        return Stmt::Other(text(node, source).to_string());
    };
    let lhs = text(name_node, source).to_string();
    match declarators[0].child_by_field_name("value") {
        Some(value) if value.kind() == "method_invocation" => {
            match method_invocation_target_name(value, source) {
                Some(name) => super::site::named(
                    name,
                    call_arg_identifiers(value, source),
                    Some(lhs),
                    value,
                    source,
                ),
                None => Stmt::Assign {
                    lhs,
                    rhs: RhsShape::Unknown,
                },
            }
        }
        Some(value) => Stmt::Assign {
            lhs,
            rhs: classify_rhs(value, source),
        },
        // No initializer: Java zero-initializes (0/false/null depending
        // on type), but this lowering doesn't currently track a
        // variable's declared type well enough to distinguish those —
        // left as `Unknown` rather than guessing `NilLiteral` the way
        // Go's `var x *T` case safely can (Go's shape unambiguously
        // means "starts nil"; Java's doesn't without type resolution).
        None => Stmt::Assign {
            lhs,
            rhs: RhsShape::Unknown,
        },
    }
}

/// Lowers `x = expr;` (`expression_statement -> assignment_expression`).
fn lower_assignment_expression(node: Node, source: &[u8]) -> Stmt {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return Stmt::Other(text(node, source).to_string());
    };
    if left.kind() != "identifier" {
        return Stmt::Other(text(node, source).to_string());
    }
    let lhs = text(left, source).to_string();
    if right.kind() == "method_invocation" {
        if let Some(name) = method_invocation_target_name(right, source) {
            return super::site::named(
                name,
                call_arg_identifiers(right, source),
                Some(lhs),
                right,
                source,
            );
        }
    }
    Stmt::Assign {
        lhs,
        rhs: classify_rhs(right, source),
    }
}

/// Lowers one method/constructor body into a `Cfg`. `fn_node` must be a
/// `method_declaration` or `constructor_declaration` with a `body` field.
pub fn lower_function(source: &[u8], fn_node: Node) -> Cfg<Stmt> {
    super::function(
        Cfg::new_empty(),
        source,
        fn_node,
        fn_node.child_by_field_name("body"),
        lower_block,
    )
}

/// Lowers a `block`'s statements, which — unlike Go's `block` — are
/// direct named children with no `statement_list` wrapper.
pub(super) fn lower_block(
    cfg: &mut Cfg<Stmt>,
    block: Node,
    source: &[u8],
    current: NodeId,
) -> NodeId {
    super::lower_block(cfg, block, source, current, lower_statement_inner)
}

fn lower_statement(cfg: &mut Cfg<Stmt>, stmt: Node, source: &[u8], current: NodeId) -> NodeId {
    super::lower_statement(cfg, stmt, source, current, lower_statement_inner)
}

fn lower_statement_inner(
    cfg: &mut Cfg<Stmt>,
    stmt: Node,
    source: &[u8],
    current: NodeId,
) -> NodeId {
    match stmt.kind() {
        "local_variable_declaration" => {
            cfg.nodes[current]
                .stmts
                .push(lower_local_variable_declaration(stmt, source));
            current
        }
        "expression_statement" => {
            let lowered = lower_expression_statement(stmt, source);
            cfg.nodes[current].stmts.push(lowered);
            current
        }
        "return_statement" => lower_return_statement(cfg, stmt, source, current),
        "throw_statement" => end_flow(cfg, stmt, current, EdgeKind::Exceptional),
        "if_statement" => lower_if(cfg, stmt, source, current),
        "for_statement" | "while_statement" | "enhanced_for_statement" => {
            lower_loop(cfg, stmt, source, current)
        }
        _ => {
            cfg.nodes[current]
                .stmts
                .push(Stmt::Other(text(stmt, source).to_string()));
            current
        }
    }
}

fn lower_expression_statement(stmt: Node<'_>, source: &[u8]) -> Stmt {
    if let Some(expression) = stmt.named_child(0) {
        match expression.kind() {
            "assignment_expression" => return lower_assignment_expression(expression, source),
            "method_invocation" => {
                if let Some(name) = method_invocation_target_name(expression, source) {
                    return super::site::named(
                        name,
                        call_arg_identifiers(expression, source),
                        None,
                        expression,
                        source,
                    );
                }
            }
            _ => {}
        }
    }
    Stmt::Other(text(stmt, source).to_string())
}

fn lower_return_statement(
    cfg: &mut Cfg<Stmt>,
    stmt: Node<'_>,
    source: &[u8],
    current: NodeId,
) -> NodeId {
    let expression = stmt.named_child(0);
    let value = expression
        .filter(|node| node.kind() == "identifier")
        .map(|node| text(node, source).to_owned());
    if let Some(call) =
        expression.filter(|node| cfg.keyed_flow.is_none() && node.kind() == "method_invocation")
    {
        lower_return_call(cfg, current, call, source, None);
    }
    cfg.nodes[current].return_start = Some(stmt.start_byte());
    cfg.nodes[current].stmts.push(Stmt::Return { value });
    end_flow(cfg, stmt, current, EdgeKind::Fallthrough)
}

fn end_flow(cfg: &mut Cfg<Stmt>, stmt: Node<'_>, current: NodeId, kind: EdgeKind) -> NodeId {
    cfg.edges.push((current, cfg.exit, kind));
    cfg.push_node(stmt.start_position().row as u32 + 1)
}

fn lower_return_call(
    cfg: &mut Cfg<Stmt>,
    current: NodeId,
    call: Node<'_>,
    source: &[u8],
    assigned_to: Option<String>,
) {
    let Some(mut target) = method_invocation_target_name(call, source) else {
        return;
    };
    if let Some(receiver) = call
        .child_by_field_name("object")
        .filter(|node| node.kind() == "method_invocation")
    {
        let temp = format!("$result@{}", receiver.start_byte());
        lower_return_call(cfg, current, receiver, source, Some(temp.clone()));
        target = format!("{temp}.{target}");
    }
    cfg.emit(
        current,
        super::site::named(
            target,
            call_arg_identifiers(call, source),
            assigned_to,
            call,
            source,
        ),
        super::line(call),
    );
}

/// Recognizes `x != null` / `null != x` (and the `==` counterpart) — the
/// only condition shape any current rule needs a `Stmt::Guard` for, same
/// scope as Go's `recognize_nil_guard`. Java's `condition` field is a
/// `parenthesized_expression` wrapping the real `binary_expression`
/// (verified against the real `tree-sitter-java` crate, not just ast-
/// grep's bundled dump — unlike Go's condition, which has no such
/// wrapper), so this unwraps one level before matching.
fn recognize_null_guard(cond: Node, source: &[u8]) -> Option<(String, crate::cfg::GuardOp)> {
    let cond = unwrap_condition(cond)?;
    if cond.kind() != "binary_expression" {
        return None;
    }
    let (left, right) = (
        cond.child_by_field_name("left")?,
        cond.child_by_field_name("right")?,
    );
    let var_node = match (left.kind(), right.kind()) {
        ("identifier", "null_literal") => left,
        ("null_literal", "identifier") => right,
        _ => return None,
    };
    let op = match cond.child_by_field_name("operator")?.kind() {
        "!=" => crate::cfg::GuardOp::NotEqual,
        "==" => crate::cfg::GuardOp::Equal,
        _ => return None,
    };
    Some((text(var_node, source).to_string(), op))
}

fn unwrap_condition(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let expression = node
            .named_children(&mut cursor)
            .find(|child| !matches!(child.kind(), "line_comment" | "block_comment"))?;
        node = expression;
    }
    Some(node)
}

fn lower_if(cfg: &mut Cfg<Stmt>, stmt: Node, source: &[u8], current: NodeId) -> NodeId {
    let null_guard = stmt.child_by_field_name("condition").and_then(|cond| {
        cfg.nodes[current]
            .stmts
            .push(Stmt::Other(format!("if {}", text(cond, source))));
        cfg.nodes[current].condition_span = Some(cond.byte_range());
        recognize_null_guard(cond, source)
    });

    let true_start = cfg.push_node(stmt.start_position().row as u32 + 1);
    let condition = stmt
        .child_by_field_name("condition")
        .and_then(unwrap_condition);
    let literal = condition.map(|node| node.kind());
    if literal != Some("false") {
        cfg.edges.push((current, true_start, EdgeKind::True));
    }
    if let Some((var, op)) = &null_guard {
        cfg.nodes[true_start].stmts.push(Stmt::Guard {
            var: var.clone(),
            op: *op,
            against: crate::cfg::GuardAgainst::Nil,
        });
    }
    let true_end = lower_arm(
        cfg,
        stmt.child_by_field_name("consequence"),
        source,
        true_start,
    );

    let false_start = cfg.push_node(stmt.start_position().row as u32 + 1);
    if literal != Some("true") {
        cfg.edges.push((current, false_start, EdgeKind::False));
    }
    if let Some((var, op)) = null_guard {
        use crate::cfg::GuardOp::{Equal, NotEqual};
        let opposite = match op {
            Equal => NotEqual,
            NotEqual => Equal,
        };
        cfg.nodes[false_start].stmts.push(Stmt::Guard {
            var,
            op: opposite,
            against: crate::cfg::GuardAgainst::Nil,
        });
    }
    let false_end = lower_arm(
        cfg,
        stmt.child_by_field_name("alternative"),
        source,
        false_start,
    );

    let join = cfg.push_node(stmt.end_position().row as u32 + 1);
    cfg.edges.push((true_end, join, EdgeKind::Fallthrough));
    cfg.edges.push((false_end, join, EdgeKind::Fallthrough));
    join
}

fn lower_arm(cfg: &mut Cfg<Stmt>, stmt: Option<Node<'_>>, source: &[u8], start: NodeId) -> NodeId {
    match stmt {
        Some(block) if block.kind() == "block" => lower_block(cfg, block, source, start),
        Some(single) => lower_statement(cfg, single, source, start),
        None => start,
    }
}

/// Shared lowering for `for`/`while`/`for-each` — all three have a
/// `body` field and the same loop-with-back-edge shape; only the
/// header's own init/condition/update content differs, none of which any
/// current rule needs modeled.
fn lower_loop(cfg: &mut Cfg<Stmt>, stmt: Node, source: &[u8], current: NodeId) -> NodeId {
    let header = current;
    let body_start = cfg.push_node(stmt.start_position().row as u32 + 1);
    cfg.edges.push((header, body_start, EdgeKind::True));
    let body_end = if let Some(body) = stmt.child_by_field_name("body") {
        lower_block(cfg, body, source, body_start)
    } else {
        body_start
    };
    cfg.edges.push((body_end, header, EdgeKind::Loop));

    let after = cfg.push_node(stmt.end_position().row as u32 + 1);
    cfg.edges.push((header, after, EdgeKind::False));
    after
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lower(source: &str) -> Cfg<Stmt> {
        let mut parser =
            autoreview_langsupport::parser_for(autoreview_langsupport::Language::Java).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        fn find_method(node: Node) -> Option<Node> {
            if node.kind() == "method_declaration" {
                return Some(node);
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if let Some(found) = find_method(child) {
                    return Some(found);
                }
            }
            None
        }
        let fn_node = find_method(root).expect("no method_declaration found");
        lower_function(source.as_bytes(), fn_node)
    }

    #[test]
    fn function_name_reads_the_methods_own_name() {
        let mut parser =
            autoreview_langsupport::parser_for(autoreview_langsupport::Language::Java).unwrap();
        let source = "class Foo {\n    int doWork() {\n        return 1;\n    }\n}\n";
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        fn find_method(node: Node) -> Option<Node> {
            if node.kind() == "method_declaration" {
                return Some(node);
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if let Some(found) = find_method(child) {
                    return Some(found);
                }
            }
            None
        }
        let fn_node = find_method(root).unwrap();
        assert_eq!(
            function_name(fn_node, source.as_bytes()),
            Some("doWork".to_string())
        );
    }

    #[test]
    fn lowers_a_straight_line_method() {
        let cfg =
            lower("class Foo {\n    int f() {\n        int x = 1;\n        return x;\n    }\n}\n");
        assert!(cfg.nodes.iter().any(|n| n
            .stmts
            .iter()
            .any(|s| matches!(s, Stmt::Assign { lhs, .. } if lhs == "x"))));
        assert!(cfg.nodes.iter().any(|n| n
            .stmts
            .iter()
            .any(|s| matches!(s, Stmt::Return { value: Some(v) } if v == "x"))));
    }

    #[test]
    fn lowers_an_if_else_into_true_false_edges() {
        let cfg = lower("class Foo {\n    void f(int x) {\n        int y = 0;\n        if (x > 0) {\n            y = 1;\n        } else {\n            y = 2;\n        }\n    }\n}\n");
        assert!(cfg.edges.iter().any(|(_, _, kind)| *kind == EdgeKind::True));
        assert!(cfg
            .edges
            .iter()
            .any(|(_, _, kind)| *kind == EdgeKind::False));
    }

    #[test]
    fn lowers_a_null_assignment() {
        let cfg = lower("class Foo {\n    Object f() {\n        Object o = null;\n        return o;\n    }\n}\n");
        assert!(
            cfg.nodes.iter().any(|n| n.stmts.iter().any(
                |s| matches!(s, Stmt::Assign { lhs, rhs: RhsShape::NilLiteral } if lhs == "o")
            )),
            "got: {:#?}",
            cfg.nodes
        );
    }

    #[test]
    fn lowers_a_for_loop_with_a_back_edge() {
        let cfg = lower("class Foo {\n    void f() {\n        for (int i = 0; i < 10; i++) {\n            int y = i;\n        }\n    }\n}\n");
        assert!(cfg.edges.iter().any(|(_, _, kind)| *kind == EdgeKind::Loop));
    }

    #[test]
    fn lowers_a_while_loop_with_a_back_edge() {
        let cfg = lower("class Foo {\n    void f() {\n        while (true) {\n            int y = 1;\n        }\n    }\n}\n");
        assert!(cfg.edges.iter().any(|(_, _, kind)| *kind == EdgeKind::Loop));
    }

    #[test]
    fn recognizes_a_bare_method_call_statement_with_no_assignment() {
        let cfg = lower(
            "class Foo {\n    void f(String sql) {\n        stmt.executeUpdate(sql);\n    }\n}\n",
        );
        assert!(
            cfg.nodes.iter().any(|n| n.stmts.iter().any(|s| matches!(s, Stmt::Call { target: crate::cfg::CallTarget::Named(name), assigned_to: None, args, .. } if name == "stmt.executeUpdate" && args.contains(&"sql".to_string())))),
            "got: {:#?}",
            cfg.nodes
        );
    }

    #[test]
    fn recognizes_a_method_call_assigned_to_a_variable() {
        let cfg = lower("class Foo {\n    Object f() {\n        Object e = helper();\n        return e;\n    }\n}\n");
        assert!(
            cfg.nodes.iter().any(|n| n.stmts.iter().any(|s| matches!(s, Stmt::Call { target: crate::cfg::CallTarget::Named(name), assigned_to: Some(a), .. } if name == "helper" && a == "e"))),
            "got: {:#?}",
            cfg.nodes
        );
    }

    #[test]
    fn a_call_with_no_receiver_lowers_to_a_bare_name() {
        let cfg = lower("class Foo {\n    Object f() {\n        Object e = helper();\n        return e;\n    }\n}\n");
        assert!(
            cfg.nodes.iter().any(|n| n.stmts.iter().any(|s| matches!(s, Stmt::Call { target: crate::cfg::CallTarget::Named(name), .. } if name == "helper"))),
            "a call with no object/receiver field must stay a bare name, got: {:#?}",
            cfg.nodes
        );
    }

    #[test]
    fn a_call_with_a_variable_receiver_lowers_to_a_qualified_name() {
        let cfg = lower("class Foo {\n    Object f() {\n        Object e = helper.get();\n        return e;\n    }\n}\n");
        assert!(
            cfg.nodes.iter().any(|n| n.stmts.iter().any(|s| matches!(s, Stmt::Call { target: crate::cfg::CallTarget::Named(name), .. } if name == "helper.get"))),
            "got: {:#?}",
            cfg.nodes
        );
    }

    #[test]
    fn recognizes_a_not_equal_null_guard_on_the_true_branch() {
        let cfg = lower("class Foo {\n    void f(Object e) {\n        if (e != null) {\n            int x = 1;\n        }\n    }\n}\n");
        assert!(
            cfg.nodes.iter().any(|n| n.stmts.iter().any(|s| matches!(s, Stmt::Guard { var, op: crate::cfg::GuardOp::NotEqual, against: crate::cfg::GuardAgainst::Nil } if var == "e"))),
            "got: {:#?}",
            cfg.nodes
        );
    }

    #[test]
    fn recognizes_an_equal_null_guard_with_operands_reversed() {
        let cfg = lower("class Foo {\n    void f(Object e) {\n        if (null == e) {\n            int x = 1;\n        }\n    }\n}\n");
        assert!(
            cfg.nodes.iter().any(|n| n.stmts.iter().any(|s| matches!(s, Stmt::Guard { var, op: crate::cfg::GuardOp::Equal, against: crate::cfg::GuardAgainst::Nil } if var == "e"))),
            "got: {:#?}",
            cfg.nodes
        );
    }

    #[test]
    fn a_non_null_condition_produces_no_guard() {
        let cfg = lower("class Foo {\n    void f(int x) {\n        if (x > 0) {\n            int y = 1;\n        }\n    }\n}\n");
        assert!(
            !cfg.nodes
                .iter()
                .any(|n| n.stmts.iter().any(|s| matches!(s, Stmt::Guard { .. }))),
            "got: {:#?}",
            cfg.nodes
        );
    }
}
