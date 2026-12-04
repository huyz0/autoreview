use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::declared_name;

const REFERENCE: &str = "https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/memory-management-mem/mem30-c/";
const MAX_INERT_STATEMENTS: usize = 4;

pub(super) const DOUBLE_FREE: Rule = Rule {
    id: "c-local-pointer-double-free",
    category: "security",
    subcategories: &["memory.lifetime"],
    title: "C pointer can release the same allocation twice",
    message: "The same local pointer reaches both free calls without being assigned new storage. If allocation succeeds, the second call frees memory already released.",
    reference: REFERENCE,
};

pub(super) const USE_AFTER_FREE: Rule = Rule {
    id: "c-local-pointer-use-after-free",
    category: "security",
    subcategories: &["memory.lifetime"],
    title: "C pointer is dereferenced after its allocation is freed",
    message:
        "Read or write the allocation before releasing it, or use a pointer with a valid lifetime.",
    reference: REFERENCE,
};

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    shadows: &HashSet<&str>,
    macros: &HashSet<&str>,
    functions: &HashSet<&str>,
    findings: &mut Vec<AgentFinding>,
) {
    if shadows.contains("free") {
        return;
    }
    for function in
        parts(root).filter(|node| node.kind() == "function_definition" && !node.has_error())
    {
        let Some(body) = function.child_by_field_name("body") else {
            continue;
        };
        if has_duplicate_locals(body, source) {
            continue;
        }
        let statements: Vec<_> = parts(body).collect();
        for (index, &release) in statements.iter().enumerate() {
            let Some((free_call, pointer)) = free_statement(release, source) else {
                continue;
            };
            let name = text(pointer, source);
            if macros.contains(name) {
                continue;
            }
            let mut preceding = statements[..index].iter().rev().copied();
            let Some(mut assignment) = next_lifetime_statement(&mut preceding, source, macros)
            else {
                continue;
            };
            if allocation_failure_return(assignment, name, source, shadows) {
                let Some(prior) = next_lifetime_statement(&mut preceding, source, macros) else {
                    continue;
                };
                assignment = prior;
            }
            if !owns_allocation(assignment, preceding.next(), name, source, shadows) {
                continue;
            }
            let mut following = statements[index + 1..].iter().copied();
            let Some(later) = next_lifetime_statement(&mut following, source, macros) else {
                continue;
            };
            let issue = free_statement(later, source)
                .filter(|(_, second)| text(*second, source) == name)
                .map(|(call, _)| (DOUBLE_FREE, call))
                .or_else(|| {
                    evaluated_operand(later).and_then(|operand| {
                        dereference(operand, name, source, macros, functions)
                            .map(|access| (USE_AFTER_FREE, access))
                    })
                });
            if let Some((rule, primary)) = issue {
                findings.push(rule.finding(
                    location(path, primary, source),
                    vec![location(path, free_call, source)],
                ));
            }
        }
    }
}

fn allocation_failure_return(
    statement: Node<'_>,
    name: &str,
    source: &str,
    shadows: &HashSet<&str>,
) -> bool {
    let proof = || {
        if statement.kind() != "if_statement"
            || statement.child_by_field_name("alternative").is_some()
        {
            return None;
        }
        let condition = unparenthesized(statement.child_by_field_name("condition")?)?;
        let operator = condition.child_by_field_name("operator")?.kind();
        let pointer = |operand| {
            unparenthesized(operand)
                .is_some_and(|value| value.kind() == "identifier" && text(value, source) == name)
        };
        let null = |operand| {
            unparenthesized(operand).is_some_and(|value| {
                (value.kind() == "number_literal" && text(value, source) == "0")
                    || (value.kind() == "null"
                        && text(value, source) == "NULL"
                        && !shadows.contains("NULL"))
            })
        };
        let failure = match (condition.kind(), operator) {
            ("unary_expression", "!") => pointer(condition.child_by_field_name("argument")?),
            ("binary_expression", "==") => {
                let left = condition.child_by_field_name("left")?;
                let right = condition.child_by_field_name("right")?;
                (pointer(left) && null(right)) || (null(left) && pointer(right))
            }
            _ => false,
        };
        if !failure {
            return None;
        }
        let consequence = statement.child_by_field_name("consequence")?;
        let exit = if consequence.kind() == "compound_statement" {
            sole_part(consequence)?
        } else {
            consequence
        };
        (exit.kind() == "return_statement").then_some(())
    };
    proof().is_some()
}

fn next_lifetime_statement<'tree>(
    statements: &mut impl Iterator<Item = Node<'tree>>,
    source: &str,
    macros: &HashSet<&str>,
) -> Option<Node<'tree>> {
    statements
        .take(MAX_INERT_STATEMENTS + 1)
        .find(|&statement| !inert_integer_declaration(statement, source, macros))
}

fn inert_integer_declaration(statement: Node<'_>, source: &str, macros: &HashSet<&str>) -> bool {
    let inert = || {
        if statement.kind() != "declaration" || macros.contains("int") || macros.contains("const") {
            return None;
        }
        let ty = statement.child_by_field_name("type")?;
        if ty.kind() != "primitive_type" || text(ty, source) != "int" {
            return None;
        }
        let mut cursor = statement.walk();
        let mut declarators = statement.children_by_field_name("declarator", &mut cursor);
        let declaration = declarators.next()?;
        if declarators.next().is_some()
            || !parts(statement).all(|part| {
                part == ty
                    || part == declaration
                    || part.kind() == "type_qualifier" && text(part, source) == "const"
            })
        {
            return None;
        }
        if declaration.kind() == "identifier" {
            return (!macros.contains(text(declaration, source))).then_some(());
        }
        if declaration.kind() != "init_declarator" {
            return None;
        }
        let binding = declaration.child_by_field_name("declarator")?;
        let value = declaration.child_by_field_name("value")?;
        (binding.kind() == "identifier"
            && !macros.contains(text(binding, source))
            && value.kind() == "number_literal"
            // Only accept literals representable in an int on every supported target.
            && text(value, source).parse::<i16>().is_ok_and(|value| value != i16::MIN)
            && parts(declaration).all(|part| part == binding || part == value))
        .then_some(())
    };
    inert().is_some()
}

fn has_duplicate_locals(body: Node<'_>, source: &str) -> bool {
    let mut names = HashSet::new();
    let mut cursor = body.walk();
    parts(body)
        .filter(|statement| statement.kind() == "declaration")
        .any(|statement| {
            statement
                .children_by_field_name("declarator", &mut cursor)
                .filter_map(declared_name)
                .any(|(name, _)| !names.insert(text(name, source)))
        })
}

fn owns_allocation(
    statement: Node<'_>,
    earlier: Option<Node<'_>>,
    name: &str,
    source: &str,
    shadows: &HashSet<&str>,
) -> bool {
    let value = match statement.kind() {
        "declaration" => local_pointer(statement, name, source)
            .and_then(|declarator| declarator.child_by_field_name("value")),
        "expression_statement" => {
            let Some(assignment) = sole_part(statement) else {
                return false;
            };
            let simple_target = assignment.kind() == "assignment_expression"
                && assignment
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "=")
                && assignment
                    .child_by_field_name("left")
                    .is_some_and(|left| left.kind() == "identifier" && text(left, source) == name);
            let new_local = earlier
                .and_then(|statement| local_pointer(statement, name, source))
                .is_some_and(|declarator| declarator.kind() == "pointer_declarator");
            if !simple_target || !new_local {
                return false;
            }
            assignment.child_by_field_name("right")
        }
        _ => None,
    };
    value.is_some_and(|value| allocation(value, name, source, shadows))
}

fn local_pointer<'t>(statement: Node<'t>, name: &str, source: &str) -> Option<Node<'t>> {
    if statement.kind() != "declaration"
        || parts(statement)
            .any(|part| matches!(part.kind(), "storage_class_specifier" | "type_qualifier"))
    {
        return None;
    }
    let mut cursor = statement.walk();
    let mut declarators = statement.children_by_field_name("declarator", &mut cursor);
    let declaration = declarators.next()?;
    if declarators.next().is_some() {
        return None;
    }
    let pointer = if declaration.kind() == "init_declarator" {
        declaration.child_by_field_name("declarator")?
    } else {
        declaration
    };
    if pointer.kind() != "pointer_declarator" {
        return None;
    }
    let identifier = sole_part(pointer)?;
    (identifier.kind() == "identifier" && text(identifier, source) == name).then_some(declaration)
}

fn allocation(value: Node<'_>, pointer: &str, source: &str, shadows: &HashSet<&str>) -> bool {
    let check = || {
        let value = unparenthesized(value)?;
        let call = if value.kind() == "cast_expression" {
            let ty = value.child_by_field_name("type")?;
            if !descendants(ty).any(|node| node.kind() == "abstract_pointer_declarator") {
                return None;
            }
            unparenthesized(value.child_by_field_name("value")?)?
        } else {
            value
        };
        let (callee, arguments) = direct_call(call)?;
        let name = text(callee, source);
        let count = match name {
            "malloc" => 1,
            "calloc" => 2,
            _ => return None,
        };
        let mentions_pointer = descendants(arguments).any(|node| {
            node.kind() == "identifier"
                && text(node, source) == pointer
                && !sizes_same_pointer(node)
        });
        (!shadows.contains(name) && parts(arguments).count() == count && !mentions_pointer)
            .then_some(())
    };
    check().is_some()
}

fn sizes_same_pointer(mut operand: Node<'_>) -> bool {
    while let Some(parent) = operand.parent() {
        match parent.kind() {
            "parenthesized_expression" => operand = parent,
            "pointer_expression"
                if parent
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "*") =>
            {
                operand = parent;
            }
            "sizeof_expression" => return parent.child_by_field_name("value") == Some(operand),
            _ => return false,
        }
    }
    false
}

fn free_statement<'t>(statement: Node<'t>, source: &str) -> Option<(Node<'t>, Node<'t>)> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let call = unparenthesized(sole_part(statement)?)?;
    let (callee, args) = direct_call(call)?;
    let pointer = unparenthesized(sole_part(args)?)?;
    (text(callee, source) == "free" && pointer.kind() == "identifier").then_some((call, pointer))
}

fn direct_call(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let callee = node.child_by_field_name("function")?;
    (callee.kind() == "identifier").then_some((callee, node.child_by_field_name("arguments")?))
}

fn evaluated_operand(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "expression_statement" | "return_statement" => sole_part(node),
        "if_statement" => node.child_by_field_name("condition"),
        "declaration" => {
            let mut cursor = node.walk();
            let mut declarators = node.children_by_field_name("declarator", &mut cursor);
            let declaration = declarators.next()?;
            if declarators.next().is_some() {
                return None;
            }
            declaration.child_by_field_name("value")
        }
        _ => None,
    }
}

fn dereference<'t>(
    node: Node<'t>,
    name: &str,
    source: &str,
    macros: &HashSet<&str>,
    functions: &HashSet<&str>,
) -> Option<Node<'t>> {
    let node = unparenthesized(node)?;
    let bound = |operand| {
        unparenthesized(operand)
            .is_some_and(|value| value.kind() == "identifier" && text(value, source) == name)
    };
    let nested = |operand| dereference(operand, name, source, macros, functions);
    match node.kind() {
        "field_expression" => {
            let object = node.child_by_field_name("argument")?;
            match node.child_by_field_name("operator")?.kind() {
                "->" if bound(object) => Some(node),
                "." => nested(object),
                _ => None,
            }
        }
        "pointer_expression" => {
            let operand = node.child_by_field_name("argument")?;
            (node.child_by_field_name("operator")?.kind() == "*" && bound(operand)).then_some(node)
        }
        "subscript_expression" => {
            let base = node.child_by_field_name("argument")?;
            let index = node.child_by_field_name("index")?;
            (bound(base) && matches!(index.kind(), "identifier" | "number_literal")).then_some(node)
        }
        "assignment_expression" => {
            let left = unparenthesized(node.child_by_field_name("left")?)?;
            let right = unparenthesized(node.child_by_field_name("right")?)?;
            if left.kind() == "identifier" && !bound(left) {
                nested(right)
            } else if !bound(left)
                && matches!(
                    right.kind(),
                    "number_literal" | "char_literal" | "identifier"
                )
            {
                nested(left)
            } else {
                None
            }
        }
        "cast_expression" => nested(node.child_by_field_name("value")?),
        "call_expression" => {
            let callee = node.child_by_field_name("function")?;
            let arguments = node.child_by_field_name("arguments")?;
            if callee.kind() == "identifier" {
                let callee_name = text(callee, source);
                if functions.contains(callee_name) && !macros.contains(callee_name) {
                    let mut operands = parts(arguments).filter(|part| {
                        !unparenthesized(*part).is_some_and(|operand| {
                            matches!(
                                operand.kind(),
                                "number_literal" | "string_literal" | "char_literal"
                            )
                        })
                    });
                    let operand = operands.next()?;
                    if operands.next().is_none() {
                        return nested(operand);
                    }
                }
            } else if parts(arguments).all(|part| {
                matches!(
                    part.kind(),
                    "number_literal" | "string_literal" | "char_literal" | "identifier"
                )
            }) {
                return nested(callee);
            }
            None
        }
        _ => None,
    }
}

fn unparenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = sole_part(node)?;
    }
    Some(node)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| !part.is_extra())
}

fn sole_part(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = parts(node);
    let only = parts.next()?;
    parts.next().is_none().then_some(only)
}

#[cfg(test)]
mod tests {
    use super::{DOUBLE_FREE, USE_AFTER_FREE};
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn c_lifetime_checks_bind_local_allocation_release_and_evaluated_use() {
        let source = r#"
#include <stdlib.h>
struct Record { int value; };
int consume(int value) { return value; }
int duplicate(void) {
    int *p = calloc(1, sizeof(int));
    free(p);
    free(p);  // duplicate
    return 0;
}
int direct_field(void) {
    struct Record *record;
    record = (struct Record *)malloc(sizeof *record);
    free(record);
    return consume(record->value);  // stale
}
int conditional_field(void) {
    struct Record *record = malloc(sizeof(struct Record));
    free(record);
    if ((*record).value) {  // stale
        return 1;
    }
    return 0;
}
char direct_subscript(void) {
    char *p = malloc(1);
    free(p);
    p[0] = 0;  // stale
    return 0;
}
int evaluation_controls(int flag) {
    int *p = malloc(sizeof(int));
    free(p);
    (void)sizeof(*p);
    p = malloc(sizeof(int));
    free(p);
    p = NULL;
    free(p);
    p = malloc(sizeof(int));
    int *alias = p;
    free(p);
    if (flag)
        return *alias;
    return 0;
}
#define IGNORE(expression) 0
int macro_control(void) {
    int *p = malloc(sizeof(int));
    free(p);
    return IGNORE(*p);
}
int alias_allocation_argument(void) {
    int *p;
    p = malloc(allocation_size(&p));
    free(p);
    free(p);
    return 0;
}
int branch_control(int flag) {
    int *p = malloc(sizeof(int));
    if (flag)
        free(p);
    else
        free(p);
    return 0;
}
"#;
        let directory = tempfile::tempdir().unwrap();
        let filename = "lifetime.c";
        std::fs::write(directory.path().join(filename), source).unwrap();
        let findings = run_framework_checks(directory.path(), &[filename.into()]);
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, content)| {
                let (_, marker) = content.split_once("// ")?;
                let id = match marker {
                    "duplicate" => DOUBLE_FREE.id,
                    "stale" => USE_AFTER_FREE.id,
                    _ => return None,
                };
                Some((line as u32 + 1, line as u32, id))
            })
            .collect();
        let actual: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                if id != DOUBLE_FREE.id && id != USE_AFTER_FREE.id {
                    return None;
                }
                let related = finding.related_locations.as_deref().unwrap();
                assert_eq!(related.len(), 1);
                Some((
                    finding.location.range.start_line,
                    related[0].range.start_line,
                    id,
                ))
            })
            .collect();
        assert_eq!(actual, expected);
    }
}
