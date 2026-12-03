use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::package::{declaration_names, local_names, package_alias, File};
use super::two_result_call;
use super::values::{package_string, single_child};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-atoi-narrowing-out-of-range",
    category: "correctness",
    subcategories: &["correctness.numeric-conversion"],
    title: "Go narrows a parsed integer outside the destination range",
    message: "Parse with strconv.ParseInt and the destination bit size, then handle its error before converting.",
    reference: "https://pkg.go.dev/strconv#ParseInt",
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    let Some(strconv) = package_alias(file, "strconv", "strconv") else {
        return Vec::new();
    };
    let source = &file.source;
    let only_32_bit = only_32_bit_targets(file);
    let package_names: HashSet<_> = peers
        .iter()
        .flat_map(|peer| {
            children(peer.root())
                .flat_map(|node| match node.kind() {
                    "function_declaration" => {
                        node.child_by_field_name("name").into_iter().collect()
                    }
                    "const_declaration" | "var_declaration" | "type_declaration" => {
                        declaration_names(node)
                    }
                    _ => Vec::new(),
                })
                .map(|name| text(name, &peer.source))
        })
        .collect();
    let aliases: HashSet<_> = descendants(file.root())
        .filter(|node| node.kind() == "import_spec")
        .filter_map(|node| node.child_by_field_name("name"))
        .map(|node| text(node, source))
        .collect();
    let mut findings = Vec::new();
    for function in file.functions() {
        let mut locals = local_names(function, source);
        locals.extend(
            declaration_names(function)
                .into_iter()
                .map(|name| text(name, source)),
        );
        let bound =
            |name| locals.contains(name) || package_names.contains(name) || aliases.contains(name);
        if locals.contains(strconv) || bound("nil") {
            continue;
        }
        for node in descendants(function).filter(|node| {
            matches!(
                node.kind(),
                "call_expression" | "type_conversion_expression"
            )
        }) {
            let Some((width, argument)) = conversion(node, source) else {
                continue;
            };
            if (only_32_bit && width == "int32")
                || bound(width)
                || std::iter::successors(node.parent(), |parent| parent.parent())
                    .take_while(|parent| *parent != function)
                    .any(|parent| parent.kind() == "func_literal")
            {
                continue;
            }
            let Some((literal, value)) =
                checked_atoi(file, node, argument, &locals, strconv, !bound("panic"))
            else {
                continue;
            };
            if only_32_bit && i32::try_from(value).is_err() {
                continue;
            }
            let fits = match width {
                "int16" => i16::try_from(value).is_ok(),
                "int32" => i32::try_from(value).is_ok(),
                _ => continue,
            };
            if !fits {
                findings.push(RULE.finding(
                    location(&file.path, node, source),
                    vec![location(&file.path, literal, source)],
                ));
            }
        }
    }
    findings
}

fn conversion<'tree, 's>(node: Node<'tree>, source: &'s str) -> Option<(&'s str, Node<'tree>)> {
    let (target, value) = if node.kind() == "call_expression" {
        (node.child_by_field_name("function")?, only_argument(node)?)
    } else {
        (
            node.child_by_field_name("type")?,
            node.child_by_field_name("operand")?,
        )
    };
    let target = text(target, source);
    (matches!(target, "int16" | "int32") && value.kind() == "identifier").then_some((target, value))
}

fn only_argument(node: Node<'_>) -> Option<Node<'_>> {
    let mut args = children(node.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let arg = args.next()?;
    args.next().is_none().then_some(arg)
}

fn checked_atoi<'tree>(
    file: &'tree File,
    cast: Node<'tree>,
    mut argument: Node<'tree>,
    locals: &HashSet<&str>,
    strconv: &str,
    builtin_panic: bool,
) -> Option<(Node<'tree>, i64)> {
    let source = &file.source;
    let mut statement = direct_statement(cast)?;
    for _ in 0..12 {
        let Some(previous) = previous_statement(statement) else {
            break;
        };
        let Some(original) = adjacent_alias(previous, argument, source) else {
            break;
        };
        statement = previous;
        argument = original;
    }
    let previous = previous_statement(statement);
    let (binding, guard, operator) = if let Some(guard) = previous {
        if guard.kind() != "if_statement"
            || guard.child_by_field_name("initializer").is_some()
            || guard.child_by_field_name("alternative").is_some()
            || !returns_on_error(guard, source, builtin_panic)
        {
            return None;
        }
        (previous_statement(guard)?, guard, "!=")
    } else {
        let block = statement.parent()?.parent()?;
        let guard = block
            .parent()
            .filter(|node| node.kind() == "if_statement")?;
        if guard.child_by_field_name("consequence") != Some(block) {
            return None;
        }
        (guard.child_by_field_name("initializer")?, guard, "==")
    };
    if binding.kind() != "short_var_declaration" {
        return None;
    }
    let (error, call) = two_result_call(binding)?;
    let value = binding.child_by_field_name("left")?.named_child(0)?;
    if value.kind() != "identifier"
        || text(value, source) != text(argument, source)
        || error.kind() != "identifier"
        || text(error, source) == "_"
        || !checks_error(guard, error, operator, source)
    {
        return None;
    }
    let func = call.child_by_field_name("function")?;
    if func.kind() != "selector_expression"
        || text(func.child_by_field_name("operand")?, source) != strconv
        || text(func.child_by_field_name("field")?, source) != "Atoi"
    {
        return None;
    }
    let literal = only_argument(call)?;
    Some((
        literal,
        package_string(file, literal, locals)?.parse().ok()?,
    ))
}

fn adjacent_alias<'tree>(
    statement: Node<'tree>,
    target: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if statement.kind() != "short_var_declaration" {
        return None;
    }
    let left = single_child(statement.child_by_field_name("left")?)?;
    let right = single_child(statement.child_by_field_name("right")?)?;
    (left.kind() == "identifier"
        && right.kind() == "identifier"
        && text(left, source) == text(target, source)
        && text(left, source) != text(right, source))
    .then_some(right)
}

fn only_32_bit_targets(file: &File) -> bool {
    let int32 = |arch| matches!(arch, "386" | "arm" | "mips" | "mipsle" | "wasm");
    let name = file.path.rsplit('/').next().unwrap_or(&file.path);
    if let Some(stem) = name.strip_suffix(".go") {
        let stem = stem.strip_suffix("_test").unwrap_or(stem);
        if stem.rsplit_once('_').is_some_and(|(_, arch)| int32(arch)) {
            return true;
        }
    }
    children(file.root())
        .take_while(|node| node.kind() != "package_clause")
        .filter(|node| node.kind() == "comment")
        .filter_map(|node| text(node, &file.source).strip_prefix("//go:build "))
        .any(|constraint| {
            constraint
                .split("||")
                .all(|alternative| alternative.split("&&").any(|tag| int32(tag.trim())))
        })
}

fn direct_statement(cast: Node<'_>) -> Option<Node<'_>> {
    let values = cast.parent().filter(|node| {
        node.kind() == "expression_list"
            && children(*node).filter(|value| !value.is_extra()).count() == 1
    })?;
    let statement = values.parent()?;
    if statement.parent()?.kind() != "statement_list" {
        return None;
    }
    match statement.kind() {
        "return_statement" => Some(statement),
        "short_var_declaration" | "assignment_statement"
            if statement.child_by_field_name("right") == Some(values) =>
        {
            let targets = statement.child_by_field_name("left")?;
            let mut targets = children(targets).filter(|target| !target.is_extra());
            let target = targets.next()?;
            (targets.next().is_none() && matches!(target.kind(), "identifier" | "blank_identifier"))
                .then_some(statement)
        }
        _ => None,
    }
}

fn previous_statement(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), |sibling| {
        sibling.prev_named_sibling()
    })
    .find(|node| !node.is_extra())
}

fn checks_error(guard: Node<'_>, error: Node<'_>, operator: &str, source: &str) -> bool {
    let condition = || {
        let test = guard.child_by_field_name("condition")?;
        if test.kind() != "binary_expression"
            || test.child_by_field_name("operator")?.kind() != operator
        {
            return None;
        }
        let left = text(test.child_by_field_name("left")?, source);
        let right = text(test.child_by_field_name("right")?, source);
        let error = text(error, source);
        Some((left == error && right == "nil") || (right == error && left == "nil"))
    };
    condition().unwrap_or_default()
}

fn returns_on_error(guard: Node<'_>, source: &str, builtin_panic: bool) -> bool {
    let body = guard
        .child_by_field_name("consequence")
        .and_then(|block| children(block).find(|node| node.kind() == "statement_list"));
    let Some(body) = body else {
        return false;
    };
    let mut statements = children(body).filter(|node| !node.is_extra());
    let Some(statement) = statements.next() else {
        return false;
    };
    if statements.next().is_some() {
        return false;
    }
    statement.kind() == "return_statement"
        || (builtin_panic
            && statement.kind() == "expression_statement"
            && statement.named_child(0).is_some_and(|call| {
                call.kind() == "call_expression"
                    && call
                        .child_by_field_name("function")
                        .is_some_and(|callee| text(callee, source) == "panic")
                    && only_argument(call).is_some()
            }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_checked_atoi_literals_only_when_the_destination_is_too_small() {
        let source = r#"package checks
import decimal "strconv"
func parse() {
    v, err := decimal.Atoi("-32769")
    if err != nil { return }
    _ = int16(v)
    v, err = decimal.Atoi("2147483648")
    if err != nil { panic(err) }
    _ = int32(v)
}
func conditional() {
    if n, err := decimal.Atoi("2147483648"); nil == err {
        _ = int32(n)
    }
}
func boundaries() {
    n, err := decimal.Atoi("-32768")
    if err != nil { panic(err) }
    _ = int16(n)
}
func guarded() {
    n, err := decimal.Atoi("32768")
    if err != nil { return }
    if n > 32767 { return }
    _ = int16(n)
}
func shadow() {
    type int16 int64
    n, err := decimal.Atoi("32768")
    if err != nil { return }
    _ = int16(n)
}
func changedDuringEvaluation() {
    n, err := decimal.Atoi("32768")
    if err != nil { return }
    _, _ = reset(&n), int16(n)
}
func reset(n *int) int {
    *n = 0
    return 0
}
func panicStyle() {
    n, err := decimal.Atoi("2147483648")
    if err != nil { panic(err) }
    _ = int32(n)
}
"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("checks.go"), source).unwrap();
        let hits = super::super::run(directory.path(), &["checks.go".into()])
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.related_locations.unwrap()[0].range.start_line,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(hits, [(6, 4), (13, 12), (45, 43)]);
    }
}
