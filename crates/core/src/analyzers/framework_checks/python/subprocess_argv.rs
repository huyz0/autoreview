use tree_sitter::Node;

use super::{
    arguments::{call_arguments, plain_string},
    children,
    conditions::{in_unreachable_suite, os_name_comparison},
    location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};

pub(super) const RULE: Rule = Rule {
    id: "python-subprocess-posix-argv-collapsed-to-string",
    category: "correctness",
    subcategories: &["process.argument-handling"],
    title: "Python joins a POSIX subprocess argument vector into one executable name",
    message: "Pass the original list or tuple to the subprocess API so it receives the executable and arguments separately.",
    reference: "https://docs.python.org/3/library/subprocess.html#subprocess.Popen",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    if file.path.ends_with(".pyi") || in_unreachable_suite(call) {
        return None;
    }
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let target = file.resolve(callee)?;
    if !matches!(
        target.as_str(),
        "subprocess.Popen"
            | "subprocess.run"
            | "subprocess.call"
            | "subprocess.check_call"
            | "subprocess.check_output"
    ) {
        return None;
    }
    let (positional, options) = call_arguments(file.source, call)?;
    if options.contains_key("executable")
        || options
            .get("shell")
            .is_some_and(|value| unparenthesized(*value).kind() != "false")
    {
        return None;
    }
    let program = match (positional.as_slice(), options.get("args")) {
        ([program], None) | ([], Some(program)) => *program,
        _ => return None,
    };
    let guard = posix_executable_guard(file, call)?;
    let joined = file.bindings.private_expression(program, call.end_byte())?;
    if joined.kind() != "call" {
        return None;
    }
    let join = unparenthesized(joined.child_by_field_name("function")?);
    if join.kind() != "attribute"
        || text(join.child_by_field_name("attribute")?, file.source) != "join"
        || plain_string(join.child_by_field_name("object")?, file.source) != Some(" ")
    {
        return None;
    }
    let (positional, options) = call_arguments(file.source, joined)?;
    let [source] = positional.as_slice() else {
        return None;
    };
    if !options.is_empty() {
        return None;
    }
    let vector = file.bindings.private_expression(*source, call.end_byte())?;
    if !matches!(vector.kind(), "list" | "tuple") {
        return None;
    }
    let mut items = children(vector).filter(|item| !item.is_extra()).peekable();
    if !sys_executable(file, items.next()?)
        || items.peek().is_none()
        || items.any(|item| plain_string(item, file.source).is_none())
    {
        return None;
    }
    let mut site = location(file.path, call, file.source);
    site.snippet = "subprocess program with joined arguments".into();
    let related = [guard, vector]
        .into_iter()
        .filter(|node| node.start_position().row != call.start_position().row)
        .map(|node| {
            let mut related = location(file.path, node, file.source);
            related.snippet = if node == guard {
                "POSIX executable guard"
            } else {
                "Original argument vector"
            }
            .into();
            related
        })
        .collect();
    Some(RULE.finding(site, related))
}

fn posix_executable_guard<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    std::iter::successors(Some(call), Node::parent)
        .take_while(|node| {
            !matches!(
                node.kind(),
                "function_definition" | "lambda" | "class_definition"
            )
        })
        .find_map(|suite| {
            let branch = suite.parent()?;
            if !matches!(branch.kind(), "if_statement" | "elif_clause")
                || branch.child_by_field_name("consequence") != Some(suite)
            {
                return None;
            }
            let condition = unparenthesized(branch.child_by_field_name("condition")?);
            if condition.kind() != "boolean_operator"
                || condition.child_by_field_name("operator")?.kind() != "and"
            {
                return None;
            }
            let left = condition.child_by_field_name("left")?;
            let right = condition.child_by_field_name("right")?;
            let posix = |node| os_name_comparison(file, node) == Some(("posix", "=="));
            ((posix(left) && sys_executable(file, right))
                || (posix(right) && sys_executable(file, left)))
            .then_some(condition)
        })
}

fn sys_executable<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> bool {
    file.resolve(unparenthesized(node)).as_deref() == Some("sys.executable")
}
