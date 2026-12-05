use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    column_getter, primitive_getter, PREPARED, REEXECUTED, RESULT_SET, STATEMENT, WRONG_COLUMN,
};
use crate::analyzers::framework_checks::{
    descendants,
    kotlin_syntax::{declared_name, local_call_binding, statements},
    location, text, Rule,
};

pub(in crate::analyzers::framework_checks) const NULL_CHECK: Rule = Rule {
    id: "kotlin-jdbc-was-null-checks-later-column",
    ..WRONG_COLUMN
};

pub(in crate::analyzers::framework_checks) const REEXECUTION: Rule = Rule {
    id: "kotlin-jdbc-statement-reexecution-closes-result",
    ..REEXECUTED
};

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if root.has_error() || !(source.contains("wasNull") || source.contains("executeQuery")) {
        return Vec::new();
    }
    let types = JdbcImports::new(root, source);
    descendants(root)
        .filter(|node| node.kind() == "return_expression")
        .filter_map(|returned| {
            let block = returned.parent()?;
            if block.kind() != "block" {
                return None;
            }
            let function = block.parent()?.parent()?;
            if function.kind() != "function_declaration" {
                return None;
            }
            let value = only_child(returned)?;
            let (rule, anchor, evidence) = match value.kind() {
                "if_expression" => {
                    let (check, evidence) = wrong_column(value, returned, function, &types)?;
                    (&NULL_CHECK, check, evidence)
                }
                "call_expression" => {
                    let evidence = reexecution(value, returned, function, &types)?;
                    (&REEXECUTION, value, evidence)
                }
                _ => return None,
            };
            Some(
                rule.finding(
                    location(path, anchor, source),
                    evidence
                        .into_iter()
                        .map(|node| location(path, node, source))
                        .collect(),
                ),
            )
        })
        .collect()
}

fn wrong_column<'t>(
    selected: Node<'t>,
    returned: Node<'t>,
    function: Node<'t>,
    types: &JdbcImports<'_>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let check = selected.child_by_field_name("condition")?;
    let mut branches = statements(selected);
    if branches.next()? != check || types.source_text(branches.next()?) != "null" {
        return None;
    }
    let alternative = branches.next()?;
    let null_test = types.member_call(check)?;
    if branches.next().is_some() || null_test.method != "wasNull" || !null_test.args.is_empty() {
        return None;
    }
    let target = types.parameter(function, returned, null_test.receiver, &[RESULT_SET])?;

    let intervening = previous(returned)?;
    let later = call_value(intervening)?;
    let (saved, _, first) = local_call_binding(previous(intervening)?)?;
    let getter = types.member_call(first)?;
    let intervening_getter = types.member_call(later)?;
    if !types.matches_identifier(alternative, saved)
        || !primitive_getter(getter.method)
        || !column_getter(intervening_getter.method)
        || !types.matches_identifier(getter.receiver, target)
        || !types.matches_identifier(intervening_getter.receiver, target)
    {
        return None;
    }
    let [column] = getter.args.as_slice() else {
        return None;
    };
    let [other] = intervening_getter.args.as_slice() else {
        return None;
    };
    types
        .different_columns(*column, *other)
        .then_some((check, [first, later, target]))
}

fn reexecution<'t>(
    read: Node<'t>,
    returned: Node<'t>,
    function: Node<'t>,
    types: &JdbcImports<'_>,
) -> Option<[Node<'t>; 3]> {
    let consume = types.member_call(read)?;
    if !match consume.args.as_slice() {
        [] => consume.method == "next",
        [column] => {
            column_getter(consume.method)
                && matches!(column.kind(), "number_literal" | "string_literal")
        }
        _ => false,
    } {
        return None;
    }
    let intervening = previous(returned)?;
    let execute = call_value(intervening)?;
    let (result, annotation, first) = local_call_binding(previous(intervening)?)?;
    if !types.matches_identifier(consume.receiver, result)
        || annotation.is_some_and(|node| types.qualified_type(node) != Some(RESULT_SET))
    {
        return None;
    }
    let initial = types.member_call(first)?;
    let execute_again = types.member_call(execute)?;
    if initial.method != "executeQuery"
        || !matches!(
            execute_again.method,
            "execute" | "executeQuery" | "executeUpdate" | "executeLargeUpdate"
        )
        || !types.matches_identifier(execute_again.receiver, initial.receiver)
    {
        return None;
    }
    [STATEMENT, PREPARED].into_iter().find_map(|api| {
        let stmt = types.parameter(function, returned, initial.receiver, &[api])?;
        [initial.args.as_slice(), execute_again.args.as_slice()]
            .into_iter()
            .all(|args| match args {
                [] => api == PREPARED,
                [sql] => sql.kind() == "string_literal",
                _ => false,
            })
            .then_some([first, execute, stmt])
    })
}

struct JdbcImports<'s> {
    source: &'s str,
    imports: Vec<(&'s str, &'s str)>,
    shadowing_types: HashSet<&'s str>,
}

impl<'s> JdbcImports<'s> {
    fn new(root: Node<'_>, source: &'s str) -> Self {
        let imports = statements(root)
            .filter(|node| node.kind() == "import")
            .filter(|node| {
                !node
                    .children(&mut node.walk())
                    .any(|part| part.kind() == "*")
            })
            .filter_map(|node| {
                let mut parts = statements(node);
                let name = text(parts.next()?, source);
                let alias = parts.next().map_or_else(
                    || name.rsplit('.').next().unwrap_or(name),
                    |part| text(part, source),
                );
                Some((alias.trim_matches('`'), name))
            })
            .collect();
        let shadowing_types = descendants(root)
            .filter(|node| {
                matches!(
                    node.kind(),
                    "class_declaration" | "object_declaration" | "type_alias" | "type_parameter"
                )
            })
            .filter_map(declared_name)
            .map(|node| text(node, source).trim_matches('`'))
            .collect();
        Self {
            source,
            imports,
            shadowing_types,
        }
    }

    fn source_text(&self, node: Node<'_>) -> &'s str {
        text(node, self.source)
    }

    fn qualified_type(&self, node: Node<'_>) -> Option<&'s str> {
        if node.kind() != "user_type" {
            return None;
        }
        let name = self.source_text(node);
        if let Some((prefix, _)) = name.split_once('.') {
            return (!self.shadowing_types.contains(prefix)
                && !self.imports.iter().any(|(alias, _)| *alias == prefix))
            .then_some(name);
        }
        let short = name.trim_matches('`');
        if self.shadowing_types.contains(short) {
            return None;
        }
        let mut matches = self.imports.iter().filter(|(alias, _)| *alias == short);
        let (_, actual) = matches.next()?;
        matches.next().is_none().then_some(*actual)
    }

    fn parameter<'t>(
        &self,
        function: Node<'t>,
        position: Node<'t>,
        candidate: Node<'t>,
        accepted: &[&str],
    ) -> Option<Node<'t>> {
        if candidate.kind() != "identifier" {
            return None;
        }
        let shadowed = std::iter::successors(previous(position), |node| previous(*node))
            .flat_map(descendants)
            .filter_map(declared_name)
            .any(|local| self.matches_identifier(local, candidate));
        if shadowed {
            return None;
        }
        let parameters =
            statements(function).find(|node| node.kind() == "function_value_parameters")?;
        statements(parameters)
            .filter(|node| node.kind() == "parameter")
            .find_map(|param| {
                let mut parts = statements(param);
                let name = parts.next()?;
                let declared = self.qualified_type(parts.next()?)?;
                (self.matches_identifier(candidate, name) && accepted.contains(&declared))
                    .then_some(name)
            })
    }

    fn matches_identifier(&self, left: Node<'_>, right: Node<'_>) -> bool {
        left.kind() == "identifier"
            && right.kind() == "identifier"
            && self.source_text(left).trim_matches('`') == self.source_text(right).trim_matches('`')
    }

    fn member_call<'t>(&self, call: Node<'t>) -> Option<MemberCall<'t, 's>> {
        if call.kind() != "call_expression" {
            return None;
        }
        let mut parts = statements(call);
        let navigation = parts.next()?;
        let arguments = parts.next()?;
        if navigation.kind() != "navigation_expression"
            || navigation.child(1)?.kind() != "."
            || arguments.kind() != "value_arguments"
            || parts.next().is_some()
        {
            return None;
        }
        let receiver = navigation.named_child(0)?;
        let method = self.source_text(navigation.named_child(1)?);
        let args = statements(arguments)
            .map(|arg| {
                (arg.kind() == "value_argument")
                    .then(|| only_child(arg))
                    .flatten()
            })
            .collect::<Option<Vec<_>>>()?;
        Some(MemberCall {
            receiver,
            method,
            args,
        })
    }

    fn different_columns(&self, first: Node<'_>, later: Node<'_>) -> bool {
        match (first.kind(), later.kind()) {
            ("number_literal", "number_literal") => {
                let first = self
                    .source_text(first)
                    .parse::<u32>()
                    .ok()
                    .filter(|column| *column > 0);
                let later = self
                    .source_text(later)
                    .parse::<u32>()
                    .ok()
                    .filter(|column| *column > 0);
                matches!((first, later), (Some(first), Some(later)) if first != later)
            }
            ("string_literal", "string_literal") => {
                let plain = |node| {
                    let content = self
                        .source_text(node)
                        .strip_prefix('"')?
                        .strip_suffix('"')?;
                    (!content.is_empty() && !content.contains(['$', '"', '\\', '\n', '\r']))
                        .then_some(content)
                };
                matches!((plain(first), plain(later)), (Some(first), Some(later)) if !first.eq_ignore_ascii_case(later))
            }
            _ => false,
        }
    }
}

struct MemberCall<'t, 's> {
    receiver: Node<'t>,
    method: &'s str,
    args: Vec<Node<'t>>,
}

fn call_value(statement: Node<'_>) -> Option<Node<'_>> {
    match statement.kind() {
        "call_expression" => Some(statement),
        "property_declaration" => local_call_binding(statement).map(|(_, _, value)| value),
        _ => None,
    }
}

fn previous(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = statements(node);
    let child = children.next()?;
    children.next().is_none().then_some(child)
}
