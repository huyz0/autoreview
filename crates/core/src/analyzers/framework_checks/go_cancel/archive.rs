use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    super::{children, descendants, location, text, Rule},
    package,
};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-zip-entry-name-to-filesystem-write",
    category: "security",
    subcategories: &["filesystem.path-containment"],
    title: "ZIP entry name controls an extraction destination",
    message: "Joining the entry name to an output directory does not enforce containment. Use traversal-resistant rooted filesystem operations when extracting untrusted archives.",
    reference: "https://go.dev/blog/osroot",
};

pub(super) fn findings(file: &package::File) -> Vec<AgentFinding> {
    if !file.source.contains(".Name") && !file.source.contains("archive/zip") {
        return Vec::new();
    }
    let Some(imports) = Imports::read(file) else {
        return Vec::new();
    };
    file.functions()
        .filter(|function| {
            let names = package::local_names(*function, &file.source);
            [imports.zip, imports.filepath, imports.os]
                .iter()
                .all(|alias| !names.contains(alias))
        })
        .flat_map(|function| imports.check_function(file, function))
        .collect()
}

struct Imports<'s> {
    zip: &'s str,
    filepath: &'s str,
    os: &'s str,
}

impl<'s> Imports<'s> {
    fn read(file: &'s package::File) -> Option<Self> {
        Some(Self {
            zip: package::package_alias(file, "archive/zip", "zip")?,
            filepath: package::package_alias(file, "path/filepath", "filepath")?,
            os: package::package_alias(file, "os", "os")?,
        })
    }

    fn check_function(&self, file: &package::File, function: Node<'_>) -> Vec<AgentFinding> {
        let Some(params) = function.child_by_field_name("parameters") else {
            return Vec::new();
        };
        let Some(body) = function
            .child_by_field_name("body")
            .and_then(statement_list)
        else {
            return Vec::new();
        };
        let receivers: Vec<_> = children(params)
            .filter_map(|param| {
                let ty = param.child_by_field_name("type")?;
                reader_type(ty, self.zip, &file.source).then_some((param, ty))
            })
            .flat_map(|(param, ty)| {
                let mut cursor = param.walk();
                param
                    .children_by_field_name("name", &mut cursor)
                    .map(|name| (text(name, &file.source), ty))
                    .collect::<Vec<_>>()
            })
            .collect();
        descendants(body)
            .filter(|node| node.kind() == "for_statement")
            .filter(|node| {
                std::iter::successors(node.parent(), |parent| parent.parent())
                    .take_while(|parent| *parent != body)
                    .all(|parent| parent.kind() != "func_literal")
            })
            .filter_map(|loop_node| {
                let (reader, entry) = range_entry(loop_node, &file.source)?;
                let reader =
                    self.reader_evidence(loop_node, body, reader, &receivers, &file.source)?;
                let range_body = statement_list(loop_node.child_by_field_name("body")?)?;
                Some(
                    Extraction {
                        entry,
                        source: &file.source,
                        imports: self,
                        reader,
                        range_body,
                    }
                    .writes(file, range_body),
                )
            })
            .flatten()
            .collect()
    }

    fn reader_evidence<'t>(
        &self,
        mut site: Node<'t>,
        body: Node<'t>,
        mut name: &'s str,
        parameters: &[(&str, Node<'t>)],
        source: &'s str,
    ) -> Option<Node<'t>> {
        loop {
            match prior_binding(site, body, name, source) {
                None => {
                    return parameters
                        .iter()
                        .find_map(|&(parameter, ty)| (parameter == name).then_some(ty))
                }
                Some(Binding::Typed(ty)) => return reader_type(ty, self.zip, source).then_some(ty),
                Some(Binding::Value(value)) if value.kind() == "identifier" => {
                    name = text(value, source);
                    site = value;
                }
                Some(Binding::Value(value)) => {
                    return matches!(
                        package_call(value, self.zip, source),
                        Some("OpenReader" | "NewReader")
                    )
                    .then_some(value);
                }
                Some(Binding::Unknown) => return None,
            }
        }
    }
}

struct Extraction<'a, 's, 't> {
    entry: &'s str,
    source: &'s str,
    imports: &'a Imports<'s>,
    reader: Node<'t>,
    range_body: Node<'t>,
}

impl<'t> Extraction<'_, '_, 't> {
    fn writes(&self, file: &package::File, block: Node<'t>) -> Vec<AgentFinding> {
        let mut findings = Vec::new();
        self.block_writes(file, block, &mut findings);
        findings
    }

    fn block_writes(
        &self,
        file: &package::File,
        block: Node<'t>,
        findings: &mut Vec<AgentFinding>,
    ) {
        for statement in children(block) {
            if self.replaces_entry(statement) || self.continue_unless_local(statement) {
                break;
            }
            self.statement_writes(file, statement, findings);
        }
    }

    fn statement_writes(
        &self,
        file: &package::File,
        statement: Node<'t>,
        findings: &mut Vec<AgentFinding>,
    ) {
        match statement.kind() {
            "block" => {
                if let Some(body) = statement_list(statement) {
                    self.block_writes(file, body, findings);
                }
            }
            "if_statement" => {
                let condition = statement.child_by_field_name("condition");
                if !condition.is_some_and(|node| self.is_local_check(node)) {
                    if let Some(branch) = statement.child_by_field_name("consequence") {
                        self.statement_writes(file, branch, findings);
                    }
                }
                if condition
                    .and_then(negated_operand)
                    .is_some_and(|node| self.is_local_check(node))
                {
                    return;
                }
                if let Some(branch) = statement.child_by_field_name("alternative") {
                    self.statement_writes(file, branch, findings);
                }
            }
            _ => {
                findings.extend(direct_values(statement).filter_map(|call| self.write(file, call)))
            }
        }
    }

    fn write(&self, file: &package::File, call: Node<'t>) -> Option<AgentFinding> {
        let write = package_call(call, self.imports.os, self.source)?;
        let mut args = arguments(call);
        let destination = args.next()?;
        let writes = match write {
            "Create" | "WriteFile" | "Mkdir" | "MkdirAll" => true,
            "OpenFile" => args
                .next()
                .and_then(|flags| self.bound_value(flags))
                .is_some_and(|flags| self.open_for_write(flags)),
            _ => false,
        };
        if !writes {
            return None;
        }
        let name = self.join_entry(self.bound_value(destination)?)?;
        let related = vec![
            location(&file.path, name, self.source),
            location(&file.path, self.reader, self.source),
        ];
        let mut finding = RULE.finding(location(&file.path, call, self.source), related);
        finding
            .meta
            .get_or_insert_with(Default::default)
            .insert("cwe".into(), serde_json::json!(["CWE-22"]));
        Some(finding)
    }

    fn open_for_write(&self, flags: Node<'t>) -> bool {
        if flags.kind() == "parenthesized_expression" {
            return only_child(flags).is_some_and(|node| self.open_for_write(node));
        }
        if flags.kind() == "binary_expression"
            && flags
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "|")
        {
            return ["left", "right"].into_iter().any(|name| {
                flags
                    .child_by_field_name(name)
                    .is_some_and(|node| self.open_for_write(node))
            });
        }
        matches!(
            selector(flags, self.source),
            Some((alias, "O_CREATE" | "O_WRONLY" | "O_RDWR" | "O_TRUNC")) if alias == self.imports.os
        )
    }

    fn bound_value(&self, mut argument: Node<'t>) -> Option<Node<'t>> {
        while argument.kind() == "identifier" {
            let name = text(argument, self.source);
            let Binding::Value(value) =
                prior_binding(argument, self.range_body, name, self.source)?
            else {
                return None;
            };
            argument = value;
        }
        Some(argument)
    }

    fn join_entry(&self, join: Node<'t>) -> Option<Node<'t>> {
        (package_call(join, self.imports.filepath, self.source)? == "Join").then_some(())?;
        let mut args = arguments(join);
        let root = args.next()?;
        let entry = args.next()?;
        (matches!(
            root.kind(),
            "identifier" | "interpreted_string_literal" | "raw_string_literal"
        ) && self.is_entry_name(entry)
            && args.next().is_none())
        .then_some(entry)
    }

    fn replaces_entry(&self, statement: Node<'_>) -> bool {
        descendants(statement).any(|node| {
            direct_binding(node, self.entry, self.source).is_some()
                || node.kind() == "assignment_statement"
                    && node
                        .child_by_field_name("left")
                        .into_iter()
                        .flat_map(children)
                        .any(|target| self.is_entry_name(target))
        })
    }

    fn is_entry_name(&self, node: Node<'_>) -> bool {
        selector(node, self.source) == Some((self.entry, "Name"))
    }

    fn continue_unless_local(&self, guard: Node<'_>) -> bool {
        let Some(condition) = guard.child_by_field_name("condition") else {
            return false;
        };
        if guard.kind() != "if_statement"
            || guard.child_by_field_name("initializer").is_some()
            || guard.child_by_field_name("alternative").is_some()
        {
            return false;
        }
        let Some((call, body)) =
            negated_operand(condition).zip(guard.child_by_field_name("consequence"))
        else {
            return false;
        };
        self.is_local_check(call)
            && statement_list(body)
                .and_then(only_child)
                .is_some_and(|stmt| {
                    matches!(
                        stmt.kind(),
                        "continue_statement" | "return_statement" | "break_statement"
                    )
                })
    }

    fn is_local_check(&self, call: Node<'_>) -> bool {
        package_call(call, self.imports.filepath, self.source) == Some("IsLocal")
            && arguments(call)
                .next()
                .is_some_and(|arg| self.is_entry_name(arg))
    }
}

fn negated_operand(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "unary_expression" && node.child_by_field_name("operator")?.kind() == "!")
        .then(|| node.child_by_field_name("operand"))
        .flatten()
}

fn reader_type(mut ty: Node<'_>, zip: &str, source: &str) -> bool {
    if ty.kind() == "pointer_type" {
        let Some(target) = ty.named_child(0) else {
            return false;
        };
        ty = target;
    }
    ty.kind() == "qualified_type"
        && ty
            .child_by_field_name("package")
            .is_some_and(|part| text(part, source) == zip)
        && ty
            .child_by_field_name("name")
            .is_some_and(|part| matches!(text(part, source), "Reader" | "ReadCloser"))
}

fn range_entry<'s>(loop_node: Node<'_>, source: &'s str) -> Option<(&'s str, &'s str)> {
    let range = children(loop_node).find(|part| part.kind() == "range_clause")?;
    let (reader, "File") = selector(range.child_by_field_name("right")?, source)? else {
        return None;
    };
    let mut cursor = range.walk();
    if !range.children(&mut cursor).any(|part| part.kind() == ":=") {
        return None;
    }
    let left = range.child_by_field_name("left")?;
    let entry = children(left)
        .filter(|part| part.kind() != "comment")
        .nth(1)?;
    (entry.kind() == "identifier").then(|| (reader, text(entry, source)))
}

fn package_call<'s>(call: Node<'_>, expected: &str, source: &'s str) -> Option<&'s str> {
    (call.kind() == "call_expression").then_some(())?;
    let (selector_alias, name) = selector(call.child_by_field_name("function")?, source)?;
    (selector_alias == expected).then_some(name)
}

fn selector<'s>(node: Node<'_>, source: &'s str) -> Option<(&'s str, &'s str)> {
    if node.kind() != "selector_expression" {
        return None;
    }
    let operand = node
        .child_by_field_name("operand")
        .filter(|operand| operand.kind() == "identifier")?;
    Some((
        text(operand, source),
        text(node.child_by_field_name("field")?, source),
    ))
}

fn arguments(call: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    call.child_by_field_name("arguments")
        .into_iter()
        .flat_map(children)
        .filter(|part| part.kind() != "comment")
}

fn direct_values(statement: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let values = if statement.kind() == "expression_statement" {
        Some(statement)
    } else {
        statement.child_by_field_name("right")
    };
    values.into_iter().flat_map(children)
}

fn statement_list(block: Node<'_>) -> Option<Node<'_>> {
    children(block).find(|part| part.kind() == "statement_list")
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|part| part.kind() != "comment");
    let result = parts.next()?;
    parts.next().is_none().then_some(result)
}

enum Binding<'t> {
    Value(Node<'t>),
    Typed(Node<'t>),
    Unknown,
}

fn prior_binding<'t>(
    site: Node<'t>,
    boundary: Node<'t>,
    name: &str,
    source: &str,
) -> Option<Binding<'t>> {
    for node in
        std::iter::successors(Some(site), |part| part.parent()).take_while(|part| *part != boundary)
    {
        let parent = node.parent()?;
        if parent.kind() == "statement_list" {
            for sibling in
                std::iter::successors(node.prev_named_sibling(), |part| part.prev_named_sibling())
            {
                if let Some(binding) = direct_binding(sibling, name, source) {
                    return Some(binding);
                }
                // A write from a branch leaves the reaching value unresolved.
                if matches!(
                    sibling.kind(),
                    "block"
                        | "for_statement"
                        | "if_statement"
                        | "select_statement"
                        | "expression_switch_statement"
                        | "type_switch_statement"
                ) && descendants(sibling)
                    .any(|part| direct_binding(part, name, source).is_some())
                {
                    return Some(Binding::Unknown);
                }
            }
        }
        if node.kind() == "block" {
            if let Some(initializer) = parent
                .child_by_field_name("initializer")
                .or_else(|| children(parent).find(|part| part.kind() == "range_clause"))
            {
                if let Some(binding) = direct_binding(initializer, name, source) {
                    return Some(binding);
                }
            }
        }
    }
    None
}

fn direct_binding<'t>(statement: Node<'t>, name: &str, source: &str) -> Option<Binding<'t>> {
    match statement.kind() {
        "assignment_statement" | "short_var_declaration" | "range_clause" => {
            let left = statement.child_by_field_name("left")?;
            let index = children(left)
                .filter(|part| part.kind() != "comment")
                .position(|part| part.kind() == "identifier" && text(part, source) == name)?;
            let plain_assignment = statement.kind() == "short_var_declaration"
                || statement
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "=");
            if !plain_assignment {
                return Some(Binding::Unknown);
            }
            Some(
                direct_values(statement)
                    .filter(|part| part.kind() != "comment")
                    .nth(index)
                    .map_or(Binding::Unknown, Binding::Value),
            )
        }
        "var_declaration" | "const_declaration" => descendants(statement)
            .filter(|node| matches!(node.kind(), "var_spec" | "const_spec"))
            .find_map(|spec| {
                let mut cursor = spec.walk();
                let index = spec
                    .children_by_field_name("name", &mut cursor)
                    .position(|part| text(part, source) == name)?;
                let value = spec
                    .child_by_field_name("value")
                    .into_iter()
                    .flat_map(children)
                    .filter(|part| part.kind() != "comment")
                    .nth(index);
                Some(match (value, spec.child_by_field_name("type")) {
                    (Some(value), _) => Binding::Value(value),
                    (None, Some(ty)) => Binding::Typed(ty),
                    _ => Binding::Unknown,
                })
            }),
        _ => None,
    }
}
