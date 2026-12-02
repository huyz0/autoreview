use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{argument_at, Argument};
use super::{
    calls, children, defaults, descendants, location, single_statement_expression, text,
    unparenthesized, PythonBindings, Rule,
};

pub(super) const RULE: Rule = Rule {
    id: "python-attrs-field-shares-mutable-default",
    category: "correctness",
    subcategories: &["correctness.shared-state"],
    title: "attrs field shares a mutable container default",
    message: "Use a per-instance factory for the container so instances can modify their fields independently.",
    reference: "https://www.attrs.org/en/stable/init.html#defaults",
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldMode {
    Inferred,
    Annotated,
    Explicit,
}

#[derive(Clone, Copy)]
enum FieldApi {
    Modern,
    Legacy,
}

struct Field<'tree> {
    statement: Node<'tree>,
    value: Node<'tree>,
    explicit: Option<FieldApi>,
    annotated: bool,
}

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    class: Node<'tree>,
) -> Option<Vec<AgentFinding>> {
    if class.has_error() || !ordinary_bases(file, class) {
        return None;
    }
    let wrapper = class
        .parent()
        .filter(|node| node.kind() == "decorated_definition")?;
    let mut decorators = children(wrapper).filter(|node| node.kind() == "decorator");
    let decorator = children(decorators.next()?).find(|node| !node.is_extra())?;
    if decorators.next().is_some() {
        return None;
    }
    let mode = decorator_mode(file, decorator)?;
    let fields = class_fields(file, class)?;
    let unannotated = fields
        .iter()
        .any(|field| field.explicit.is_some() && !field.annotated);
    if mode == FieldMode::Annotated && unannotated {
        return None;
    }
    let includes_annotations =
        mode == FieldMode::Annotated || (mode == FieldMode::Inferred && !unannotated);
    Some(
        fields
            .into_iter()
            .filter_map(|field| {
                let default = match field.explicit {
                    Some(api) => explicit_default(file, field.value, api)?,
                    None if includes_annotations && field.annotated => field.value,
                    None => return None,
                };
                defaults::is_mutable_container(default, &file.bindings).then(|| {
                    RULE.finding(
                        location(file.path, field.statement, file.source),
                        vec![location(file.path, default, file.source)],
                    )
                })
            })
            .collect(),
    )
}

fn ordinary_bases<'tree>(file: &PythonBindings<'_, 'tree>, class: Node<'tree>) -> bool {
    class
        .child_by_field_name("superclasses")
        .is_none_or(|bases| {
            let mut bases = children(bases).filter(|node| !node.is_extra());
            match bases.next() {
                Some(base) => {
                    bases.next().is_none() && file.resolve(base).as_deref() == Some("object")
                }
                None => true,
            }
        })
}

fn decorator_mode<'tree>(
    file: &PythonBindings<'_, 'tree>,
    decorator: Node<'tree>,
) -> Option<FieldMode> {
    let expression = unparenthesized(decorator);
    let target = if expression.kind() == "call" {
        expression.child_by_field_name("function")?
    } else {
        expression
    };
    let default_mode = match known_target(file, target)?.as_str() {
        "attrs.define" | "attrs.mutable" | "attrs.frozen" | "attr.define" | "attr.mutable"
        | "attr.frozen" => FieldMode::Inferred,
        "attr.s" | "attr.attrs" => FieldMode::Explicit,
        _ => return None,
    };
    if expression.kind() != "call" {
        return Some(default_mode);
    }
    if positional_arguments(expression) != Some(0) {
        return None;
    }
    if ["these", "field_transformer", "on_setattr"]
        .iter()
        .any(|key| !unset_keyword(file, expression, key))
    {
        return None;
    }
    let init = argument_at(expression, usize::MAX, "init", file.source)?;
    if matches!(init, Argument::Value(value) if !matches!(value.kind(), "true" | "none")) {
        return None;
    }
    match argument_at(expression, usize::MAX, "auto_attribs", file.source)? {
        Argument::Omitted => Some(default_mode),
        Argument::Value(value) => match value.kind() {
            "true" => Some(FieldMode::Annotated),
            "false" => Some(FieldMode::Explicit),
            "none" => Some(default_mode),
            _ => None,
        },
    }
}

fn class_fields<'tree>(
    file: &PythonBindings<'_, 'tree>,
    class: Node<'tree>,
) -> Option<Vec<Field<'tree>>> {
    let mut fields = Vec::new();
    let mut seen = HashSet::new();
    let body = class.child_by_field_name("body")?;
    for statement in children(body).filter(|node| !node.is_extra()) {
        let node = match statement.kind() {
            "expression_statement" => single_statement_expression(statement)?,
            "decorated_definition" => statement.child_by_field_name("definition")?,
            _ => statement,
        };
        let name = match node.kind() {
            "assignment" => node.child_by_field_name("left")?,
            "function_definition" | "class_definition" => node.child_by_field_name("name")?,
            "pass_statement" => continue,
            "string" if !descendants(node).any(|part| part.kind() == "interpolation") => continue,
            _ => return None,
        };
        if name.kind() != "identifier" {
            return None;
        }
        let name = text(name, file.source);
        if !seen.insert(name)
            || matches!(
                name,
                "__init__"
                    | "__attrs_init__"
                    | "__attrs_pre_init__"
                    | "__attrs_post_init__"
                    | "__setattr__"
            )
        {
            return None;
        }
        if node.kind() != "assignment" {
            continue;
        }
        let Some(value) = node.child_by_field_name("right").map(unparenthesized) else {
            continue;
        };
        if matches!(value.kind(), "assignment" | "augmented_assignment") {
            return None;
        }
        let annotated = if let Some(annotation) = node.child_by_field_name("type") {
            if descendants(annotation).any(|part| {
                if part.kind() == "string" || text(part, file.source) == "ClassVar" {
                    return true;
                }
                matches!(part.kind(), "identifier" | "attribute")
                    && file.resolve(part).is_some_and(|target| {
                        matches!(
                            target.as_str(),
                            "typing.ClassVar" | "typing_extensions.ClassVar"
                        )
                    })
            }) {
                continue;
            }
            true
        } else {
            false
        };
        let explicit = value
            .child_by_field_name("function")
            .and_then(|target| known_target(file, target))
            .and_then(|target| match target.as_str() {
                "attrs.field" | "attr.field" => Some(FieldApi::Modern),
                "attr.ib" | "attr.attrib" => Some(FieldApi::Legacy),
                _ => None,
            });
        fields.push(Field {
            statement: node,
            value,
            explicit,
            annotated,
        });
    }
    Some(fields)
}

fn explicit_default<'tree>(
    file: &PythonBindings<'_, 'tree>,
    field: Node<'tree>,
    api: FieldApi,
) -> Option<Node<'tree>> {
    let position = match api {
        FieldApi::Modern if positional_arguments(field)? == 0 => usize::MAX,
        FieldApi::Legacy if positional_arguments(field)? <= 1 => 0,
        _ => return None,
    };
    if ["factory", "converter", "validator", "on_setattr"]
        .iter()
        .any(|key| !unset_keyword(file, field, key))
    {
        return None;
    }
    match argument_at(field, usize::MAX, "init", file.source)? {
        Argument::Omitted => {}
        Argument::Value(value) if value.kind() == "true" => {}
        _ => return None,
    }
    match argument_at(field, position, "default", file.source)? {
        Argument::Value(default) => Some(default),
        Argument::Omitted => None,
    }
}

fn positional_arguments(call: Node<'_>) -> Option<usize> {
    let args = call.child_by_field_name("arguments")?;
    Some(
        children(args)
            .filter(|node| !node.is_extra() && node.kind() != "keyword_argument")
            .count(),
    )
}

fn unset_keyword<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>, key: &str) -> bool {
    match argument_at(call, usize::MAX, key, file.source) {
        Some(Argument::Omitted) => true,
        Some(Argument::Value(value)) => unparenthesized(value).kind() == "none",
        None => false,
    }
}

fn known_target<'tree>(file: &PythonBindings<'_, 'tree>, callee: Node<'tree>) -> Option<String> {
    let target = file
        .bindings
        .resolve_aliases_with_member_writes(callee, |_| false)?;
    (target.import.is_some() && !calls::local_module(file.project, file.path, &target.name))
        .then_some(target.name)
}
