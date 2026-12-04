use std::path::Path;

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use crate::analyzers::artifact_policy::read_snapshot_file;

use super::{
    arguments::{argument_at, static_value, Argument},
    children, django, location, text, unparenthesized, PythonBindings, Rule,
};

const RAW: &str = "django.db.models.query.QuerySet.raw";
const EXTRA: &str = "django.db.models.query.QuerySet.extra";

pub(super) const QUERYSET_LEN_METHOD: Rule = Rule {
    id: "django-queryset-nonexistent-len-method",
    category: "correctness",
    subcategories: &["framework.api-usage"],
    title: "Django QuerySet has no len method",
    message:
        "Use count() for a record count, or len(queryset) when you also need the loaded results.",
    reference: "https://docs.djangoproject.com/en/stable/ref/models/querysets/#count",
};

pub(super) fn queryset_len_method<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    if text(callee.child_by_field_name("attribute")?, file.source) != "len" {
        return None;
    }
    let object = callee.child_by_field_name("object")?;
    let model = queryset(file, object, 10, &["values", "values_list", "annotate"])?;
    let mut anchor = location(file.path, call, file.source);
    anchor.snippet = "Django QuerySet len() method call".into();
    Some(QUERYSET_LEN_METHOD.finding(anchor, model.into_iter().collect()))
}

pub(super) fn member_call<'t>(
    file: &PythonBindings<'_, 't>,
    callee: Node<'t>,
) -> Option<(&'static str, Option<Location>)> {
    let callee = unparenthesized(callee);
    let method = match text(callee.child_by_field_name("attribute")?, file.source) {
        "raw" => RAW,
        "extra" if where_sequence(file, callee) => EXTRA,
        _ => return None,
    };
    Some((
        method,
        queryset(file, callee.child_by_field_name("object")?, 10, &[])?,
    ))
}

fn queryset<'t>(
    file: &PythonBindings<'_, 't>,
    expression: Node<'t>,
    fuel: u8,
    additional_methods: &[&str],
) -> Option<Option<Location>> {
    let fuel = fuel.checked_sub(1)?;
    let (node, _) = static_value(&file.bindings, expression);
    if node.kind() == "call" {
        let function = unparenthesized(node.child_by_field_name("function")?);
        if file.resolve(function).is_some_and(|name| {
            matches!(
                name.as_str(),
                "django.db.models.QuerySet" | "django.db.models.query.QuerySet"
            )
        }) {
            return Some(None);
        }
        let name = text(function.child_by_field_name("attribute")?, file.source);
        if matches!(
            name,
            "all"
                | "exclude"
                | "filter"
                | "order_by"
                | "using"
                | "none"
                | "distinct"
                | "reverse"
                | "select_related"
                | "prefetch_related"
                | "get_queryset"
        ) || additional_methods.contains(&name)
        {
            return queryset(
                file,
                function.child_by_field_name("object")?,
                fuel,
                additional_methods,
            );
        }
    }
    if node.kind() != "attribute"
        || text(node.child_by_field_name("attribute")?, file.source) != "objects"
    {
        return None;
    }
    Some(Some(model(file, node.child_by_field_name("object")?)?))
}

fn model<'t>(file: &PythonBindings<'_, 't>, expression: Node<'t>) -> Option<Location> {
    let (expression, _) = static_value(&file.bindings, expression);
    if file.bindings.has_alias_member_write(expression) {
        return None;
    }
    if let Some(class) = file.bindings.class_definition(expression) {
        return model_definition(file, class);
    }
    let target = file.bindings.imported_target(expression)?.name;
    if let Some(found) = file.django_models.borrow().get(&target) {
        return found.clone();
    }
    let found = imported_model(file, &target, model_definition);
    file.django_models
        .borrow_mut()
        .insert(target, found.clone());
    found
}

fn where_sequence<'t>(file: &PythonBindings<'_, 't>, callee: Node<'t>) -> bool {
    let Some(call) = expression_call(callee) else {
        return false;
    };
    let Some(Argument::Value(where_sql)) = argument_at(call, 1, "where", file.source) else {
        return false;
    };
    matches!(
        static_value(&file.bindings, where_sql).0.kind(),
        "list" | "tuple"
    )
}

fn expression_call(callee: Node<'_>) -> Option<Node<'_>> {
    let expression = std::iter::successors(Some(callee), Node::parent)
        .take_while(|node| *node == callee || node.kind() == "parenthesized_expression")
        .last()?;
    expression.parent().filter(|node| {
        node.kind() == "call" && node.child_by_field_name("function") == Some(expression)
    })
}

pub(super) fn imported_model<T>(
    file: &PythonBindings<'_, '_>,
    target: &str,
    inspect: impl for<'source, 'tree> FnOnce(&PythonBindings<'source, 'tree>, Node<'tree>) -> Option<T>,
) -> Option<T> {
    let project = file.project.canonicalize().ok()?;
    let mut requester = Path::new(file.path).to_owned();
    let mut target = target.to_owned();
    let mut parser = parser_for(Language::Python)?;
    for _ in 0..6 {
        let (path, name) = django::imported_view(&project, &requester, &target)?;
        let source = read_snapshot_file(&project, Path::new(&path))?;
        let tree = parser.parse(&source, None)?;
        let root = tree.root_node();
        if root.has_error() {
            return None;
        }
        let imported = PythonBindings::new(root, &source, &project, &path);
        if let Some(class) = imported.bindings.exported_class(root, &name) {
            return inspect(&imported, class);
        }
        target = imported.bindings.exported_import(root, &name)?;
        requester = path.into();
    }
    None
}

pub(super) fn direct_model_base<'t>(
    file: &PythonBindings<'_, 't>,
    class: Node<'t>,
) -> Option<Node<'t>> {
    let mut bases =
        children(class.child_by_field_name("superclasses")?).filter(|part| !part.is_extra());
    let base = bases.next()?;
    (bases.next().is_none() && django_model_type(file, base)).then_some(base)
}

pub(super) fn django_model_type<'t>(file: &PythonBindings<'_, 't>, base: Node<'t>) -> bool {
    file.resolve(base).is_some_and(|base| {
        matches!(
            base.as_str(),
            "django.db.models.Model" | "django.db.models.base.Model"
        )
    })
}

fn model_definition<'t>(file: &PythonBindings<'_, 't>, class: Node<'t>) -> Option<Location> {
    direct_model_base(file, class)?;
    if file
        .bindings
        .has_alias_member_write(class.child_by_field_name("name")?)
        || !default_manager(file, class.child_by_field_name("body")?)
    {
        return None;
    }
    let mut evidence = location(file.path, class, file.source);
    evidence.snippet = "Django model declaration establishes the query receiver".into();
    Some(evidence)
}

fn default_manager<'t>(file: &PythonBindings<'_, 't>, body: Node<'t>) -> bool {
    let named = |node, expected| text(node, file.source) == expected;
    let mut explicit = false;
    for statement in children(body).filter(|statement| !statement.is_extra()) {
        match statement.kind() {
            "class_definition"
                if statement
                    .child_by_field_name("name")
                    .is_some_and(|name| named(name, "Meta")) =>
            {
                let Some(meta) = statement.child_by_field_name("body") else {
                    return false;
                };
                if children(meta)
                    .flat_map(children)
                    .filter_map(|node| node.child_by_field_name("left"))
                    .any(|name| named(name, "abstract") || named(name, "default_manager_name"))
                {
                    return false;
                }
            }
            "function_definition" | "class_definition" => {
                if statement
                    .child_by_field_name("name")
                    .is_some_and(|name| named(name, "objects"))
                {
                    return false;
                }
            }
            "decorated_definition" => {
                if statement
                    .child_by_field_name("definition")
                    .and_then(|node| node.child_by_field_name("name"))
                    .is_some_and(|name| named(name, "objects"))
                {
                    return false;
                }
            }
            "expression_statement" => {
                let Some(expr) = children(statement).find(|node| !node.is_extra()) else {
                    continue;
                };
                if expr.kind() == "string" {
                    continue;
                }
                let Some(name) = expr
                    .child_by_field_name("left")
                    .filter(|node| node.kind() == "identifier")
                else {
                    return false;
                };
                if expr.kind() != "assignment" {
                    return false;
                }
                let initializer = expr.child_by_field_name("right").map(unparenthesized);
                let called = initializer
                    .filter(|node| node.kind() == "call")
                    .and_then(|node| node.child_by_field_name("function"))
                    .and_then(|callee| file.resolve(callee));
                if named(name, "objects") {
                    if explicit
                        || !called.is_some_and(|name| {
                            matches!(
                                name.as_str(),
                                "django.db.models.Manager" | "django.db.models.manager.Manager"
                            )
                        })
                    {
                        return false;
                    }
                    explicit = true;
                } else if initializer.is_some_and(|node| node.kind() == "call")
                    && !called.is_some_and(|name| {
                        name.starts_with("django.db.models.") && name.ends_with("Field")
                    })
                {
                    // A different manager can suppress the automatic objects attribute.
                    return false;
                }
            }
            "pass_statement" => {}
            _ => return false,
        }
    }
    true
}
