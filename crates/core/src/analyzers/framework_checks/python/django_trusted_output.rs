use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{call_arguments, literal_has_content, plain_string};
use super::bindings::{Scope, scopes};
use super::compatibility::imported;
use super::{
    PythonBindings, Rule, children, django, location, single_statement_expression, text,
    unparenthesized,
};

pub(super) const TRUSTED_HTML: Rule = Rule {
    id: "python-django-trusted-html-from-request",
    category: "security",
    subcategories: &["output.html"],
    title: "Django renders unescaped request text through a trusted HTML object",
    message: "Pass the original text to format_html or escape it before wrapping it in a trusted object.",
    reference: "https://docs.djangoproject.com/en/5.2/ref/utils/#django.utils.html.conditional_escape",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let parent = std::iter::successors(call.parent(), Node::parent)
        .find(|node| node.kind() != "parenthesized_expression")?;
    let (_, Scope::Function(function)) = scopes(call).next()? else {
        return None;
    };
    if parent.kind() != "return_statement"
        || !matches!(
            stock_call(file, call)?.as_str(),
            "django.http.HttpResponse" | "django.http.response.HttpResponse"
        )
    {
        return None;
    }
    let format = unparenthesized(single_data_argument(file, call, "content")?);
    if stock_call(file, format)?.as_str() != "django.utils.html.format_html" {
        return None;
    }
    let (args, options) = call_arguments(file.source, format)?;
    let [template, value] = args.as_slice() else {
        return None;
    };
    let (prefix, suffix) = plain_string(*template, file.source)?.split_once("{}")?;
    if !options.is_empty() || prefix.contains(['{', '}']) || suffix.contains(['{', '}']) {
        return None;
    }
    let object = unparenthesized(*value);
    let (class, protocol, input) = trusted_object(file, object)?;
    let origin = request_text(file, function, input)?;
    let mut proof = vec![
        location(file.path, origin, file.source),
        location(file.path, class.child_by_field_name("name")?, file.source),
    ];
    if let Some(method) = protocol {
        proof.push(location(
            file.path,
            method.child_by_field_name("name")?,
            file.source,
        ));
    }
    Some(TRUSTED_HTML.finding(location(file.path, object, file.source), proof))
}

fn stock_call<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> Option<String> {
    if call.kind() != "call" {
        return None;
    }
    let target = unparenthesized(call.child_by_field_name("function")?);
    if file.bindings.has_alias_member_write(target) {
        return None;
    }
    imported(file, target)
}

fn single_data_argument<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    keyword: &str,
) -> Option<Node<'tree>> {
    let (args, options) = call_arguments(file.source, call)?;
    match args.as_slice() {
        [argument] if options.is_empty() => Some(*argument),
        [] if options.len() == 1 => options.get(keyword).copied(),
        _ => None,
    }
}

fn trusted_object<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>, Node<'tree>)> {
    let (args, options) = call_arguments(file.source, call)?;
    let [input] = args.as_slice() else {
        return None;
    };
    if !options.is_empty() {
        return None;
    }
    let factory = unparenthesized(call.child_by_field_name("function")?);
    if file.bindings.has_alias_member_write(factory)
        || file.bindings.writes_through_object_alias(factory, |_| true)
    {
        return None;
    }
    if let Some(class) = local_class(file, factory) {
        if stock_string_subclass(file, class) {
            return Some((class, None, *input));
        }
        let method = identity_protocol(file, class, "__html__")?;
        return Some((class, Some(method), *input));
    }
    let (wrapper, _) = file.bindings.call_origin_in_scope(factory, true)?;
    if stock_call(file, wrapper)?.as_str() != "django.utils.html.html_safe" {
        return None;
    }
    let original = unparenthesized(single_data_argument(file, wrapper, "klass")?);
    let class = local_class(file, original)?;
    let method = identity_protocol(file, class, "__str__")?;
    Some((class, Some(method), *input))
}

fn local_class<'tree>(file: &PythonBindings<'_, 'tree>, name: Node<'tree>) -> Option<Node<'tree>> {
    if file.bindings.has_alias_member_write(name) {
        return None;
    }
    let class = file.bindings.class_definition(name)?;
    class
        .parent()
        .is_some_and(|parent| parent.kind() == "module")
        .then_some(class)
}

fn stock_string_subclass<'tree>(file: &PythonBindings<'_, 'tree>, class: Node<'tree>) -> bool {
    let Some(bases) = class.child_by_field_name("superclasses") else {
        return false;
    };
    let mut bases = children(bases).filter(|part| !part.is_extra());
    let Some(first) = bases.next() else {
        return false;
    };
    let inherits_protocol = match bases.next() {
        None => matches!(
            imported(file, first).as_deref(),
            Some("django.utils.safestring.SafeString" | "django.utils.safestring.SafeText")
        ),
        Some(second) => {
            bases.next().is_none()
                && file.bindings.resolve(first).is_some_and(|target| {
                    (target.import.is_none() && target.name == "str")
                        || target.name == "builtins.str"
                })
                && imported(file, second).as_deref() == Some("django.utils.safestring.SafeData")
        }
    };
    inherits_protocol
        && class.child_by_field_name("body").is_some_and(|body| {
            children(body).filter(|node| !node.is_extra()).all(|node| {
                node.kind() == "pass_statement"
                    || single_statement_expression(node)
                        .is_some_and(|value| plain_string(value, file.source).is_some())
            })
        })
}

fn identity_protocol<'tree>(
    file: &PythonBindings<'_, 'tree>,
    class: Node<'tree>,
    protocol: &str,
) -> Option<Node<'tree>> {
    if class
        .child_by_field_name("superclasses")
        .is_some_and(|bases| children(bases).any(|node| !node.is_extra()))
    {
        return None;
    }
    let mut methods = children(class.child_by_field_name("body")?).filter(|node| !node.is_extra());
    let first = methods.next()?;
    let second = methods.next()?;
    if methods.next().is_some() {
        return None;
    }
    let name = |node: Node<'tree>| {
        if node.kind() != "function_definition" || node.child(0)?.kind() != "def" {
            return None;
        }
        Some(text(node.child_by_field_name("name")?, file.source))
    };
    let (init, renderer) = match (name(first)?, name(second)?) {
        ("__init__", method) if method == protocol => (first, second),
        (method, "__init__") if method == protocol => (second, first),
        _ => return None,
    };
    let mut constructor =
        children(init.child_by_field_name("parameters")?).filter(|node| !node.is_extra());
    let receiver = constructor
        .next()
        .filter(|node| node.kind() == "identifier")?;
    let parameter = constructor
        .next()
        .filter(|node| node.kind() == "identifier")?;
    if constructor.next().is_some() {
        return None;
    }
    let assignment = single_statement_expression(single_body(init)?)?;
    if assignment.kind() != "assignment"
        || !assignment
            .child_by_field_name("right")
            .is_some_and(|value| {
                value.kind() == "identifier"
                    && text(value, file.source) == text(parameter, file.source)
            })
    {
        return None;
    }
    let (owner, field) = member(file, assignment.child_by_field_name("left")?)?;
    let mut arguments =
        children(renderer.child_by_field_name("parameters")?).filter(|node| !node.is_extra());
    let render_receiver = arguments
        .next()
        .filter(|node| node.kind() == "identifier")?;
    let returned = single_body(renderer).filter(|node| node.kind() == "return_statement")?;
    let (render_owner, render_field) = member(file, single_statement_expression(returned)?)?;
    (arguments.next().is_none()
        && owner.kind() == "identifier"
        && render_owner.kind() == "identifier"
        && text(owner, file.source) == text(receiver, file.source)
        && text(render_owner, file.source) == text(render_receiver, file.source)
        && !field.starts_with("__")
        && field == render_field)
        .then_some(renderer)
}

fn single_body(definition: Node<'_>) -> Option<Node<'_>> {
    let mut statements =
        children(definition.child_by_field_name("body")?).filter(|node| !node.is_extra());
    let statement = statements.next()?;
    statements.next().is_none().then_some(statement)
}

fn member<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    attr: Node<'tree>,
) -> Option<(Node<'tree>, &'file str)> {
    let attr = unparenthesized(attr);
    if attr.kind() != "attribute" {
        return None;
    }
    Some((
        unparenthesized(attr.child_by_field_name("object")?),
        text(attr.child_by_field_name("attribute")?, file.source),
    ))
}

fn request_text<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    input: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut value = unparenthesized(input);
    while let Some((initializer, _)) = file.bindings.value(value) {
        value = initializer;
    }
    let query = match value.kind() {
        "call" => {
            let (query, "get") = member(file, value.child_by_field_name("function")?)? else {
                return None;
            };
            let (args, keywords) = call_arguments(file.source, value)?;
            if !keywords.is_empty()
                || !matches!(args.as_slice(), [key] | [key, _] if plain_string(*key, file.source).is_some())
                || args
                    .get(1)
                    .is_some_and(|default| literal_has_content(*default, file.source).is_none())
            {
                return None;
            }
            query
        }
        "subscript" => {
            let mut cursor = value.walk();
            let mut indexes = value.children_by_field_name("subscript", &mut cursor);
            plain_string(indexes.next()?, file.source)?;
            if indexes.next().is_some()
                || value
                    .children(&mut value.walk())
                    .any(|part| part.kind() == ",")
            {
                return None;
            }
            value.child_by_field_name("value")?
        }
        _ => return None,
    };
    let (request, "GET" | "POST") = member(file, query)? else {
        return None;
    };
    let name = file.unchanged_parameter(request, function)?;
    (!file.bindings.has_alias_member_write(request)
        && django::annotated_requests(file, function)
            .iter()
            .any(|(parameter, _, rest)| *parameter == name && !*rest))
    .then_some(value)
}
