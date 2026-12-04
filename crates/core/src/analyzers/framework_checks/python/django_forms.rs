use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{call_arguments, plain_string};
use super::bindings::{Scope, scopes};
use super::{
    PythonBindings, Rule, children, location, single_statement_expression, text, unparenthesized,
};

pub(super) const RAW_POST_AFTER_VALIDATION: Rule = Rule {
    id: "python-django-raw-post-after-form-validation",
    category: "correctness",
    subcategories: &["correctness.validation"],
    title: "Django view reads raw POST data after validating the same form field",
    message: "Read this field from form.cleaned_data to retain Django's conversion and normalization.",
    reference: "https://docs.djangoproject.com/en/5.2/ref/forms/api/#accessing-clean-data",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    guard: Node<'tree>,
) -> Vec<AgentFinding> {
    let Some(validated) = validated_read(file, guard) else {
        return Vec::new();
    };
    let mut reads = Vec::new();
    // Only inspect direct reads and literals. In particular, a nested function or an
    // unknown call may defer evaluation or mutate the request or form.
    if !collect_reads(file, validated.function, validated.value, &mut reads, 12) {
        return Vec::new();
    }
    reads
        .into_iter()
        .filter_map(|read| {
            let field = validated.fields.get(read.key)?;
            (read.post == validated.post).then(|| {
                RAW_POST_AFTER_VALIDATION.finding(
                    location(file.path, read.node, file.source),
                    vec![
                        location(file.path, validated.form, file.source),
                        location(file.path, validated.condition, file.source),
                        location(file.path, *field, file.source),
                    ],
                )
            })
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Post<'file, 'tree> {
    request: &'file str,
    alias_initializer: Option<Node<'tree>>,
}

struct RawRead<'file, 'tree> {
    node: Node<'tree>,
    post: Post<'file, 'tree>,
    key: &'file str,
}

struct ValidatedRead<'file, 'tree> {
    form: Node<'tree>,
    function: Node<'tree>,
    condition: Node<'tree>,
    post: Post<'file, 'tree>,
    fields: BTreeMap<&'file str, Node<'tree>>,
    value: Node<'tree>,
}

fn validated_read<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    guard: Node<'tree>,
) -> Option<ValidatedRead<'file, 'tree>> {
    if guard.kind() != "if_statement" || guard.has_error() {
        return None;
    }
    let (_, Scope::Function(function)) = scopes(guard).next()? else {
        return None;
    };
    let condition = unparenthesized(guard.child_by_field_name("condition")?);
    let block = guard.child_by_field_name("consequence")?;
    let mut statements = children(block).filter(|node| !node.is_extra());
    let first = statements.next()?;
    let (test, read) = if condition.kind() == "not_operator" {
        if first.kind() != "return_statement"
            || statements.next().is_some()
            || guard.child_by_field_name("alternative").is_some()
        {
            return None;
        }
        (
            unparenthesized(condition.child_by_field_name("argument")?),
            std::iter::successors(guard.next_named_sibling(), Node::next_named_sibling)
                .find(|node| !node.is_extra())?,
        )
    } else {
        (condition, first)
    };
    let (args, keywords) = call_arguments(file.source, test)?;
    if !args.is_empty() || !keywords.is_empty() {
        return None;
    }
    let method = unparenthesized(test.child_by_field_name("function")?);
    let receiver = member(file, method, "is_valid")?;
    let (form, declarations) = file.bindings.call_origin(receiver)?;
    let [declaration] = declarations.as_slice() else {
        return None;
    };
    let prior = std::iter::successors(guard.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())?;
    if declaration.parent() != Some(prior)
        || file
            .bindings
            .writes_through_object_alias(receiver, |_| true)
    {
        return None;
    }
    let post = post_origin(file, function, constructor_data(file, form)?)?;
    if !super::django::annotated_requests(file, function)
        .iter()
        .any(|(name, _, rest)| *name == post.request && !*rest)
    {
        return None;
    }
    let class = file
        .bindings
        .class_definition(unparenthesized(form.child_by_field_name("function")?))?;
    if class
        .parent()
        .is_none_or(|parent| parent.kind() != "module")
    {
        return None;
    }
    Some(ValidatedRead {
        condition,
        fields: cleaning_fields(file, class)?,
        form,
        function,
        post,
        value: read_value(read)?,
    })
}

fn constructor_data<'tree>(
    file: &PythonBindings<'_, 'tree>,
    form: Node<'tree>,
) -> Option<Node<'tree>> {
    let (args, keywords) = call_arguments(file.source, form)?;
    match args.as_slice() {
        [data] if keywords.is_empty() => Some(*data),
        [] if keywords.len() == 1 => keywords.get("data").copied(),
        _ => None,
    }
}

fn cleaning_fields<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    class: Node<'tree>,
) -> Option<BTreeMap<&'file str, Node<'tree>>> {
    let bases = class.child_by_field_name("superclasses")?;
    let mut bases = children(bases).filter(|part| !part.is_extra());
    if !matches!(
        file.resolve(bases.next()?)?.as_str(),
        "django.forms.Form" | "django.forms.forms.Form"
    ) || bases.next().is_some()
    {
        return None;
    }
    let body = class.child_by_field_name("body")?;
    let mut fields = BTreeMap::new();
    for (index, statement) in children(body).filter(|node| !node.is_extra()).enumerate() {
        let assignment = single_statement_expression(statement)?;
        if index == 0 && plain_string(assignment, file.source).is_some() {
            continue;
        }
        // Overridden methods, descriptors and arbitrary class initialization can change
        // which fields are bound or remain in cleaned_data.
        if assignment.kind() != "assignment" {
            return None;
        }
        let key = assignment.child_by_field_name("left")?;
        let name = text(key, file.source);
        let call = unparenthesized(assignment.child_by_field_name("right")?);
        if key.kind() != "identifier" || name.starts_with('_') {
            return None;
        }
        let (args, keywords) = call_arguments(file.source, call)?;
        let target = file.resolve(call.child_by_field_name("function")?)?;
        let field = target
            .strip_prefix("django.forms.fields.")
            .or_else(|| target.strip_prefix("django.forms."))?;
        if !args.is_empty() || !matches!(field, "CharField" | "IntegerField") {
            return None;
        }
        let standard_field = keywords.iter().all(|(&name, &value)| match name {
            "required" => value.kind() == "true",
            "disabled" => value.kind() == "false",
            "strip" if field == "CharField" => value.kind() == "true",
            "min_length" | "max_length" if field == "CharField" => value.kind() == "integer",
            "min_value" | "max_value" if field == "IntegerField" => value.kind() == "integer",
            _ => false,
        });
        if !standard_field || fields.insert(name, key).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn post_origin<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    function: Node<'tree>,
    expression: Node<'tree>,
) -> Option<Post<'file, 'tree>> {
    if file.bindings.has_alias_member_write(expression) {
        return None;
    }
    let expression = unparenthesized(expression);
    let mut post = expression;
    for _ in 0..12 {
        let Some((value, _)) = file.bindings.value(post) else {
            break;
        };
        post = value;
    }
    let request = member(file, post, "POST")?;
    Some(Post {
        request: file.unchanged_parameter(request, function)?,
        alias_initializer: (post != expression).then_some(post),
    })
}

fn member<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    name: &str,
) -> Option<Node<'tree>> {
    if node.kind() != "attribute"
        || text(node.child_by_field_name("attribute")?, file.source) != name
    {
        return None;
    }
    node.child_by_field_name("object")
}

fn read_value(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() == "return_statement" {
        return children(statement).find(|node| !node.is_extra());
    }
    if statement.kind() != "expression_statement" {
        return None;
    }
    let assignment = single_statement_expression(statement)?;
    if assignment.kind() != "assignment"
        || assignment.child_by_field_name("left")?.kind() != "identifier"
    {
        return None;
    }
    assignment.child_by_field_name("right")
}

fn collect_reads<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    function: Node<'tree>,
    value: Node<'tree>,
    reads: &mut Vec<RawRead<'file, 'tree>>,
    remaining_depth: usize,
) -> bool {
    let Some(remaining_depth) = remaining_depth.checked_sub(1) else {
        return false;
    };
    let value = unparenthesized(value);
    if let Some((post, key)) = raw_read(file, value) {
        if let Some(post) = post_origin(file, function, post) {
            reads.push(RawRead {
                node: value,
                post,
                key,
            });
            return true;
        }
        return false;
    }
    match value.kind() {
        "call" => {
            let response = value
                .child_by_field_name("function")
                .and_then(|name| file.resolve(name));
            if !matches!(
                response.as_deref(),
                Some("django.http.JsonResponse" | "django.http.response.JsonResponse")
            ) {
                return false;
            }
            let Some((args, keywords)) = call_arguments(file.source, value) else {
                return false;
            };
            matches!(args.as_slice(), [data] if keywords.is_empty()
                && collect_reads(file, function, *data, reads, remaining_depth))
        }
        "dictionary" => children(value).filter(|part| !part.is_extra()).all(|part| {
            part.kind() == "pair"
                && part
                    .child_by_field_name("key")
                    .and_then(|key| plain_string(key, file.source))
                    .is_some()
                && part
                    .child_by_field_name("value")
                    .is_some_and(|item| collect_reads(file, function, item, reads, remaining_depth))
        }),
        "list" | "tuple" => children(value)
            .filter(|part| !part.is_extra())
            .all(|item| collect_reads(file, function, item, reads, remaining_depth)),
        "string" => plain_string(value, file.source).is_some(),
        "integer" | "float" | "true" | "false" | "none" => true,
        _ => false,
    }
}

pub(super) fn raw_read<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    value: Node<'tree>,
) -> Option<(Node<'tree>, &'file str)> {
    let (post, key) = match value.kind() {
        "call" => {
            let method = unparenthesized(value.child_by_field_name("function")?);
            let post = member(file, method, "get")?;
            let (args, keywords) = call_arguments(file.source, value)?;
            let [key] = args.as_slice() else {
                return None;
            };
            if !keywords.is_empty() {
                return None;
            }
            (post, *key)
        }
        "subscript" => {
            let mut cursor = value.walk();
            let mut indexes = value.children_by_field_name("subscript", &mut cursor);
            let key = indexes.next()?;
            if indexes.next().is_some()
                || value
                    .children(&mut value.walk())
                    .any(|node| node.kind() == ",")
            {
                return None;
            }
            (value.child_by_field_name("value")?, key)
        }
        _ => return None,
    };
    Some((post, plain_string(key, file.source)?))
}
