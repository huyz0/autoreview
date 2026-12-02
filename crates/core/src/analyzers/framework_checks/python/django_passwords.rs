use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{call_arguments, plain_string};
use super::{
    django, location, single_statement_expression, text, unparenthesized, PythonBindings, Rule,
};

pub(super) const EMPTY_PASSWORD: Rule = Rule {
    id: "django-user-empty-password",
    category: "security",
    subcategories: &["credentials.authentication"],
    title: "Django saves an empty password on a user",
    message: "Validate the intended password before saving. If the account should have no password, call set_unusable_password().",
    reference: "https://docs.djangoproject.com/en/5.2/ref/contrib/auth/#django.contrib.auth.models.User.set_password",
};

pub(super) const EMPTY_DEFAULT: Rule = Rule {
    id: "django-user-empty-password-default",
    title: "Django saves an empty password when a POST value is missing",
    message:
        "Handle the missing password explicitly and validate any submitted password before saving.",
    ..EMPTY_PASSWORD
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    setter: Node<'tree>,
) -> Option<AgentFinding> {
    let receiver = member(
        setter.child_by_field_name("function")?,
        "set_password",
        file.source,
    )?;
    let statement = setter
        .parent()
        .filter(|parent| parent.kind() == "expression_statement")?;
    if single_statement_expression(statement)? != setter {
        return None;
    }
    let set_on = file.bindings.value(receiver)?;
    let save = std::iter::successors(statement.next_named_sibling(), Node::next_named_sibling)
        .find(|node| !node.is_extra())
        .filter(|node| node.kind() == "expression_statement")
        .and_then(single_statement_expression)?;
    let save_on = member(save.child_by_field_name("function")?, "save", file.source)?;
    let (positional, named) = call_arguments(file.source, save)?;
    if file.bindings.value(save_on)? != set_on || !positional.is_empty() || !named.is_empty() {
        return None;
    }
    let (positional, named) = call_arguments(file.source, setter)?;
    let argument = match positional.as_slice() {
        [argument] if named.is_empty() => *argument,
        [] if named.len() == 1 => *named.get("raw_password")?,
        _ => return None,
    };
    let value = unparenthesized(argument);
    let (value, previous) = if value.kind() == "identifier" {
        let previous = preceding(statement)?;
        let (value, declaration) = file.bindings.value(value)?;
        if !contains_assignment(previous, declaration) {
            return None;
        }
        (value, previous)
    } else {
        (value, statement)
    };
    let constructor = set_on.0;
    if constructor.kind() != "call" || !contains_assignment(preceding(previous)?, set_on.1) {
        return None;
    }
    let factory = constructor.child_by_field_name("function")?;
    if file.resolve(factory).as_deref() != Some("django.contrib.auth.models.User")
        || file.bindings.has_alias_member_write(factory)
    {
        return None;
    }
    let mut related = vec![
        location(file.path, factory, file.source),
        location(file.path, save, file.source),
    ];
    let (rule, anchor) = if empty_string(value, file.source) {
        if value != unparenthesized(argument) {
            related.push(location(file.path, value, file.source));
        }
        (&EMPTY_PASSWORD, setter)
    } else {
        let annotation = empty_post_default(file, value)?;
        related.push(location(file.path, setter, file.source));
        related.push(location(file.path, annotation, file.source));
        (&EMPTY_DEFAULT, value)
    };
    Some(rule.finding(location(file.path, anchor, file.source), related))
}

fn preceding(statement: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())
}

fn contains_assignment(statement: Node<'_>, declaration: Node<'_>) -> bool {
    statement.kind() == "expression_statement"
        && single_statement_expression(statement).is_some_and(|assignment| {
            assignment.kind() == "assignment"
                && assignment
                    .child_by_field_name("left")
                    .is_some_and(|left| left.kind() == "identifier")
                && (declaration == assignment || declaration == statement)
        })
}

fn member<'tree>(node: Node<'tree>, name: &str, source: &str) -> Option<Node<'tree>> {
    (node.kind() == "attribute" && text(node.child_by_field_name("attribute")?, source) == name)
        .then(|| node.child_by_field_name("object"))
        .flatten()
}

fn empty_string(node: Node<'_>, source: &str) -> bool {
    let node = unparenthesized(node);
    node.kind() == "string" && matches!(text(node, source), "''" | "\"\"")
}

fn empty_post_default<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    let (args, named) = call_arguments(file.source, call)?;
    let [key, fallback] = args.as_slice() else {
        return None;
    };
    if !named.is_empty()
        || plain_string(*key, file.source) != Some("password")
        || !empty_string(*fallback, file.source)
    {
        return None;
    }
    let mapping = member(call.child_by_field_name("function")?, "get", file.source)?;
    let request = member(mapping, "POST", file.source)?;
    if file.bindings.has_alias_member_write(request) {
        return None;
    }
    let function = std::iter::successors(call.parent(), Node::parent)
        .find(|node| node.kind() == "function_definition")?;
    let name = file.unchanged_parameter(request, function)?;
    django::annotated_requests(file, function)
        .into_iter()
        .find_map(|(parameter, annotation, rest)| {
            (parameter == name && !rest).then_some(annotation)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn checks_persisted_empty_passwords_on_the_bound_django_user() {
        let source = r#"from django.contrib.auth.models import User
from django.http import HttpRequest
def literal(name):
    user = User(username=name)
    user.set_password("")
    user.save()

def fallback(request: HttpRequest, name):
    user = User(username=name)
    password = request.POST.get("password", "")
    user.set_password(password)
    user.save()

def unusable(name):
    user = User(username=name)
    user.set_password(None)
    user.save()

def partial(name):
    user = User(username=name)
    user.set_password("")
    user.save(update_fields=["username"])
"#;
        let directory = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::Python)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let findings =
            super::super::inspect(directory.path(), "views.py", source, tree.root_node());
        let hits: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                [EMPTY_PASSWORD.id, EMPTY_DEFAULT.id]
                    .contains(&id)
                    .then_some((id, finding.location.range.start_line))
            })
            .collect();
        assert_eq!(hits, [(EMPTY_PASSWORD.id, 5), (EMPTY_DEFAULT.id, 10)]);
    }
}
