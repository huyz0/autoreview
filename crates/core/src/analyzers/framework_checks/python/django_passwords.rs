use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{call_arguments, plain_string};
use super::{
    PythonBindings, Rule, children, descendants, django, django_forms, location,
    single_statement_expression, text, unparenthesized,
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
    message: "Handle the missing password explicitly and validate any submitted password before saving.",
    ..EMPTY_PASSWORD
};

pub(super) const UNVALIDATED_POST_PASSWORD: Rule = Rule {
    id: "django-user-unvalidated-post-password",
    title: "Django persists a submitted password without a local validation step",
    message: "Apply Django's password validators to the submitted password and handle ValidationError before saving the user.",
    reference: "https://docs.djangoproject.com/en/5.2/topics/auth/passwords/#integrating-validation",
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
    } else if let Some(annotation) = empty_post_default(file, value) {
        related.push(location(file.path, setter, file.source));
        related.push(location(file.path, annotation, file.source));
        (&EMPTY_DEFAULT, value)
    } else {
        related.push(location(file.path, value, file.source));
        related.push(location(
            file.path,
            unvalidated_post_password(file, value, statement)?,
            file.source,
        ));
        (&UNVALIDATED_POST_PASSWORD, setter)
    };
    Some(rule.finding(location(file.path, anchor, file.source), related))
}

pub(super) fn inspect_create_user<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let manager = member(
        call.child_by_field_name("function")?,
        "create_user",
        file.source,
    )?;
    let model = member(manager, "objects", file.source)?;
    if file.resolve(model).as_deref() != Some("django.contrib.auth.models.User")
        || file.bindings.has_alias_member_write(model)
    {
        return None;
    }
    let parent = call.parent()?;
    let statement =
        if parent.kind() == "assignment" && parent.child_by_field_name("right") == Some(call) {
            parent.parent()?
        } else {
            parent
        };
    if !matches!(
        statement.kind(),
        "expression_statement" | "return_statement"
    ) {
        return None;
    }

    let (positional, keywords) = call_arguments(file.source, call)?;
    if !positional.is_empty() {
        return None;
    }
    let argument = unparenthesized(*keywords.get("password")?);
    let value = if argument.kind() == "identifier" {
        let (value, declaration) = file.bindings.value(argument)?;
        if !contains_assignment(preceding(statement)?, declaration) {
            return None;
        }
        value
    } else {
        argument
    };
    let (rule, anchor, first_related, second_related) = if empty_string(value, file.source) {
        (&EMPTY_PASSWORD, call, model, value)
    } else if let Some(annotation) = empty_post_default(file, value) {
        (&EMPTY_DEFAULT, value, call, annotation)
    } else {
        let annotation = unvalidated_post_password(file, value, statement)?;
        (&UNVALIDATED_POST_PASSWORD, call, value, annotation)
    };
    Some(rule.finding(
        location(file.path, anchor, file.source),
        vec![
            location(file.path, first_related, file.source),
            location(file.path, second_related, file.source),
        ],
    ))
}

fn unvalidated_post_password<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    statement: Node<'tree>,
) -> Option<Node<'tree>> {
    let (mapping, "password") = django_forms::raw_read(file, value)? else {
        return None;
    };
    let request = member(mapping, "POST", file.source)?;
    let function = std::iter::successors(statement.parent(), Node::parent)
        .find(|node| node.kind() == "function_definition")?;
    let body = function.child_by_field_name("body")?;
    if statement.parent() != Some(body) || file.bindings.has_alias_member_write(request) {
        return None;
    }
    let name = file.unchanged_parameter(request, function)?;
    if request.kind() != "identifier" || text(request, file.source) != name {
        return None;
    }
    // A prior read or handoff of the same request could already validate this
    // password. The direct binding check deliberately leaves that case open.
    if children(body)
        .take_while(|prior| prior.start_byte() <= statement.start_byte())
        .flat_map(descendants)
        .any(|node| {
            node != request && node.kind() == "identifier" && text(node, file.source) == name
        })
    {
        return None;
    }
    django::annotated_requests(file, function)
        .into_iter()
        .find_map(|(parameter, annotation, rest)| {
            (parameter == name && !rest).then_some(annotation)
        })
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
    use autoreview_langsupport::{Language, parser_for};

    #[test]
    fn flags_local_stock_password_writes_from_unvalidated_post_data() {
        let source = r#"from django.contrib.auth.models import User as Account
from django.contrib.auth.password_validation import validate_password
from django.http import HttpRequest

def change(request: HttpRequest):
    user = Account(username="sample")
    password = request.POST["password"]
    user.set_password(password)  # finding
    user.save()

def create(request: HttpRequest):
    return Account.objects.create_user(username="sample", password=request.POST.get("password"))  # finding

def validated(request: HttpRequest):
    password = request.POST["password"]
    validate_password(password)
    return Account.objects.create_user(username="sample", password=password)

def delegated(request: HttpRequest):
    verify_request(request)
    return Account.objects.create_user(username="sample", password=request.POST["password"])

def local(request):
    return Account.objects.create_user(username="sample", password=request.POST["password"])

def empty():
    return Account.objects.create_user(username="sample", password="")  # empty password

def missing(request: HttpRequest):
    return Account.objects.create_user(username="sample", password=request.POST.get("password", ""))  # empty default

def unusable():
    return Account.objects.create_user(username="sample", password=None)

def incomplete_save(request: HttpRequest):
    user = Account(username="sample")
    user.set_password(request.POST["password"])
    user.save(update_fields=["username"])

def scoped(request: HttpRequest):
    if custom_check(request):
        return Account.objects.create_user(username="sample", password=request.POST["password"])
"#;
        let directory = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::Python)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let findings =
            super::super::inspect(directory.path(), "views.py", source, tree.root_node());
        let mut hits: Vec<_> = findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some(UNVALIDATED_POST_PASSWORD.id)
            })
            .map(|finding| finding.location.range.start_line)
            .collect();
        hits.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("# finding"))
            .map(|(index, _)| (index + 1) as u32)
            .collect();
        assert_eq!(hits, expected, "{findings:#?}");
        for (rule, marker) in [
            (EMPTY_PASSWORD.id, "# empty password"),
            (EMPTY_DEFAULT.id, "# empty default"),
        ] {
            let expected = source
                .lines()
                .position(|line| line.ends_with(marker))
                .unwrap();
            let matches: Vec<_> = findings
                .iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(rule))
                .map(|finding| finding.location.range.start_line)
                .collect();
            assert_eq!(matches, [(expected + 1) as u32], "{findings:#?}");
        }
    }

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
