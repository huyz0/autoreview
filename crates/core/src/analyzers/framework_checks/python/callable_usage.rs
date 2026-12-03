use super::bindings::scopes;
use super::files::call_may_access_locals;
use super::{
    children, descendants, location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};
use tree_sitter::Node;

pub(super) const UNCALLED_METHOD: Rule = Rule {
    id: "python-uncalled-method-condition",
    category: "correctness",
    subcategories: &["control-flow.conditions"],
    title: "Python condition tests a bound method object",
    message: "This condition tests the method object, which is truthy regardless of its return value. Call the method if the condition should depend on its result.",
    reference: "https://docs.python.org/3/library/stdtypes.html#truth-value-testing",
};

pub(super) const UNREFERENCED_INNER: Rule = Rule {
    id: "python-unreferenced-inner-function",
    category: "maintainability",
    subcategories: &["code-quality.dead-code"],
    title: "Nested Python function has no lexical reference",
    message: "This local function is declared but never referenced by its enclosing code. Check whether a call is missing or remove the unused definition.",
    reference: "https://docs.python.org/3/reference/compound_stmts.html#function-definitions",
};

pub(super) fn method_condition<'t>(
    file: &PythonBindings<'_, 't>,
    branch: Node<'t>,
) -> Option<AgentFinding> {
    let condition = unparenthesized(branch.child_by_field_name("condition")?);
    if condition.kind() != "attribute" {
        return None;
    }
    let receiver = unparenthesized(condition.child_by_field_name("object")?);
    let member = condition.child_by_field_name("attribute")?;
    if text(member, file.source).starts_with("__") {
        return None;
    }
    let (constructor, declarations) = file.bindings.call_origin(receiver)?;
    let callee = unparenthesized(constructor.child_by_field_name("function")?);
    if callee.kind() != "identifier"
        || parts(constructor.child_by_field_name("arguments")?)
            .next()
            .is_some()
    {
        return None;
    }
    let class = file.bindings.class_definition(callee)?;
    if class_escapes(file, class, callee) {
        return None;
    }
    let class_body = class.child_by_field_name("body")?;
    let method = ordinary_method(class, class_body, text(member, file.source), file.source)?;
    match declarations.as_slice() {
        [] => (),
        [declaration] => {
            if receiver_escapes(file, branch, receiver, *declaration, method, class_body) {
                return None;
            }
        }
        _ => return None,
    }
    Some(UNCALLED_METHOD.finding(
        location(file.path, condition, file.source),
        vec![location(
            file.path,
            method.child_by_field_name("name")?,
            file.source,
        )],
    ))
}

fn class_escapes<'t>(file: &PythonBindings<'_, 't>, class: Node<'t>, callee: Node<'t>) -> bool {
    let Some(scope) = class.parent() else {
        return true;
    };
    let name = text(callee, file.source);
    descendants(scope).any(|site| {
        site.start_byte() < callee.start_byte()
            && identifier_use(site)
            && text(site, file.source) == name
            && file.bindings.class_definition(site) == Some(class)
            && !site.parent().is_some_and(|parent| {
                parent.kind() == "call" && parent.child_by_field_name("function") == Some(site)
            })
    })
}

fn ordinary_method<'t>(
    class: Node<'t>,
    body: Node<'t>,
    name: &str,
    source: &str,
) -> Option<Node<'t>> {
    if class.child_by_field_name("superclasses").is_some()
        || class.child_by_field_name("type_parameters").is_some()
    {
        return None;
    }
    let mut method = None;
    for statement in parts(body) {
        match statement.kind() {
            "function_definition" => {
                let declared = text(statement.child_by_field_name("name")?, source);
                if matches!(
                    declared,
                    "__new__" | "__init__" | "__getattribute__" | "__getattr__"
                ) || !plain_header(statement)
                {
                    return None;
                }
                if declared == name
                    && (method.replace(statement).is_some()
                        || self_parameter(statement).is_none()
                        || descendants(statement).any(|part| part.kind() == "yield"))
                {
                    return None;
                }
            }
            "pass_statement" => (),
            "expression_statement" => {
                let expression = sole_part(statement)?;
                if expression.kind() == "string" && scalar_literal(expression) {
                    continue;
                }
                let attribute = scalar_class_attribute(statement, source)?;
                if attribute == name || attribute.starts_with("__") {
                    return None;
                }
            }
            _ => return None,
        }
    }
    method
}

fn receiver_escapes<'t>(
    file: &PythonBindings<'_, 't>,
    branch: Node<'t>,
    receiver: Node<'t>,
    declaration: Node<'t>,
    method: Node<'t>,
    class_body: Node<'t>,
) -> bool {
    let Some((scope, _)) = scopes(receiver).next() else {
        return true;
    };
    let Some(member) = method.child_by_field_name("name") else {
        return true;
    };
    let name = text(receiver, file.source);
    let method_name = text(member, file.source);
    let prior_method_is_pure = simple_read_only_method(method, class_body, file.source);
    descendants(scope)
        .filter(|reference| {
            identifier_use(*reference)
                && text(*reference, file.source) == name
                && declaration.end_byte() <= reference.start_byte()
                && (reference.start_byte() < receiver.start_byte()
                    || (branch.kind() == "while_statement"
                        && receiver.end_byte() <= reference.start_byte()
                        && reference.end_byte() <= branch.end_byte()))
        })
        .any(|reference| {
            if file
                .bindings
                .value(reference)
                .is_some_and(|(_, other)| other != declaration)
            {
                return false;
            }
            // A preceding invocation of a proved read-only method does not replace its own binding.
            !(reference.start_byte() < receiver.start_byte()
                && prior_method_is_pure
                && direct_method_call(reference, method_name, file.source))
        })
}

fn direct_method_call(reference: Node<'_>, method_name: &str, source: &str) -> bool {
    let check = || {
        let member = reference.parent()?;
        if member.kind() != "attribute"
            || member.child_by_field_name("object") != Some(reference)
            || text(member.child_by_field_name("attribute")?, source) != method_name
        {
            return None;
        }
        let call = member.parent()?;
        (call.kind() == "call"
            && call.child_by_field_name("function") == Some(member)
            && parts(call.child_by_field_name("arguments")?)
                .next()
                .is_none())
        .then_some(())
    };
    check().is_some()
}

fn simple_read_only_method(method: Node<'_>, class_body: Node<'_>, source: &str) -> bool {
    let check = || {
        let parameter = self_parameter(method)?;
        let returned = sole_part(method.child_by_field_name("body")?)?;
        if returned.kind() != "return_statement" {
            return None;
        }
        let value = unparenthesized(sole_part(returned)?);
        let scalar = |operand: Node<'_>| {
            let operand = unparenthesized(operand);
            if scalar_literal(operand) {
                return true;
            }
            if operand.kind() != "attribute"
                || !operand
                    .child_by_field_name("object")
                    .is_some_and(|receiver| {
                        receiver.kind() == "identifier"
                            && text(receiver, source) == text(parameter, source)
                    })
            {
                return false;
            }
            operand
                .child_by_field_name("attribute")
                .is_some_and(|member| {
                    let name = text(member, source);
                    parts(class_body).any(|statement| {
                        scalar_class_attribute(statement, source)
                            .is_some_and(|attribute| attribute == name)
                    })
                })
        };
        (scalar(value) || value.kind() == "comparison_operator" && parts(value).all(scalar))
            .then_some(())
    };
    check().is_some()
}

fn scalar_class_attribute<'s>(statement: Node<'_>, source: &'s str) -> Option<&'s str> {
    let assignment = sole_part(statement)?;
    let left = assignment.child_by_field_name("left")?;
    let value = unparenthesized(assignment.child_by_field_name("right")?);
    (statement.kind() == "expression_statement"
        && assignment.kind() == "assignment"
        && assignment.child_by_field_name("type").is_none()
        && left.kind() == "identifier"
        && scalar_literal(value))
    .then(|| text(left, source))
}

fn scalar_literal(node: Node<'_>) -> bool {
    matches!(node.kind(), "integer" | "float" | "true" | "false" | "none")
        || node.kind() == "string" && !descendants(node).any(|part| part.kind() == "interpolation")
}

fn self_parameter(method: Node<'_>) -> Option<Node<'_>> {
    let parameter = sole_part(method.child_by_field_name("parameters")?)?;
    (parameter.kind() == "identifier").then_some(parameter)
}

pub(super) fn inner_function<'t>(
    file: &PythonBindings<'_, 't>,
    function: Node<'t>,
) -> Option<AgentFinding> {
    let body = function.parent()?;
    let owner = body.parent()?;
    if owner.kind() != "function_definition"
        || owner.child_by_field_name("body") != Some(body)
        || !plain_header(function)
    {
        return None;
    }
    let name = function.child_by_field_name("name")?;
    if file.bindings.lexical_function(name) != Ok(Some(function)) {
        return None;
    }
    let spelling = text(name, file.source);
    let has_use = descendants(body)
        .filter(|site| {
            site.start_byte() < function.start_byte() || function.end_byte() <= site.start_byte()
        })
        .any(|site| {
            if site.kind() == "call" && call_may_access_locals(site, &file.bindings) {
                return true;
            }
            if !identifier_use(site) || text(site, file.source) != spelling {
                return false;
            }
            match file.bindings.lexical_function(site) {
                Ok(Some(candidate)) => candidate == function,
                Err(()) => true,
                Ok(None) => {
                    comprehension_input(site)
                        || site.parent().is_some_and(|node| {
                            matches!(node.kind(), "global_statement" | "nonlocal_statement")
                        })
                }
            }
        });
    if has_use {
        return None;
    }
    Some(UNREFERENCED_INNER.finding(
        location(file.path, name, file.source),
        vec![location(
            file.path,
            owner.child_by_field_name("name")?,
            file.source,
        )],
    ))
}

fn plain_header(function: Node<'_>) -> bool {
    function.child_by_field_name("return_type").is_none()
        && function.child_by_field_name("type_parameters").is_none()
        && !function
            .children(&mut function.walk())
            .any(|token| token.kind() == "async")
        && function
            .child_by_field_name("parameters")
            .is_some_and(|parameters| {
                parts(parameters).all(|parameter| {
                    matches!(
                        parameter.kind(),
                        "identifier"
                            | "list_splat_pattern"
                            | "dictionary_splat_pattern"
                            | "positional_separator"
                            | "keyword_separator"
                    )
                })
            })
}

fn identifier_use(site: Node<'_>) -> bool {
    site.kind() == "identifier"
        && !site.parent().is_some_and(|parent| match parent.kind() {
            "attribute" => parent.child_by_field_name("attribute") == Some(site),
            "keyword_argument" => parent.child_by_field_name("name") == Some(site),
            "function_definition" | "class_definition" => {
                parent.child_by_field_name("name") == Some(site)
            }
            _ => false,
        })
}

fn comprehension_input(mut site: Node<'_>) -> bool {
    while let Some(parent) = site.parent() {
        match parent.kind() {
            "for_in_clause" => return parent.child_by_field_name("right") == Some(site),
            "block" | "lambda" | "function_definition" => break,
            _ => site = parent,
        }
    }
    false
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| !part.is_extra())
}

fn sole_part(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = parts(node);
    let only = parts.next()?;
    parts.next().is_none().then_some(only)
}

#[cfg(test)]
mod tests {
    use super::{UNCALLED_METHOD, UNREFERENCED_INNER};
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn python_method_conditions_preserve_callable_identity_and_order() {
        let source = r#"
class Item:
    score = 3
    def ready(self):
        return self.score > 0

item = Item()
item.ready()
if (item.ready):  # report
    pass

def tests(flag):
    local = Item()
    if flag:
        return
    elif local.ready:  # report
        return

def loops():
    target = Item()
    while target.ready:  # report
        break

def replaces_in_loop():
    changing = Item()
    while changing.ready:
        change(changing)

def escapes_before_use():
    mutable = Item()
    touch(mutable)
    if mutable.ready:
        pass

class Replacement:
    def ready(self):
        return True

replace_method(Replacement)
if Replacement().ready:
    pass

class Descriptor:
    @property
    def ready(self):
        return True

if Descriptor().ready:
    pass
if Item().ready():
    pass
"#;
        assert_matches(source, UNCALLED_METHOD.id, &[4, 4, 4]);
    }

    #[test]
    fn python_unused_inner_functions_respect_deferred_reads_and_definition_effects() {
        let source = r#"
def outer():
    def spare():  # report
        return 1
    def recursive():  # report
        return recursive()
    def helper():
        return 2
    return helper

def earlier_closure():
    def invokes():
        return target()
    def target():
        return True
    return invokes

def comprehension_scope():
    def target():
        return []
    return [target for target in target()]

def keywords_and_members(value, consume):
    def helper():  # report
        return 1
    consume(helper=value.helper)

def effects():
    def make(value=initialize()):
        return value
    def annotated(value: specialized_type()):
        return value

def reflected():
    def dynamic():
        return 1
    return vars().get("dynamic")

def redeclared():
    def check():
        return 1
    check = other_checker
    return check
"#;
        assert_matches(source, UNREFERENCED_INNER.id, &[2, 2, 23]);
    }

    fn assert_matches(source: &str, rule: &str, expected_related: &[u32]) {
        let directory = tempfile::tempdir().unwrap();
        let filename = "callable_usage.py";
        std::fs::write(directory.path().join(filename), source).unwrap();
        let findings: Vec<_> = run_framework_checks(directory.path(), &[filename.into()])
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(rule))
            .collect();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, content)| content.ends_with("# report").then_some(line as u32 + 1))
            .collect();
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            expected,
        );
        assert_eq!(
            findings
                .iter()
                .map(|finding| {
                    let related = finding.related_locations.as_deref().unwrap();
                    assert_eq!(related.len(), 1);
                    related[0].range.start_line
                })
                .collect::<Vec<_>>(),
            expected_related,
        );
    }
}
