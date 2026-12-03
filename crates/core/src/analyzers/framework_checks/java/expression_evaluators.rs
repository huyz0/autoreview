use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{bindings, children, descendants, spel, Java};
use crate::analyzers::framework_checks::Rule;

const SCRIPT_ENGINE: &str = "javax.script.ScriptEngine";
const EXPRESSION_FACTORIES: &[&str] =
    &["javax.el.ExpressionFactory", "jakarta.el.ExpressionFactory"];

pub(super) const SCRIPT_RULE: Rule = Rule {
    id: "java-script-engine-injection",
    category: "security",
    subcategories: &["injection.expression"],
    title: "Java evaluates a nonconstant script string",
    message: "Keep script source fixed and pass variable values through the engine's bindings or context.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.scripting/javax/script/ScriptEngine.html",
};

pub(super) const EL_RULE: Rule = Rule {
    id: "java-el-expression-injection",
    category: "security",
    subcategories: &["injection.expression"],
    title: "Java constructs a nonconstant EL expression",
    message: "Keep EL expression text fixed and supply variable values through the EL context.",
    reference: "https://jakarta.ee/specifications/expression-language/",
};

pub(super) fn findings(java: &Java<'_>) -> Vec<AgentFinding> {
    if !java.source.contains("eval")
        && !java.source.contains("createValueExpression")
        && !java.source.contains("createMethodExpression")
    {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|call| call.kind() == "method_invocation" && !call.has_error())
        .filter_map(|call| inspect(java, call))
        .collect()
}

fn inspect(java: &Java<'_>, call: Node<'_>) -> Option<AgentFinding> {
    let method = java.field(call, "name")?;
    let receiver = call.child_by_field_name("object")?;
    let args = children(call.child_by_field_name("arguments")?)
        .filter(|argument| !matches!(argument.kind(), "line_comment" | "block_comment"))
        .collect::<Vec<_>>();

    if method == "eval" && receiver_has_type(java, receiver, &[SCRIPT_ENGINE]) {
        let script = match args.as_slice() {
            [script] | [script, _] => *script,
            _ => return None,
        };
        if !is_string_expression(java, script, 12) {
            return None;
        }
        if constant(java, script, call, 20) {
            return None;
        }
        return Some(finding(&SCRIPT_RULE, java, script));
    }

    if receiver_has_type(java, receiver, EXPRESSION_FACTORIES) {
        let expression = match (method, args.as_slice()) {
            ("createValueExpression", [_, expression, _])
            | ("createMethodExpression", [_, expression, _, _]) => *expression,
            _ => return None,
        };
        if !constant(java, expression, call, 20) {
            return Some(finding(&EL_RULE, java, expression));
        }
    }
    None
}

fn finding(rule: &Rule, java: &Java<'_>, expression: Node<'_>) -> AgentFinding {
    let mut finding = rule.finding(java.location(expression), Vec::new());
    finding.confidence = 0.6;
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(["CWE-94"]));
    }
    finding
}

fn receiver_has_type(java: &Java<'_>, receiver: Node<'_>, expected: &[&str]) -> bool {
    if receiver.kind() == "object_creation_expression" {
        return receiver.child_by_field_name("type").is_some_and(|ty| {
            expected
                .iter()
                .any(|qualified| java.resolves(java.text(ty), qualified))
        });
    }
    let Some(declaration) = (match receiver.kind() {
        "identifier" => {
            let name = java.text(receiver);
            bindings::visible_declaration(java, receiver, name)
                .or_else(|| bindings::declared_field(java, receiver, name))
        }
        "field_access" if java.field(receiver, "object") == Some("this") => java
            .field(receiver, "field")
            .and_then(|field| bindings::declared_field(java, receiver, field)),
        _ => None,
    }) else {
        return false;
    };
    expected
        .iter()
        .any(|qualified| java.resolves(java.text(declaration.1), qualified))
}

fn is_string_expression(java: &Java<'_>, node: Node<'_>, budget: u8) -> bool {
    let Some(budget) = budget.checked_sub(1) else {
        return false;
    };
    match node.kind() {
        "string_literal" | "text_block" => true,
        "identifier" | "field_access" => {
            let declaration = match node.kind() {
                "identifier" => {
                    let name = java.text(node);
                    bindings::visible_declaration(java, node, name)
                        .or_else(|| bindings::declared_field(java, node, name))
                }
                "field_access" if java.field(node, "object") == Some("this") => {
                    bindings::declared_field(java, node, java.field(node, "field").unwrap_or(""))
                }
                _ => None,
            };
            declaration.is_some_and(|(_, ty)| is_string_type(java, ty))
        }
        "binary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|operator| java.text(operator) == "+") =>
        {
            let left = node.child_by_field_name("left");
            let right = node.child_by_field_name("right");
            left.zip(right).is_some_and(|(left, right)| {
                is_string_expression(java, left, budget)
                    || is_string_expression(java, right, budget)
            })
        }
        "parenthesized_expression" => children(node)
            .find(|child| !child.is_extra())
            .is_some_and(|child| is_string_expression(java, child, budget)),
        _ => false,
    }
}

fn is_string_type(java: &Java<'_>, ty: Node<'_>) -> bool {
    let spelling = java.text(ty);
    spelling == "java.lang.String"
        || (spelling == "String"
            && java
                .imports
                .get("String")
                .is_none_or(|qualified| *qualified == "java.lang.String")
            && !descendants(java.root).any(|node| {
                matches!(
                    node.kind(),
                    "class_declaration"
                        | "interface_declaration"
                        | "enum_declaration"
                        | "record_declaration"
                ) && java.field(node, "name") == Some("String")
            }))
}

fn constant(java: &Java<'_>, node: Node<'_>, site: Node<'_>, budget: u8) -> bool {
    if spel::constant(java, node, budget) {
        return true;
    }
    let Some(budget) = budget.checked_sub(1) else {
        return false;
    };
    match node.kind() {
        "identifier" => {
            let name = java.text(node);
            let Some((binding, ty)) = bindings::visible_declaration(java, node, name) else {
                return false;
            };
            if !is_string_type(java, ty) || !stable_local_initializer(java, binding, site, name) {
                return false;
            }
            let Some(initializer) = binding.child_by_field_name("value") else {
                return false;
            };
            constant(java, initializer, site, budget)
        }
        "field_access" => false,
        "binary_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|operator| java.text(operator) == "+")
                && ["left", "right"].into_iter().all(|field| {
                    node.child_by_field_name(field)
                        .is_some_and(|value| constant(java, value, site, budget))
                })
        }
        "parenthesized_expression" => children(node)
            .find(|child| !child.is_extra())
            .is_some_and(|child| constant(java, child, site, budget)),
        _ => false,
    }
}

fn stable_local_initializer(
    java: &Java<'_>,
    binding: Node<'_>,
    site: Node<'_>,
    name: &str,
) -> bool {
    if binding.kind() != "variable_declarator"
        || binding
            .parent()
            .is_none_or(|declaration| declaration.kind() != "local_variable_declaration")
    {
        return false;
    }
    let Some(method) = std::iter::successors(site.parent(), Node::parent)
        .find(|node| node.kind() == "method_declaration")
    else {
        return false;
    };
    !descendants(method).any(|node| {
        let declaration_end = binding.end_byte();
        if node.start_byte() < declaration_end || node.start_byte() >= site.start_byte() {
            return false;
        }
        let target = match node.kind() {
            "assignment_expression" | "operator_assignment" => node.child_by_field_name("left"),
            _ => None,
        };
        let Some(target) =
            target.filter(|target| target.kind() == "identifier" && java.text(*target) == name)
        else {
            return false;
        };
        bindings::visible_declaration(java, target, name)
            .is_some_and(|(assigned, _)| assigned == binding)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn finds_dynamic_script_and_el_text_but_keeps_fixed_text_clean() {
        let source = r#"import javax.script.ScriptEngine;
import javax.el.ELContext;
import javax.el.ExpressionFactory;
class Evaluators {
    void script(ScriptEngine engine, String input) throws Exception {
        engine.eval("fixed prefix;" + input); // script finding
        engine.eval("fixed neutral statement;");
        String fixedScript = "neutral fixed statement;";
        engine.eval(fixedScript);
        String changedScript = "neutral fixed statement;";
        changedScript = input;
        engine.eval(changedScript); // script finding
    }
    void el(ExpressionFactory factory, ELContext context, String expression) {
        factory.createValueExpression(context, expression, String.class); // EL finding
        factory.createMethodExpression(context, expression, String.class, new Class<?>[0]); // EL finding
        factory.createValueExpression(context, "1 + 1", String.class);
        String fixedExpression = "1 + 1";
        factory.createMethodExpression(context, fixedExpression, String.class, new Class<?>[0]);
    }
    void reader(ScriptEngine engine, java.io.Reader input) throws Exception {
        engine.eval(input);
    }
}
class FakeEngine {
    Object eval(String script) { return script; }
}
"#;
        let findings = inspect_source(source);
        let hits = findings
            .iter()
            .filter_map(|finding| {
                Some((
                    finding.source.rule_id.as_deref()?,
                    finding.location.range.start_line,
                ))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            hits,
            [
                (SCRIPT_RULE.id, 6),
                (SCRIPT_RULE.id, 12),
                (EL_RULE.id, 15),
                (EL_RULE.id, 16)
            ]
        );
    }

    #[test]
    fn recognizes_a_file_using_only_method_expressions() {
        let source = r##"import jakarta.el.ELContext;
import jakarta.el.ExpressionFactory;
class MethodExpressions {
    void bind(ExpressionFactory factory, ELContext context, String expression) {
        factory.createMethodExpression(context, expression, String.class, new Class<?>[0]);
        factory.createMethodExpression(context, "#{model.label}", String.class, new Class<?>[0]);
    }
}
"##;
        let findings = inspect_source(source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].source.rule_id.as_deref(), Some(EL_RULE.id));
        assert_eq!(findings[0].location.range.start_line, 5);
    }

    fn inspect_source(source: &str) -> Vec<AgentFinding> {
        let mut parser = parser_for(Language::Java).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let java = Java::new("Evaluators.java", source, &tree);
        findings(&java)
    }
}
