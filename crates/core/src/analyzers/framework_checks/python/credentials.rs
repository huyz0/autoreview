use tree_sitter::Node;

use super::arguments::{literal_has_content, static_value};
use super::{children, location, parameter_name, text, AgentFinding, PythonBindings, Rule};

pub(super) const PASSWORD_DEFAULT: Rule = Rule {
    id: "python-hardcoded-password-default",
    category: "security",
    subcategories: &["credentials.hardcoded"],
    title: "Python password parameter has a hardcoded default",
    message: "Require the password from a caller or a secret provider. Rotate any active password stored in source.",
    reference: "https://cwe.mitre.org/data/definitions/798.html",
};

pub(super) fn inspect_password_defaults<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return;
    };
    for parameter in children(parameters) {
        let Some(name) = parameter_name(parameter) else {
            continue;
        };
        if text(name, file.source) != "password" {
            continue;
        }
        let Some(default) = parameter.child_by_field_name("value") else {
            continue;
        };
        let (value, declarations) = static_value(&file.bindings, default);
        if literal_has_content(value, file.source) != Some(true) {
            continue;
        }
        let mut anchor = location(file.path, default, file.source);
        anchor.snippet = "Password default [redacted]".into();
        let related = std::iter::once(parameter)
            .chain(declarations)
            .map(|node| {
                let mut location = location(file.path, node, file.source);
                location.snippet = "Evidence for the password default [redacted]".into();
                location
            })
            .collect();
        let mut finding = PASSWORD_DEFAULT.finding(anchor, related);
        if let Some(meta) = &mut finding.meta {
            meta.insert("cwe".into(), serde_json::json!(["CWE-798"]));
        }
        findings.push(finding);
    }
}
