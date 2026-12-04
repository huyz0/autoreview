use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, static_value, Argument};
use super::{
    calls, children, hashids, location, scopes, text, unparenthesized, AgentFinding,
    PythonBindings, Rule, Scope,
};

mod compatibility;
mod config;
mod http;
mod strict_json;
pub(super) mod url_origin;

pub(super) use config::{CSRF_DISABLED, SECRET_KEY};
pub(super) use compatibility::{inspect as inspect_release_compatibility, RELEASE_COMPATIBILITY};
pub(super) use http::{COOKIE_FLAGS, WILDCARD_CORS};
pub(super) use strict_json::STRICT_JSON_WRONG_MEDIA;

pub(super) const IMPORT_TIME_SERVER: Rule = Rule {
    id: "python-flask-import-time-server",
    category: "correctness",
    subcategories: &["correctness.runtime"],
    title: "Flask development server can start during import",
    message: "Start the Flask development server through the CLI or put this call behind the script entry point guard.",
    reference: "https://flask.palletsprojects.com/en/stable/server/#in-code",
};

pub(super) const DEBUG_ENABLED: Rule = Rule {
    id: "python-flask-debug-enabled",
    category: "security",
    subcategories: &["configuration.insecure"],
    title: "Flask debug mode is explicitly enabled",
    message: "Keep debug mode off in deployable code. Enable it through the local development configuration when needed.",
    reference: "https://flask.palletsprojects.com/en/stable/config/#DEBUG",
};

pub(super) const HASHIDS_SECRET_KEY: Rule = Rule {
    id: "python-flask-hashids-signing-secret",
    category: "security",
    subcategories: &["configuration.insecure", "auth.credentials"],
    title: "Hashids uses the Flask signing key as its salt",
    message: "Configure a separate Hashids salt. Reserve Flask's SECRET_KEY for signing.",
    reference: "https://flask.palletsprojects.com/en/stable/config/#SECRET_KEY",
};

pub(super) fn inspect_hashids<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let (salt, target) = hashids::salt(file, call)?;
    let (value, assignments) = static_value(&file.bindings, salt);
    let evidence = if let Some(("secret_key", app)) = member(file, value) {
        signing_app(file, app, value)?
    } else {
        let configuration = secret_key_configuration(file, value)?;
        if let Some((_, proof)) = config::config_origin(file, configuration) {
            proof
        } else {
            let ("config", app) = member(file, configuration)? else {
                return None;
            };
            signing_app(file, app, value)?
        }
    };
    Some(report(
        file,
        &HASHIDS_SECRET_KEY,
        value,
        evidence
            .into_iter()
            .chain(target.import)
            .chain([call])
            .chain(assignments),
        Some("CWE-327"),
    ))
}

fn secret_key_configuration<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> Option<Node<'tree>> {
    if value.kind() != "subscript" {
        return None;
    }
    let mut cursor = value.walk();
    let mut keys = value.children_by_field_name("subscript", &mut cursor);
    let key = keys.next()?;
    if plain_string(key, file.source) != Some("SECRET_KEY") || keys.next().is_some() {
        return None;
    }
    // A trailing comma supplies a tuple key instead of the string key.
    if value
        .children(&mut value.walk())
        .any(|child| child.kind() == ",")
    {
        return None;
    }
    value.child_by_field_name("value").map(unparenthesized)
}

fn signing_app<'tree>(
    file: &PythonBindings<'_, 'tree>,
    app: Node<'tree>,
    lookup: Node<'tree>,
) -> Option<Vec<Node<'tree>>> {
    if let Some((_, evidence)) = app_origin(file, app) {
        return Some(evidence);
    }
    let target = imported(file, app)?;
    if !matches!(
        target.name.as_str(),
        "flask.current_app" | "flask.globals.current_app"
    ) || file.source.contains("app_context")
    {
        return None;
    }
    let (_, Scope::Function(function)) = scopes(lookup).next()? else {
        return None;
    };
    let apps = file.flask_requesting_apps(function);
    let [factory] = apps.as_slice() else {
        return None;
    };
    let registration = file.flask_requesting_registration(function, *factory)?;
    let import = factory
        .child_by_field_name("function")
        .and_then(|callee| imported(file, callee))?
        .import?;
    Some(vec![target.import?, import, *factory, registration])
}

pub(super) fn inspect_call<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(callee) = call.child_by_field_name("function").map(unparenthesized) else {
        return;
    };
    if callee.kind() == "attribute" {
        if let Some((method, receiver)) = member(file, callee) {
            match method {
                "run" => inspect_run(file, call, receiver, findings),
                "update" | "from_mapping" | "from_object" => {
                    config::inspect_call(file, call, method, receiver, findings);
                }
                "set_cookie" => http::inspect_cookie(file, call, receiver, findings),
                "init_app" => http::inspect_cors_init(file, call, receiver, findings),
                _ => {}
            }
        }
    }
    http::inspect_cors(file, call, callee, findings);
}

pub(super) use config::inspect_assignment;

fn inspect_run<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    receiver: Node<'t>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((_, evidence)) = app_origin(file, receiver) else {
        return;
    };
    if runs_on_import(file, call) {
        findings.push(report(
            file,
            &IMPORT_TIME_SERVER,
            call,
            evidence.iter().copied(),
            None,
        ));
    }
    if let Some(Argument::Value(debug)) = argument_at(call, 2, "debug", file.source) {
        if let Some((true, declarations)) = static_bool(file, debug) {
            findings.push(report(
                file,
                &DEBUG_ENABLED,
                call,
                evidence.into_iter().chain(declarations),
                Some("CWE-489"),
            ));
        }
    }
}

fn runs_on_import<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> bool {
    if scopes(call)
        .any(|(_, scope)| matches!(scope, Scope::Function(_) | Scope::Lambda | Scope::Generator))
    {
        return false;
    }
    let mut part = call;
    while let Some(parent) = part.parent() {
        // On import, the built-in module name differs from __main__.
        if parent.kind() == "if_statement" {
            if let Some(condition) = parent.child_by_field_name("condition") {
                if matches!(part.kind(), "elif_clause" | "else_clause")
                    && children(parent)
                        .take_while(|earlier| *earlier != part)
                        .filter(|earlier| earlier.kind() == "elif_clause")
                        .any(|earlier| {
                            earlier
                                .child_by_field_name("condition")
                                .and_then(|test| import_condition(file, test))
                                == Some(true)
                        })
                {
                    return false;
                }
                if let Some(value) = import_condition(file, condition) {
                    if (parent.child_by_field_name("consequence") == Some(part) && !value)
                        || (part.kind() == "else_clause" && value)
                        || (part.kind() == "elif_clause" && value)
                    {
                        return false;
                    }
                }
            }
        } else if parent.kind() == "elif_clause"
            && parent.child_by_field_name("consequence") == Some(part)
            && parent
                .child_by_field_name("condition")
                .and_then(|condition| import_condition(file, condition))
                == Some(false)
        {
            return false;
        }
        part = parent;
    }
    true
}

fn import_condition<'t>(file: &PythonBindings<'_, 't>, condition: Node<'t>) -> Option<bool> {
    let condition = unparenthesized(condition);
    match condition.kind() {
        "true" => Some(true),
        "false" => Some(false),
        "not_operator" => {
            import_condition(file, condition.child_by_field_name("argument")?).map(|value| !value)
        }
        "boolean_operator" => {
            let left = import_condition(file, condition.child_by_field_name("left")?);
            let right = import_condition(file, condition.child_by_field_name("right")?);
            match text(condition.child_by_field_name("operator")?, file.source) {
                "and" if left == Some(false) || right == Some(false) => Some(false),
                "or" if left == Some(true) || right == Some(true) => Some(true),
                _ => left.zip(right).map(|(_, right)| right),
            }
        }
        "comparison_operator" => {
            let mut parts = children(condition).filter(|child| !child.is_extra());
            let first = unparenthesized(parts.next()?);
            let second = unparenthesized(parts.next()?);
            if parts.next().is_some() {
                return None;
            }
            let is_main = |name, value| {
                text(name, file.source) == "__name__"
                    && file
                        .bindings
                        .resolve(name)
                        .is_some_and(|origin| origin.import.is_none() && origin.name == "__name__")
                    && plain_string(value, file.source) == Some("__main__")
            };
            if !is_main(first, second) && !is_main(second, first) {
                return None;
            }
            match text(condition.child(1)?, file.source) {
                "==" => Some(false),
                "!=" => Some(true),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn member<'f, 't>(
    file: &PythonBindings<'f, 't>,
    attribute: Node<'t>,
) -> Option<(&'f str, Node<'t>)> {
    (attribute.kind() == "attribute").then_some(())?;
    Some((
        text(attribute.child_by_field_name("attribute")?, file.source),
        unparenthesized(attribute.child_by_field_name("object")?),
    ))
}

pub(super) fn imported<'t>(
    file: &PythonBindings<'_, 't>,
    callee: Node<'t>,
) -> Option<super::bindings::Target<'t>> {
    let mut root = callee;
    let mut first_member = None;
    while let Some((field, object)) = member(file, root) {
        first_member = Some(field);
        root = object;
    }
    if let Some(field) = first_member {
        if file.bindings.writes_through_object_alias(root, |target| {
            member(file, target).is_some_and(|(changed, _)| changed == field)
        }) {
            return None;
        }
    }
    let target = file.bindings.resolve_aliases(callee)?;
    (target.import.is_some() && !calls::local_module(file.project, file.path, &target.name))
        .then_some(target)
}

pub(super) fn call_origin<'t>(
    file: &PythonBindings<'_, 't>,
    receiver: Node<'t>,
    permits: impl Fn(Node<'t>) -> bool,
) -> Option<(Node<'t>, Vec<Node<'t>>)> {
    let mut node = unparenthesized(receiver);
    let mut evidence = Vec::new();
    while node.kind() != "call" {
        if file
            .bindings
            .writes_through_object_alias(node, |target| !permits(target))
        {
            return None;
        }
        let (value, declaration) = file
            .bindings
            .module_value_with_member_writes(node, &permits)?;
        evidence.push(declaration);
        node = value;
    }
    Some((node, evidence))
}

pub(super) fn app_origin<'t>(
    file: &PythonBindings<'_, 't>,
    receiver: Node<'t>,
) -> Option<(Node<'t>, Vec<Node<'t>>)> {
    let (factory, mut evidence) = call_origin(file, receiver, |target| {
        let target = unparenthesized(target);
        if target.kind() == "subscript" {
            return target
                .child_by_field_name("value")
                .and_then(|value| member(file, unparenthesized(value)))
                .is_some_and(|(field, _)| field == "config");
        }
        member(file, target).is_some_and(|(name, object)| {
            matches!(name, "debug" | "testing" | "secret_key")
                || (name
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
                    && member(file, object).is_some_and(|(attr, _)| attr == "config"))
        })
    })?;
    let target = imported(file, factory.child_by_field_name("function")?)?;
    matches!(target.name.as_str(), "flask.Flask" | "flask.app.Flask").then_some(())?;
    evidence.extend(target.import);
    evidence.push(factory);
    Some((factory, evidence))
}

fn static_bool<'t>(file: &PythonBindings<'_, 't>, node: Node<'t>) -> Option<(bool, Vec<Node<'t>>)> {
    let (value, evidence) = static_value(&file.bindings, node);
    match value.kind() {
        "true" => Some((true, evidence)),
        "false" => Some((false, evidence)),
        _ => None,
    }
}

fn report<'t>(
    file: &PythonBindings<'_, 't>,
    rule: &Rule,
    node: Node<'t>,
    evidence: impl IntoIterator<Item = Node<'t>>,
    cwe: Option<&str>,
) -> AgentFinding {
    let mut anchor = location(file.path, node, file.source);
    anchor.snippet = rule.title.into();
    let mut lines = std::collections::BTreeSet::from([anchor.range.start_line]);
    let related = evidence
        .into_iter()
        .filter_map(|node| {
            let mut site = location(file.path, node, file.source);
            lines.insert(site.range.start_line).then(|| {
                site.snippet = "Flask binding or configuration value".into();
                site
            })
        })
        .collect();
    let mut finding = rule.finding(anchor, related);
    // Both the setting value and nearby settings can contain credentials.
    if let Some(meta) = finding.meta.as_mut() {
        if let Some(cwe) = cwe {
            meta.insert("cwe".into(), serde_json::json!([cwe]));
        }
    }
    finding
}

#[cfg(test)]
mod tests {
    #[test]
    fn hashids_uses_only_the_flask_signing_key_in_the_salt_slot() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"from flask import Flask, current_app as current
import hashids as ids
app = Flask(__name__)
Hashids = ids.Hashids
value = Hashids(salt=app.config["SECRET_KEY"])
value = Hashids(app.secret_key)
quiet = Hashids(app.config["OTHER_KEY"])
quiet = Hashids(app.config["SECRET_KEY",])
quiet = Hashids("audit-salt", app.secret_key)
quiet = Hashids(current.config["SECRET_KEY"])
@app.get("/")
def view():
    return Hashids(current.config["SECRET_KEY"])
def outside():
    return Hashids(current.config["SECRET_KEY"])
"#;
        std::fs::write(root.path().join("app.py"), source).unwrap();
        let hits = super::super::run(root.path(), &["app.py".into()]);
        let lines: Vec<_> = hits
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(super::HASHIDS_SECRET_KEY.id))
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [5, 6, 13]);
    }

    #[test]
    fn flask_checks_confirm_target_identity_and_effective_configuration() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"
from flask import Flask, jsonify
from flask_cors import CORS, cross_origin

app = Flask(__name__)
cfg = app.config
cfg.DEBUG = False
cfg["DEBUG",] = True
cfg["SECRET_KEY"] = "audit-test-value"  # python-flask-hardcoded-secret-key

class Settings:
    WTF_CSRF_ENABLED = False
    del WTF_CSRF_ENABLED

app.config.from_object(Settings)
app.config.from_mapping(42, DEBUG=True)
app.config.from_mapping({"DEBUG": False}, DEBUG=True)  # python-flask-debug-enabled

if False:
    pass
elif __name__ != "__main__":
    pass
else:
    app.run()

if __name__ != "__main__":
    app.run()  # python-flask-import-time-server

response = jsonify(status="ok")
response.set_cookie("sid", "value")  # python-flask-cookie-security-flags
response.set_cookie("sid", "value", samesite="not-a-mode")

other = jsonify(status="ok")
alias = other
alias.set_cookie = custom_handler
other.set_cookie("sid", "value")

@cross_origin(origins=["https://client.example"], supports_credentials=True,
              resources={"*": {"origins": "*"}})
def route():
    pass
"#;
        let app_source = r#"
from flask import Flask
from flask_cors import CORS

app = Flask(__name__)
CORS(app, supports_credentials=True)  # python-flask-cors-wildcard-credentials
CORS(app, origins="*", supports_credentials=True, resources=[])
CORS(app, origins="*", supports_credentials=True, send_wildcard=True,
     resources={"*": {"send_wildcard": False}})
CORS(app, resources={"*": {"supports_credentials": False},
                     ".*": {"supports_credentials": True}})
app.config["CORS_SEND_WILDCARD"] = True
CORS(app, origins="*", supports_credentials=True)
app.config["CORS_SEND_WILDCARD"] = False
CORS(app, origins="*", supports_credentials=True)  # python-flask-cors-wildcard-credentials
app.config["CORS_RESOURCES"] = {"*": {"supports_credentials": False}}
CORS(app, origins="*", supports_credentials=True)
app.config["CORS_RESOURCES"] = {"*": {"supports_credentials": True}}
CORS(app, origins="*", supports_credentials=True)  # python-flask-cors-wildcard-credentials
"#;
        for (path, source) in [("settings.py", source), ("cors.py", app_source)] {
            std::fs::write(root.path().join(path), source).unwrap();
            let actual: std::collections::BTreeSet<_> =
                super::super::run(root.path(), &[path.into()])
                    .into_iter()
                    .filter_map(|finding| {
                        let id = finding.source.rule_id?;
                        id.starts_with("python-flask-").then(|| {
                            assert!(!finding.location.snippet.contains("audit-test-value"));
                            assert!(finding
                                .related_locations
                                .iter()
                                .flatten()
                                .all(|site| { !site.snippet.contains("audit-test-value") }));
                            (finding.location.range.start_line, id)
                        })
                    })
                    .collect();
            let expected = source
                .lines()
                .enumerate()
                .filter_map(|(line, code)| {
                    let (_, id) = code.split_once("# python-flask-")?;
                    Some((line as u32 + 1, format!("python-flask-{id}")))
                })
                .collect();
            assert_eq!(actual, expected, "{path}");
        }
    }
}
