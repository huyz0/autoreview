use tree_sitter::Node;

use super::super::arguments::{
    argument_at, literal_has_content, plain_string, static_value, Argument,
};
use super::super::{children, descendants, scopes, text, unparenthesized, Scope};
use super::{
    app_origin, member, report, static_bool, AgentFinding, PythonBindings, Rule, DEBUG_ENABLED,
};

pub(in super::super) const SECRET_KEY: Rule = Rule {
    id: "python-flask-hardcoded-secret-key",
    category: "security",
    subcategories: &["credentials.hardcoded"],
    title: "Flask uses a hardcoded signing key",
    message: "Load the signing key from a secret provider or deployment configuration. Rotate any active key stored in source.",
    reference: "https://flask.palletsprojects.com/en/stable/config/#SECRET_KEY",
};

pub(in super::super) const CSRF_DISABLED: Rule = Rule {
    id: "python-flask-wtf-csrf-disabled",
    category: "security",
    subcategories: &["web.csrf"],
    title: "Flask-WTF CSRF protection is disabled in configuration",
    message: "Keep CSRF protection enabled for forms and requests that use session credentials. Scope any needed exemptions to specific endpoints.",
    reference: "https://flask-wtf.readthedocs.io/en/latest/config/",
};

#[derive(Clone, Copy)]
struct Setting<'t> {
    anchor: Node<'t>,
    value: Node<'t>,
}

#[derive(Clone, Copy, Default)]
struct Settings<'t> {
    debug: Option<Setting<'t>>,
    secret: Option<Setting<'t>>,
    csrf: Option<Setting<'t>>,
    testing: Option<Setting<'t>>,
}

impl<'t> Settings<'t> {
    fn set(&mut self, name: &str, setting: Option<Setting<'t>>) {
        match name {
            "DEBUG" => self.debug = setting,
            "SECRET_KEY" => self.secret = setting,
            "WTF_CSRF_ENABLED" => self.csrf = setting,
            "TESTING" => self.testing = setting,
            _ => {}
        }
    }
}

pub(in super::super) fn inspect_assignment<'t>(
    file: &PythonBindings<'_, 't>,
    assignment: Node<'t>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(left) = assignment.child_by_field_name("left").map(unparenthesized) else {
        return;
    };
    let Some(value) = assignment.child_by_field_name("right") else {
        return;
    };
    let mut settings = Settings::default();
    let binding = match left.kind() {
        "subscript" => {
            let mut cursor = left.walk();
            if left.children(&mut cursor).any(|part| part.kind() == ",") {
                return;
            }
            let Some(key) = left
                .child_by_field_name("subscript")
                .and_then(|key| plain_string(key, file.source))
            else {
                return;
            };
            settings.set(
                key,
                Some(Setting {
                    anchor: assignment,
                    value,
                }),
            );
            left.child_by_field_name("value")
                .and_then(|config| config_origin(file, config).map(|(_, evidence)| evidence))
        }
        "attribute" => {
            let Some((name, app)) = member(file, left) else {
                return;
            };
            let key = match name {
                "debug" => "DEBUG",
                "secret_key" => "SECRET_KEY",
                _ => return,
            };
            settings.set(
                key,
                Some(Setting {
                    anchor: assignment,
                    value,
                }),
            );
            app_origin(file, app).map(|(_, evidence)| evidence)
        }
        _ => return,
    };
    if let Some(evidence) = binding {
        emit(file, settings, evidence, findings);
    }
}

pub(super) fn inspect_call<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    method: &str,
    receiver: Node<'t>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((_, mut evidence)) = config_origin(file, receiver) else {
        return;
    };
    let settings = match method {
        "update" | "from_mapping" => mapping_call(file, call, method),
        "from_object" => object_call(file, call),
        _ => None,
    };
    if let Some(settings) = settings {
        evidence.push(call);
        emit(file, settings, evidence, findings);
    }
}

pub(super) fn config_origin<'t>(
    file: &PythonBindings<'_, 't>,
    receiver: Node<'t>,
) -> Option<(Node<'t>, Vec<Node<'t>>)> {
    let mut value = unparenthesized(receiver);
    let mut evidence = Vec::new();
    while value.kind() == "identifier" {
        let permits = |node: Node<'t>| {
            node.kind() == "subscript"
                || member(file, node).is_some_and(|(name, _)| {
                    name.bytes()
                        .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
                })
        };
        if file
            .bindings
            .writes_through_object_alias(value, |target| !permits(target))
        {
            return None;
        }
        let (initializer, alias) = file
            .bindings
            .module_value_with_member_writes(value, permits)?;
        value = initializer;
        evidence.push(alias);
    }
    let ("config", app) = member(file, value)? else {
        return None;
    };
    let (origin, proof) = app_origin(file, app)?;
    evidence.extend(proof);
    Some((origin, evidence))
}

fn mapping_call<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    method: &str,
) -> Option<Settings<'t>> {
    let mut mapping = None;
    let mut keywords = Vec::new();
    for argument in children(call.child_by_field_name("arguments")?).filter(|part| !part.is_extra())
    {
        match argument.kind() {
            "dictionary_splat" | "list_splat" => return None,
            "keyword_argument" => {
                let name = text(argument.child_by_field_name("name")?, file.source);
                let value = argument.child_by_field_name("value")?;
                if name == "mapping" && method == "from_mapping" {
                    if mapping.replace(value).is_some() {
                        return None;
                    }
                } else {
                    if keywords.iter().any(|(key, _)| *key == name) {
                        return None;
                    }
                    keywords.push((
                        name,
                        Setting {
                            anchor: argument,
                            value,
                        },
                    ));
                }
            }
            _ if mapping.is_none() => mapping = Some(argument),
            _ => return None,
        }
    }
    let mut settings = Settings::default();
    if let Some(map) = mapping {
        let resolved = static_value(&file.bindings, map).0;
        match resolved.kind() {
            "none" if method == "from_mapping" => {}
            "none" | "integer" | "float" | "true" | "false" | "string" => return None,
            _ => {
                settings = dictionary_settings(file, map, call.end_byte()).unwrap_or_default();
            }
        }
    }
    for (name, setting) in keywords {
        settings.set(name, Some(setting));
    }
    Some(settings)
}

fn dictionary_settings<'t>(
    file: &PythonBindings<'_, 't>,
    map: Node<'t>,
    until: usize,
) -> Option<Settings<'t>> {
    let map = file.bindings.private_dictionary(map, until)?;
    let mut settings = Settings::default();
    for element in children(map).filter(|part| !part.is_extra()) {
        let Some(key) = element
            .child_by_field_name("key")
            .and_then(|key| plain_string(key, file.source))
        else {
            // A later unknown key may replace an earlier setting.
            settings = Settings::default();
            continue;
        };
        let value = element.child_by_field_name("value")?;
        settings.set(
            key,
            Some(Setting {
                anchor: element,
                value,
            }),
        );
    }
    Some(settings)
}

fn object_call<'t>(file: &PythonBindings<'_, 't>, call: Node<'t>) -> Option<Settings<'t>> {
    let Argument::Value(object) = argument_at(call, 0, "obj", file.source)? else {
        return None;
    };
    let object = unparenthesized(object);
    if object.kind() == "identifier" && text(object, file.source) == "__name__" {
        let (module, Scope::Module) = scopes(call).next()? else {
            return None;
        };
        if !file
            .bindings
            .resolve(object)
            .is_some_and(|name| name.import.is_none() && name.name == "__name__")
        {
            return None;
        }
        let statement = std::iter::successors(Some(call), Node::parent)
            .find(|node| node.parent() == Some(module))?;
        if statement.kind() != "expression_statement" {
            return None;
        }
        return Some(object_settings(file, module, call.start_byte()));
    }
    let (value, _) = static_value(&file.bindings, object);
    let class_name = if value.kind() == "call" {
        // A local class instance can override class settings in its constructor.
        // Only model the class object itself and leave instances to a future proof.
        return None;
    } else {
        value
    };
    if class_name.kind() != "identifier" {
        return None;
    }
    let class = file.bindings.class_definition(class_name)?;
    let body = class.child_by_field_name("body")?;
    Some(object_settings(file, body, body.end_byte()))
}

fn object_settings<'t>(
    file: &PythonBindings<'_, 't>,
    scope: Node<'t>,
    before: usize,
) -> Settings<'t> {
    let mut settings = Settings::default();
    for statement in children(scope).take_while(|node| node.end_byte() <= before) {
        let direct = (statement.kind() == "expression_statement")
            .then(|| children(statement).find(|part| !part.is_extra()))
            .flatten()
            .filter(|part| part.kind() == "assignment")
            .and_then(|assignment| {
                let name = assignment.child_by_field_name("left")?;
                let value = assignment.child_by_field_name("right")?;
                (name.kind() == "identifier").then_some((text(name, file.source), value))
            });
        if let Some((name, value)) = direct {
            settings.set(
                name,
                Some(Setting {
                    anchor: statement,
                    value,
                }),
            );
        } else {
            for node in descendants(statement) {
                // Conditional and indirect writes leave the value unresolved.
                if node.kind() == "delete_statement" {
                    for name in descendants(node).filter(|target| target.kind() == "identifier") {
                        settings.set(text(name, file.source), None);
                    }
                }
                if matches!(
                    node.kind(),
                    "assignment" | "augmented_assignment" | "named_expression"
                ) {
                    if let Some(name) = node
                        .child_by_field_name("left")
                        .or_else(|| node.child_by_field_name("name"))
                        .filter(|target| target.kind() == "identifier")
                    {
                        settings.set(text(name, file.source), None);
                    }
                }
            }
        }
    }
    settings
}

fn emit<'t>(
    file: &PythonBindings<'_, 't>,
    settings: Settings<'t>,
    evidence: Vec<Node<'t>>,
    findings: &mut Vec<AgentFinding>,
) {
    if let Some(setting) = settings.debug {
        if let Some((true, aliases)) = static_bool(file, setting.value) {
            findings.push(report(
                file,
                &DEBUG_ENABLED,
                setting.anchor,
                evidence.iter().copied().chain(aliases),
                Some("CWE-489"),
            ));
        }
    }
    if let Some(setting) = settings.secret {
        let (value, aliases) = static_value(&file.bindings, setting.value);
        if literal_has_content(value, file.source) == Some(true) {
            findings.push(report(
                file,
                &SECRET_KEY,
                setting.anchor,
                evidence.iter().copied().chain(aliases),
                Some("CWE-798"),
            ));
        }
    }
    let testing = settings
        .testing
        .and_then(|setting| static_bool(file, setting.value))
        .is_some_and(|(enabled, _)| enabled);
    if !testing {
        if let Some(setting) = settings.csrf {
            if let Some((false, aliases)) = static_bool(file, setting.value) {
                findings.push(report(
                    file,
                    &CSRF_DISABLED,
                    setting.anchor,
                    evidence.into_iter().chain(aliases),
                    Some("CWE-352"),
                ));
            }
        }
    }
}
