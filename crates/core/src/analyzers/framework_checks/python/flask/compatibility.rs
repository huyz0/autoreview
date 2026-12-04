use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::super::arguments::static_value;
use super::super::requirements::{Requirements, Version};
use super::super::{PythonBindings, Rule, calls, children, descendants, location, text};
use super::{call_origin, config, imported, member, strict_json};

pub(in super::super) const RELEASE_COMPATIBILITY: Rule = Rule {
    id: "python-flask-legacy-api-for-declared-version",
    category: "correctness",
    subcategories: &["correctness.compatibility"],
    title: "Flask API is deprecated or removed in the declared release",
    message: "Use a Flask API supported by the declared dependency.",
    reference: "https://flask.palletsprojects.com/en/stable/changes/",
};

struct LegacyApi {
    name: &'static str,
    deprecated: Version,
    removed: Version,
    replacement: &'static str,
}

const JSON_AVAILABLE: LegacyApi = LegacyApi {
    name: "flask.json_available",
    deprecated: Version(1, 1, 1),
    removed: Version(2, 0, 0),
    replacement: "Remove the JSON availability check. Flask provides JSON support.",
};
const TEST_BUILDER: LegacyApi = LegacyApi {
    name: "flask.testing.make_test_environ_builder",
    deprecated: Version(1, 1, 0),
    removed: Version(2, 0, 0),
    replacement: "Use flask.testing.EnvironBuilder.",
};
const FROM_JSON: LegacyApi = LegacyApi {
    name: "flask.config.Config.from_json",
    deprecated: Version(2, 0, 0),
    removed: Version(2, 1, 0),
    replacement: "Use Config.from_file with json.load.",
};

pub(in super::super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let has_legacy_api = ["json_available", "make_test_environ_builder", "from_json"]
        .iter()
        .any(|name| file.source.contains(name));
    let has_json_guard = file.source.contains("is_json");
    if !has_legacy_api && !has_json_guard {
        return;
    }
    let Some(requirements) = Requirements::nearest(file.project, file.path) else {
        return;
    };
    let Some((version, evidence)) = requirements.exact("Flask") else {
        return;
    };
    if has_json_guard {
        strict_json::inspect(file, root, version, &evidence, &requirements, findings);
    }
    if !has_legacy_api {
        return;
    }
    for node in descendants(root) {
        match node.kind() {
            "import_from_statement" => {
                inspect_import(file, node, version, &evidence, findings);
            }
            "attribute" => {
                let Some(api) = attribute_api(file, node) else {
                    continue;
                };
                if version >= api.deprecated
                    && !(version >= api.removed && guarded(file, node, "AttributeError"))
                {
                    findings.push(finding(file, node, api, version, &evidence));
                }
            }
            _ => {}
        }
    }
}

fn attribute_api<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
) -> Option<&'static LegacyApi> {
    let (name, receiver) = member(file, node)?;
    match name {
        "json_available" | "make_test_environ_builder" => {
            let target = imported(file, node)?;
            match target.name.as_str() {
                "flask.json_available" => Some(&JSON_AVAILABLE),
                "flask.testing.make_test_environ_builder" => Some(&TEST_BUILDER),
                _ => None,
            }
        }
        "from_json" => {
            let (value, _) = static_value(&file.bindings, receiver);
            if config::config_origin(file, receiver).is_some()
                || (value != receiver && config::config_origin(file, value).is_some())
            {
                return Some(&FROM_JSON);
            }
            let (origin, _) = call_origin(file, receiver, |_| false)
                .or_else(|| file.bindings.call_origin(receiver))?;
            if file.bindings.has_alias_member_write(receiver) {
                return None;
            }
            let target = imported(file, origin.child_by_field_name("function")?)?;
            matches!(target.name.as_str(), "flask.Config" | "flask.config.Config")
                .then_some(&FROM_JSON)
        }
        _ => None,
    }
}

fn inspect_import<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    version: Version,
    evidence: &Location,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(module) = node.child_by_field_name("module_name") else {
        return;
    };
    let module = text(module, file.source);
    let mut cursor = node.walk();
    for item in node.children_by_field_name("name", &mut cursor) {
        let name = item.child_by_field_name("name").unwrap_or(item);
        let api = match (module, text(name, file.source)) {
            ("flask", "json_available") => &JSON_AVAILABLE,
            ("flask.testing", "make_test_environ_builder") => &TEST_BUILDER,
            _ => continue,
        };
        if version >= api.deprecated
            && !calls::local_module(file.project, file.path, api.name)
            && !(version >= api.removed && guarded(file, node, "ImportError"))
        {
            findings.push(finding(file, name, api, version, evidence));
        }
    }
}

fn guarded<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>, exception: &str) -> bool {
    catches(file, node, |target| {
        target == exception || target.strip_prefix("builtins.") == Some(exception)
    })
}

pub(super) fn catches<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    matches_exception: impl Fn(&str) -> bool,
) -> bool {
    let mut child = node;
    while let Some(parent) = child.parent() {
        match parent.kind() {
            "function_definition" | "lambda" | "class_definition" => return false,
            "try_statement" if parent.child_by_field_name("body") == Some(child) => {
                if children(parent).any(|clause| {
                    clause.kind() == "except_clause"
                        && clause.child_by_field_name("value").is_some_and(|value| {
                            let value = if value.kind() == "as_pattern" {
                                children(value).next().unwrap_or(value)
                            } else {
                                value
                            };
                            let accepted = |candidate| {
                                file.bindings
                                    .resolve(candidate)
                                    .is_some_and(|target| matches_exception(&target.name))
                            };
                            if value.kind() == "tuple" {
                                children(value)
                                    .filter(|item| !item.is_extra())
                                    .any(accepted)
                            } else {
                                accepted(value)
                            }
                        })
                }) {
                    return true;
                }
            }
            _ => {}
        }
        child = parent;
    }
    false
}

fn finding(
    file: &PythonBindings<'_, '_>,
    node: Node<'_>,
    api: &LegacyApi,
    version: Version,
    evidence: &Location,
) -> AgentFinding {
    let disposition = if version >= api.removed {
        "removed"
    } else {
        "deprecated"
    };
    let mut finding = RELEASE_COMPATIBILITY.finding(
        location(file.path, node, file.source),
        vec![evidence.clone()],
    );
    finding.message = format!(
        "{} is {disposition} in declared Flask {version}. {}",
        api.name, api.replacement,
    );
    finding
}
