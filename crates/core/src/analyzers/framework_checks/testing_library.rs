pub(super) mod async_results;

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use autoreview_schema::ImportedOperation;
use semver::{Op, VersionReq};
use serde_json::Value;

use super::super::artifact_policy::read_snapshot_file;
use super::web::{
    field_text, first_argument, imported_operations::FileCalls, imports_from, is_function,
    BindingScopes,
};
use super::{children, descendants, location, text, AgentFinding, Node, Rule};

const USER_EVENT: &str = "@testing-library/user-event";
const DOM: &str = "@testing-library/dom";
const TESTING_LIBRARIES: &[&str] = &[
    DOM,
    "@testing-library/angular",
    "@testing-library/marko",
    "@testing-library/react",
    "@testing-library/svelte",
    "@testing-library/vue",
];

pub(super) const USER_EVENT_RULE: Rule = Rule {
    id: "testing-library-user-event-unobserved-promise",
    category: "correctness",
    subcategories: &["testing.async"],
    title: "Testing Library interaction promise is discarded",
    message: "Await this user-event interaction before checking its effects, or return the promise from the test so the runner waits for it.",
    reference: "https://testing-library.com/docs/user-event/intro/",
};

pub(super) const WAIT_FOR_RULE: Rule = Rule {
    id: "testing-library-wait-for-side-effects",
    category: "correctness",
    subcategories: &["testing.async"],
    title: "Testing Library waitFor callback can repeat a side effect",
    message: "Perform this interaction or render before calling waitFor. Its callback can run repeatedly while waiting for an assertion to pass.",
    reference: "https://testing-library.com/docs/dom-testing-library/api-async/#waitfor",
};

pub(super) fn inspect(repo: &Path, path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let has_user_event = imports_from(root, source, USER_EVENT).next().is_some();
    let libraries: Vec<_> = TESTING_LIBRARIES
        .iter()
        .copied()
        .filter(|module| imports_from(root, source, module).next().is_some())
        .collect();
    if !has_user_event && libraries.is_empty() {
        return Vec::new();
    }

    let calls = FileCalls::new(root, source);
    let interactions = if has_user_event {
        user_event_calls(&calls, root, source)
    } else {
        BTreeMap::new()
    };
    let mut findings = wait_for_side_effects(&calls, &libraries, &interactions, path, source);
    findings.extend(async_results::inspect(path, source, root, &libraries));
    if !interactions.is_empty() && uses_user_event_v14(repo, Path::new(path)) {
        findings.extend(
            interactions
                .into_values()
                .filter(|call| discarded(*call))
                .map(|call| USER_EVENT_RULE.finding(location(path, call, source), Vec::new())),
        );
    }
    findings
}

fn imported(module: &str, export: &str) -> ImportedOperation {
    ImportedOperation {
        module: module.into(),
        export: export.into(),
        members: Vec::new(),
        first_argument: None,
    }
}

fn user_event_calls<'tree>(
    calls: &FileCalls<'tree, '_>,
    root: Node<'tree>,
    source: &str,
) -> BTreeMap<usize, Node<'tree>> {
    let mut setups = HashSet::new();
    let mut interactions = BTreeMap::new();
    for export in ["default", "userEvent"] {
        for (method, call) in calls.member_calls(&imported(USER_EVENT, export)) {
            if method == "setup" {
                setups.insert(call.id());
            } else if interaction(method) {
                interactions.insert(call.start_byte(), call);
            }
        }
    }

    if !setups.is_empty() {
        let bindings = BindingScopes::new(root, source);
        for call in descendants(root).filter(|node| node.kind() == "call_expression") {
            let Some(callee) = call
                .child_by_field_name("function")
                .filter(|node| node.kind() == "member_expression")
            else {
                continue;
            };
            if !field_text(callee, "property", source).is_some_and(interaction) {
                continue;
            }
            let Some(receiver) = callee.child_by_field_name("object") else {
                continue;
            };
            let receiver = unwrap_parentheses(receiver);
            let setup = if receiver.kind() == "identifier" {
                visible_constant(&bindings, receiver, source)
            } else {
                Some(receiver)
            };
            if setup.is_some_and(|setup| setups.contains(&setup.id())) {
                interactions.insert(call.start_byte(), call);
            }
        }
    }

    interactions
}

fn wait_for_side_effects<'tree>(
    calls: &FileCalls<'tree, '_>,
    libraries: &[&str],
    interactions: &BTreeMap<usize, Node<'tree>>,
    path: &str,
    source: &str,
) -> Vec<AgentFinding> {
    let callbacks: BTreeMap<_, _> = libraries
        .iter()
        .flat_map(|module| {
            calls
                .matching_calls(&imported(module, "waitFor"))
                .into_values()
        })
        .filter_map(|call| {
            let callback = unwrap_parentheses(first_argument(call)?);
            matches!(callback.kind(), "arrow_function" | "function_expression")
                .then_some((callback.id(), call))
        })
        .collect();
    if callbacks.is_empty() {
        return Vec::new();
    }

    let mut side_effects = interactions.clone();
    for module in libraries {
        let fire_event = imported(module, "fireEvent");
        side_effects.extend(calls.matching_calls(&fire_event));
        side_effects.extend(
            calls
                .member_calls(&fire_event)
                .into_iter()
                .filter(|(method, _)| {
                    !matches!(
                        *method,
                        "apply"
                            | "bind"
                            | "call"
                            | "hasOwnProperty"
                            | "isPrototypeOf"
                            | "propertyIsEnumerable"
                            | "toLocaleString"
                            | "toString"
                            | "valueOf"
                    )
                })
                .map(|(_, call)| (call.start_byte(), call)),
        );
        if *module != DOM {
            side_effects.extend(calls.matching_calls(&imported(module, "render")));
        }
    }
    side_effects
        .into_values()
        .filter_map(|call| {
            let callback =
                std::iter::successors(call.parent(), |node| node.parent()).find(|node| {
                    is_function(*node)
                        || matches!(
                            node.kind(),
                            "generator_function" | "generator_function_declaration"
                        )
                })?;
            let wait_for = callbacks.get(&callback.id())?;
            Some(WAIT_FOR_RULE.finding(
                location(path, call, source),
                vec![location(path, *wait_for, source)],
            ))
        })
        .collect()
}

fn visible_constant<'t>(
    bindings: &BindingScopes<'t, '_>,
    receiver: Node<'_>,
    source: &str,
) -> Option<Node<'t>> {
    let binding = bindings.visible_binding(text(receiver, source), receiver)?;
    let declaration = binding
        .parent()
        .filter(|node| node.kind() == "variable_declarator")?;
    if declaration.start_byte() >= receiver.start_byte()
        || declaration.child_by_field_name("name") != Some(binding)
        || !declaration
            .parent()
            .is_some_and(|node| node.child(0).is_some_and(|kind| kind.kind() == "const"))
    {
        return None;
    }
    declaration
        .child_by_field_name("value")
        .map(unwrap_parentheses)
}

fn unwrap_parentheses(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = children(node).find(|part| part.kind() != "comment") else {
            break;
        };
        node = inner;
    }
    node
}

fn discarded(call: Node<'_>) -> bool {
    let parent = std::iter::successors(call.parent(), |node| node.parent())
        .find(|node| node.kind() != "parenthesized_expression");
    parent.is_some_and(|node| {
        node.kind() == "expression_statement"
            || node.kind() == "unary_expression"
                && node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "void")
    })
}

fn interaction(method: &str) -> bool {
    matches!(
        method,
        "clear"
            | "click"
            | "copy"
            | "cut"
            | "dblClick"
            | "deselectOptions"
            | "hover"
            | "keyboard"
            | "paste"
            | "pointer"
            | "selectOptions"
            | "tab"
            | "tripleClick"
            | "type"
            | "unhover"
            | "upload"
    )
}

fn uses_user_event_v14(repo: &Path, path: &Path) -> bool {
    let Ok(repo) = repo.canonicalize() else {
        return false;
    };
    for directory in path.parent().into_iter().flat_map(Path::ancestors) {
        let manifest = directory.join("package.json");
        if !repo.join(&manifest).exists() {
            continue;
        }
        let Some(package) = read_snapshot_file(&repo, &manifest)
            .and_then(|source| serde_json::from_str::<Value>(&source).ok())
        else {
            return false;
        };
        let mut versions = [
            "devDependencies",
            "dependencies",
            "optionalDependencies",
            "peerDependencies",
        ]
        .iter()
        .filter_map(|key| package.get(key)?.get(USER_EVENT))
        .peekable();
        if versions.peek().is_some() {
            return versions.all(|version| version.as_str().and_then(|range| VersionReq::parse(range).ok())
                .is_some_and(|range| matches!(range.comparators.as_slice(), [cmp]
                    if cmp.major == 14 && matches!(cmp.op, Op::Exact | Op::Caret | Op::Tilde | Op::Wildcard))));
        }
    }
    false
}
