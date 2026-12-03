use std::{collections::BTreeSet, path::Path};

use autoreview_schema::{artifact_config::OcamlPortabilityCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::{application, descendants, source_lines, text, within_extension, Rule, BOOLEAN};

pub(super) const RULE: Rule = Rule {
    id: "ocaml-portability-policy",
    title: "OCaml source violates a repository portability requirement",
    subcategory: "correctness.compatibility",
    enabled_by: "artifactChecks.ocamlPortability",
    reference: "https://ocaml.org/manual/5.4/api/Stdlib.html",
    ..BOOLEAN
};

pub(super) fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
    checks: &BTreeSet<Check>,
) -> Vec<AgentFinding> {
    let directory = root.join(Path::new(path).parent().unwrap_or_else(|| Path::new("")));
    let bound_names = Bindings::new(source, tree);
    if bound_names.opens_module
        || bound_names.modules.contains("Stdlib")
        || sibling_module(&directory, ["stdlib", "Stdlib"])
    {
        return Vec::new();
    }
    let filename_available = !bound_names.modules.contains("Filename")
        && !sibling_module(&directory, ["filename", "Filename"]);
    let mut findings = Vec::new();
    for (call, callee, arguments) in descendants(tree)
        .filter(|node| node.kind() == "application_expression" && !within_extension(*node))
        .filter_map(|node| application(node).map(|(callee, arguments)| (node, callee, arguments)))
    {
        let name = text(callee, source);
        let api = name.strip_prefix("Stdlib.").unwrap_or(name);
        let standard = name != api || !bound_names.values.contains(api);
        if let Some((check, message)) =
            channel_requirement(call, api, arguments.len(), standard, source)
        {
            if checks.contains(&check) {
                findings.push(RULE.finding(
                    path,
                    source_lines(source, &callee.byte_range()),
                    name,
                    message.into(),
                ));
            }
        }
        if checks.contains(&Check::PlatformTempDir) {
            if let Some(temp) = temp_path(name, &arguments, source, standard, filename_available) {
                findings.push(RULE.finding(
                    path,
                    source_lines(source, &temp.byte_range()),
                    text(temp, source),
                    "Use Filename.get_temp_dir_name () to select the platform temporary directory.".into(),
                ));
            }
        }
    }
    findings
}

fn channel_requirement(
    call: Node<'_>,
    api: &str,
    argument_count: usize,
    standard: bool,
    source: &str,
) -> Option<(Check, &'static str)> {
    if !standard || argument_count != 1 {
        return None;
    }
    match api {
        "input_line" if returned_line(call, source) => Some((
            Check::NormalizeCrlfInput,
            "Normalize the CRLF terminator according to the accepted input format.",
        )),
        "open_in" => Some((
            Check::ExplicitInputMode,
            "Choose an explicit binary or text input mode for this channel.",
        )),
        "open_out" => Some((
            Check::ExplicitOutputMode,
            "Choose an explicit binary or text output mode for this channel.",
        )),
        _ => None,
    }
}

fn returned_line(call: Node<'_>, source: &str) -> bool {
    let mut value = call;
    while let Some(parent) = value.parent() {
        match parent.kind() {
            "parenthesized_expression" => {}
            "application_expression"
                if parent
                    .child_by_field_name("function")
                    .is_some_and(|target| {
                        target.kind() == "constructor_path" && text(target, source) == "Some"
                    }) => {}
            "try_expression" if parent.child_by_field_name("expression") == Some(value) => {}
            "let_expression" if parent.child_by_field_name("body") == Some(value) => {}
            "fun_expression" => return parent.child_by_field_name("body") == Some(value),
            "let_binding" => {
                return parent.child_by_field_name("body") == Some(value)
                    && super::parts(parent).any(|node| node.kind() == "parameter");
            }
            _ => return false,
        }
        value = parent;
    }
    false
}

fn temp_path<'tree>(
    name: &str,
    arguments: &[Node<'tree>],
    source: &str,
    standard: bool,
    filename_available: bool,
) -> Option<Node<'tree>> {
    let path = match (name, arguments) {
        ("Stdlib.Filename.concat", [base, _]) => *base,
        ("Filename.concat", [base, _]) if filename_available => *base,
        (
            "Stdlib.open_in" | "Stdlib.open_in_bin" | "Stdlib.open_out" | "Stdlib.open_out_bin",
            [path],
        ) => *path,
        ("open_in" | "open_in_bin" | "open_out" | "open_out_bin", [path]) if standard => *path,
        _ => return None,
    };
    let value = text(path, source).strip_prefix('"')?.strip_suffix('"')?;
    (path.kind() == "string" && (value == "/tmp" || value.starts_with("/tmp/"))).then_some(path)
}

struct Bindings<'source> {
    opens_module: bool,
    modules: BTreeSet<&'source str>,
    values: BTreeSet<&'source str>,
}

impl<'source> Bindings<'source> {
    fn new(source: &'source str, tree: Node<'_>) -> Self {
        let mut result = Self {
            opens_module: false,
            modules: BTreeSet::new(),
            values: BTreeSet::new(),
        };
        for node in descendants(tree) {
            match node.kind() {
                "open_module" | "include_module" | "local_open_expression" => {
                    result.opens_module = true
                }
                "module_name"
                    if node
                        .parent()
                        .is_some_and(|parent| parent.kind() != "module_path") =>
                {
                    result.modules.insert(text(node, source));
                }
                "value_name" | "value_pattern"
                    if node
                        .parent()
                        .is_some_and(|parent| parent.kind() != "value_path") =>
                {
                    result.values.insert(text(node, source));
                }
                "field_name"
                    if node
                        .parent()
                        .and_then(|path| path.parent())
                        .is_some_and(|parent| {
                            parent.kind() == "field_pattern"
                                && parent.child_by_field_name("pattern").is_none()
                        }) =>
                {
                    result.values.insert(text(node, source));
                }
                _ => {}
            }
        }
        result
    }
}

fn sibling_module(directory: &Path, names: [&str; 2]) -> bool {
    names.into_iter().any(|name| {
        ["ml", "mli"]
            .into_iter()
            .any(|extension| directory.join(format!("{name}.{extension}")).is_file())
    })
}
