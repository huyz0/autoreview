use std::{collections::BTreeSet, path::Path};

use autoreview_schema::{artifact_config::OcamlInputSecurityCheck as Check, AgentFinding};
use tree_sitter::Node;

use super::stdlib_bindings::{sibling_module, Bindings};
use super::{application, descendants, source_lines, text, within_extension, Rule, BOOLEAN};

pub(super) const INPUT_SECURITY: Rule = Rule {
    id: "ocaml-standard-library-input-security-policy",
    category: "security",
    subcategory: "security.input-handling",
    title: "OCaml code violates a repository input security requirement",
    reference: "https://ocaml.org/manual/5.4/api/Stdlib.html",
    enabled_by: "artifactChecks.ocamlInputSecurity",
    ..BOOLEAN
};

pub(super) const STRUCTURAL_EQUALITY: Rule = Rule {
    id: "ocaml-structural-equality-required",
    title: "OCaml code uses physical comparison in a structural comparison scope",
    reference: "https://ocaml.org/manual/5.4/api/Stdlib.html",
    enabled_by: "artifactChecks.ocamlStructuralEquality",
    ..BOOLEAN
};

pub(super) struct Checks {
    pub(super) input_security: BTreeSet<Check>,
    pub(super) structural_equality: bool,
}

pub(super) fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
    checks: &Checks,
) -> Vec<AgentFinding> {
    let bindings = Bindings::new(source, tree);
    let directory = root.join(Path::new(path).parent().unwrap_or_else(|| Path::new("")));
    if bindings.opens_module
        || bindings.modules.contains("Stdlib")
        || sibling_module(&directory, ["stdlib", "Stdlib"])
    {
        return Vec::new();
    }
    let shadowed_modules: BTreeSet<_> = [
        ("Digest", "digest"),
        ("Marshal", "marshal"),
        ("Filename", "filename"),
        ("Sys", "sys"),
        ("Unix", "unix"),
    ]
    .into_iter()
    .filter_map(|(module, file)| {
        (bindings.modules.contains(module) || sibling_module(&directory, [file, module]))
            .then_some(module)
    })
    .collect();
    descendants(tree)
        .filter(|node| !within_extension(*node))
        .filter_map(|node| {
            if checks.structural_equality && node.kind() == "infix_expression" {
                let operator = node.child_by_field_name("operator")?;
                let name = text(operator, source);
                if matches!(name, "==" | "!=") && !bindings.operators.contains(name) {
                    return Some(STRUCTURAL_EQUALITY.finding(
                        path,
                        source_lines(source, &operator.byte_range()),
                        name,
                        "Use = or <> to compare values structurally in this scope.".into(),
                    ));
                }
            }
            if checks.input_security.is_empty() {
                return None;
            }
            let (callee, arguments) = application(node)?;
            let name = text(callee, source);
            let standard = name.strip_prefix("Stdlib.").unwrap_or(name);
            if (name != standard && standard.starts_with("Unix."))
                || (name == standard
                    && (shadowed_modules.contains(standard.split('.').next()?)
                        || bindings.values.contains(standard)))
            {
                return None;
            }
            let (check, message) = requirement(standard, &arguments, source)?;
            checks.input_security.contains(&check).then(|| {
                INPUT_SECURITY.finding(
                    path,
                    source_lines(source, &callee.byte_range()),
                    name,
                    message.into(),
                )
            })
        })
        .collect()
}

fn requirement(name: &str, args: &[Node<'_>], source: &str) -> Option<(Check, &'static str)> {
    let check = match (name, args) {
        (
            "Digest.string" | "Digest.bytes" | "Digest.channel" | "Digest.file"
            | "Digest.substring" | "Digest.subbytes",
            [_, ..],
        ) => (
            Check::StrongDigests,
            "Use an approved cryptographic digest for this purpose. The legacy Digest functions use MD5.",
        ),
        ("Marshal.from_channel" | "input_value", [_])
        | ("Marshal.from_string" | "Marshal.from_bytes", [_, _]) => (
            Check::NoMarshalInput,
            "Decode untrusted data with an explicitly validated format in this scope.",
        ),
        ("Filename.concat", [_, suffix]) if escapes_lexically(*suffix, source) => (
            Check::ContainedPathSuffixes,
            "Keep the resolved path below its required base directory.",
        ),
        ("Unix.system" | "Sys.command", [command])
            if !matches!(command.kind(), "string" | "quoted_string") =>
        {
            (
                Check::LiteralShellCommands,
                "Use a fixed command or invoke the executable with separately supplied arguments.",
            )
        }
        _ => return None,
    };
    Some(check)
}

fn escapes_lexically(suffix: Node<'_>, source: &str) -> bool {
    let Some(value) = text(suffix, source)
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .filter(|value| suffix.kind() == "string" && !value.contains('\\'))
    else {
        return false;
    };
    let mut depth = 0usize;
    for segment in value.split('/') {
        match segment {
            "" | "." => {}
            ".." if depth == 0 => return true,
            ".." => depth -= 1,
            _ => depth += 1,
        }
    }
    false
}
