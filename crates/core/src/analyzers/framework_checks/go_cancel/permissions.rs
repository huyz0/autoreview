use std::{collections::HashSet, path::Path};

use autoreview_langsupport::Language;
use autoreview_schema::{artifact_config::GoPrivatePathScope, AgentFinding, AnalysisCoverageIssue};
use globset::GlobSet;
use tree_sitter::Node;

use super::{
    package::{declaration_names, import_alias, local_names, unsigned_integer},
    package_calls::selector,
    values::{expression, package_constant, package_constant_with_type, scoped_string},
};
use crate::analyzers::{
    artifact_policy::compile_policy_paths,
    framework_checks::{children, descendants, location, run_sources, text, Rule},
};

pub(in crate::analyzers::framework_checks) const POLICY: &str =
    "artifactChecks.goPrivatePathPermissions";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-private-path-permissions",
    category: "security",
    subcategories: &["filesystem.permissions"],
    title: "Go requests group or other permissions on a configured private path",
    message: "Use an owner-only mode for this private path. Keep owner search permission for directories.",
    reference: "https://pkg.go.dev/os#FileMode",
};

pub(in crate::analyzers::framework_checks) fn run(
    root: &Path,
    paths: &[String],
    configured: &[GoPrivatePathScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let scopes: Vec<_> = configured
        .iter()
        .filter_map(|scope| {
            let compiled = compile_policy_paths(&scope.paths).and_then(|paths| {
                compile_policy_paths(&scope.destinations).map(|destinations| (paths, destinations))
            });
            match compiled {
                Ok(scope) => Some(scope),
                Err(error) => {
                    coverage.push(AnalysisCoverageIssue {
                        analyzer: "autoreview-frameworks".into(),
                        reason: "invalid_policy_glob".into(),
                        scope: "rule".into(),
                        path: Some(".autoreview/config.yaml".into()),
                        line: None,
                        rule: Some(RULE.id.into()),
                        detail: format!("{POLICY} contains an invalid glob ({error})."),
                    });
                    None
                }
            }
        })
        .filter(|(paths, destinations)| !paths.is_empty() && !destinations.is_empty())
        .collect();
    if scopes.is_empty() {
        return Vec::new();
    }
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| scopes.iter().any(|(source, _)| source.is_match(path)))
        .cloned()
        .collect();
    run_sources(
        root,
        &selected,
        |language| language == Language::Go,
        |path, source, root, _| {
            let destinations: Vec<_> = scopes
                .iter()
                .filter(|(paths, _)| paths.is_match(path))
                .map(|(_, destinations)| destinations)
                .collect();
            inspect(path, source, root, &destinations)
        },
    )
}

fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    destinations: &[&GlobSet],
) -> Vec<AgentFinding> {
    if excludes_posix(path, source, root) {
        return Vec::new();
    }
    let os = import_alias(root, source, "os", "os");
    let ioutil = import_alias(root, source, "io/ioutil", "ioutil");
    if os.is_none() && ioutil.is_none() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    for item in children(root).filter(|item| {
        matches!(
            item.kind(),
            "function_declaration" | "method_declaration" | "var_declaration"
        )
    }) {
        let mut locals = local_names(item, source);
        locals.extend(
            declaration_names(item)
                .into_iter()
                .map(|name| text(name, source)),
        );
        for call in descendants(item).filter(|call| call.kind() == "call_expression") {
            let Some((receiver, method)) = call
                .child_by_field_name("function")
                .and_then(|callee| selector(callee, source))
            else {
                continue;
            };
            if locals.contains(receiver) {
                continue;
            }
            let Some(arguments) = call.child_by_field_name("arguments") else {
                continue;
            };
            let args: Vec<_> = children(arguments)
                .filter(|node| !node.is_extra())
                .collect();
            let (destination, mode) = match (method, args.as_slice()) {
                ("Chmod" | "Mkdir" | "MkdirAll", [destination, mode]) if os == Some(receiver) => {
                    (*destination, *mode)
                }
                ("WriteFile", [destination, _, mode])
                    if os == Some(receiver) || ioutil == Some(receiver) =>
                {
                    (*destination, *mode)
                }
                ("OpenFile", [destination, flags, mode])
                    if os == Some(receiver)
                        && may_create(root, source, *flags, receiver, Some(&locals), 12) =>
                {
                    (*destination, *mode)
                }
                _ => continue,
            };
            let Some(destination) = scoped_string(root, source, destination, &locals) else {
                continue;
            };
            if destination.is_empty()
                || destination.contains(['\0', '\\'])
                || destination
                    .split('/')
                    .any(|part| matches!(part, "." | ".."))
                || !destinations.iter().any(|glob| glob.is_match(&destination))
            {
                continue;
            }
            let Some(bits) = mode_bits(root, source, mode, os, Some(&locals), 12) else {
                continue;
            };
            if u32::try_from(bits).is_err() || bits & 0o077 == 0 {
                continue;
            }
            let mut anchor = location(path, mode, source);
            anchor.snippet = "Permission mode on a configured private path".into();
            let mut finding = RULE.finding(anchor, Vec::new());
            finding.message = format!(
                "This {method} call requests mode {:#o}, including group or other bits. Use an owner-only mode and retain owner search permission for directories.",
                bits & 0o777
            );
            findings.push(finding);
        }
    }
    findings
}

fn mode_bits(
    root: Node<'_>,
    source: &str,
    value: Node<'_>,
    os: Option<&str>,
    locals: Option<&HashSet<&str>>,
    fuel: usize,
) -> Option<u64> {
    let fuel = fuel.checked_sub(1)?;
    let value = expression(value)?;
    match value.kind() {
        "identifier" => {
            let name = text(value, source);
            if locals.is_some_and(|locals| locals.contains(name)) {
                return None;
            }
            let value = package_constant_with_type(root, source, name, |ty| {
                ty.kind() == "qualified_type"
                    && text(ty, source)
                        .split_once('.')
                        .is_some_and(|(alias, name)| {
                            Some(alias.trim()) == os && name.trim() == "FileMode"
                        })
            })?;
            mode_bits(root, source, value, os, None, fuel)
        }
        "binary_expression" => {
            let left = mode_bits(
                root,
                source,
                value.child_by_field_name("left")?,
                os,
                locals,
                fuel,
            )?;
            let right = mode_bits(
                root,
                source,
                value.child_by_field_name("right")?,
                os,
                locals,
                fuel,
            )?;
            match value.child_by_field_name("operator")?.kind() {
                "|" => Some(left | right),
                "&" => Some(left & right),
                "&^" => Some(left & !right),
                _ => None,
            }
        }
        _ => unsigned_integer(value, source),
    }
}

fn may_create(
    root: Node<'_>,
    source: &str,
    value: Node<'_>,
    os: &str,
    locals: Option<&HashSet<&str>>,
    fuel: usize,
) -> bool {
    let Some(fuel) = fuel.checked_sub(1) else {
        return false;
    };
    let Some(value) = expression(value) else {
        return false;
    };
    if selector(value, source) == Some((os, "O_CREATE")) {
        return true;
    }
    if value.kind() == "identifier" {
        let name = text(value, source);
        return locals.is_none_or(|locals| !locals.contains(name))
            && package_constant(root, source, name)
                .is_some_and(|value| may_create(root, source, value, os, None, fuel));
    }
    value
        .child_by_field_name("operator")
        .is_some_and(|operator| operator.kind() == "|")
        && ["left", "right"].into_iter().any(|field| {
            value
                .child_by_field_name(field)
                .is_some_and(|part| may_create(root, source, part, os, locals, fuel))
        })
}

fn excludes_posix(path: &str, source: &str, root: Node<'_>) -> bool {
    fn non_posix(tag: &str) -> bool {
        matches!(tag, "windows" | "plan9" | "js" | "wasip1")
    }

    let stem = path
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .trim_end_matches(".go");
    let file = stem.strip_suffix("_test").unwrap_or(stem);
    let platform = file.split_once('_').map(|(_, suffix)| suffix);
    if platform.is_some_and(|suffix| {
        let mut tags = suffix.rsplit('_');
        tags.next().is_some_and(non_posix)
            || (suffix.ends_with("_amd64")
                || suffix.ends_with("_arm64")
                || suffix.ends_with("_386")
                || suffix.ends_with("_arm")
                || suffix.ends_with("_wasm"))
                && tags.next().is_some_and(non_posix)
    }) {
        return true;
    }
    children(root)
        .take_while(|node| node.kind() != "package_clause")
        .filter(|node| node.kind() == "comment")
        .any(|node| {
            let comment = text(node, source);
            comment
                .strip_prefix("//go:build ")
                .or_else(|| comment.strip_prefix("// +build "))
                .is_some_and(|tag| non_posix(tag.trim()))
        })
}
