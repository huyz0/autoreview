use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::package::{declaration_names, local_names, package_alias, File};
use super::package_calls::{selector, string};
use super::values::{package_string, single_child};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-filesystem-path-join-windows-semantics",
    category: "correctness",
    subcategories: &["filesystem.portability"],
    title: "Slash-only path.Join changes a Windows filesystem path",
    message: "Build this filesystem path with filepath.Join to preserve the Windows drive or UNC volume during cleaning.",
    reference: "https://pkg.go.dev/path/filepath#Join",
};

pub(super) fn findings(file: &File) -> Vec<AgentFinding> {
    if !file.source.contains("Join") || !may_build_on_windows(file) {
        return Vec::new();
    }
    let (Some(os), Some(path)) = (
        package_alias(file, "os", "os"),
        package_alias(file, "path", "path"),
    ) else {
        return Vec::new();
    };
    let runtime = package_alias(file, "runtime", "runtime");
    let source = &file.source;
    let mut findings = Vec::new();
    for function in file.functions() {
        let mut locals = local_names(function, source);
        locals.extend(
            declaration_names(function)
                .into_iter()
                .map(|name| text(name, source)),
        );
        if locals.contains(os)
            || locals.contains(path)
            || runtime.is_some_and(|alias| locals.contains(alias))
        {
            continue;
        }
        let runtime = runtime.filter(|alias| {
            descendants(function).any(|node| selector(node, source) == Some((alias, "GOOS")))
        });
        let linear_entry =
            runtime.is_some() && !descendants(function).any(|node| node.kind() == "goto_statement");
        for sink in descendants(function)
            .filter(|node| node.kind() == "call_expression" && !node.has_error())
        {
            let Some(arguments) = pathname_arguments(sink, os, source) else {
                continue;
            };
            if runtime
                .is_some_and(|alias| !windows_branch(sink, function, alias, source, linear_entry))
            {
                continue;
            }
            for argument in arguments {
                let candidate = adjacent_path_binding(sink, argument, source).unwrap_or(argument);
                let Some((join, description)) = join_changes_volume(candidate, path, file, &locals)
                else {
                    continue;
                };
                let mut primary = location(&file.path, join, source);
                primary.snippet = description.into();
                let mut operation = location(&file.path, sink, source);
                operation.snippet = "OS filesystem call consuming the joined path".into();
                findings.push(RULE.finding(primary, vec![operation]));
            }
        }
    }
    findings
}

fn pathname_arguments<'t>(call: Node<'t>, os: &str, source: &str) -> Option<Vec<Node<'t>>> {
    let (owner, name) = selector(call.child_by_field_name("function")?, source)?;
    if owner != os {
        return None;
    }
    let (count, paths) = match name {
        "Open" | "Create" | "ReadFile" | "Stat" | "Lstat" | "Remove" | "RemoveAll" => (1, 1),
        "Mkdir" | "MkdirAll" | "Chmod" | "Truncate" => (2, 1),
        "Rename" => (2, 2),
        "OpenFile" | "WriteFile" => (3, 1),
        _ => return None,
    };
    let args: Vec<_> = parts(call.child_by_field_name("arguments")?).collect();
    (args.len() == count && !args.iter().any(|arg| arg.kind() == "variadic_argument"))
        .then(|| args.into_iter().take(paths).collect())
}

fn join_changes_volume<'t>(
    join: Node<'t>,
    path: &str,
    file: &'t File,
    locals: &std::collections::HashSet<&str>,
) -> Option<(Node<'t>, &'static str)> {
    let source = &file.source;
    let join = unparenthesized(join)?;
    if join.kind() != "call_expression"
        || selector(join.child_by_field_name("function")?, source) != Some((path, "Join"))
    {
        return None;
    }
    let mut arguments = parts(join.child_by_field_name("arguments")?);
    let base = package_string(file, arguments.next()?, locals)?;
    let next = arguments.next();
    if next.is_some_and(|node| node.kind() == "variadic_argument")
        || arguments.any(|node| node.kind() == "variadic_argument")
    {
        return None;
    }
    if unc_root(&base) {
        return Some((
            join,
            "path.Join collapses the initial double slash of a UNC path",
        ));
    }
    let parent = next.and_then(|node| package_string(file, node, locals));
    (windows_drive_base(&base) && parent.as_deref() == Some("..")).then_some((
        join,
        "path.Join removes the Windows drive path when it cleans the next parent segment",
    ))
}

fn adjacent_path_binding<'t>(sink: Node<'t>, argument: Node<'t>, source: &str) -> Option<Node<'t>> {
    let argument = unparenthesized(argument)?;
    if argument.kind() != "identifier" {
        return None;
    }
    let statement = std::iter::successors(Some(sink), Node::parent)
        .take_while(|node| node.kind() != "func_literal")
        .find(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "statement_list")
        })?;
    let declaration =
        std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
            .find(|node| !node.is_extra())?;
    if declaration.kind() != "short_var_declaration" {
        return None;
    }
    let target = single_child(declaration.child_by_field_name("left")?)?;
    if target.kind() != "identifier" || text(target, source) != text(argument, source) {
        return None;
    }
    single_child(declaration.child_by_field_name("right")?)
}

fn windows_branch(
    sink: Node<'_>,
    function: Node<'_>,
    runtime: &str,
    source: &str,
    linear_entry: bool,
) -> bool {
    let mut child = sink;
    let mut windows = false;
    while let Some(parent) = child.parent().filter(|node| *node != function) {
        if parent.kind() == "if_statement" {
            let in_branch = if parent.child_by_field_name("consequence") == Some(child) {
                Some(true)
            } else if parent.child_by_field_name("alternative") == Some(child) {
                Some(false)
            } else {
                None
            };
            if let Some((taken, matches)) = in_branch.zip(
                parent
                    .child_by_field_name("condition")
                    .and_then(|test| tests_windows(test, runtime, source)),
            ) {
                if taken != matches {
                    return false;
                }
                windows = true;
            }
        }
        if linear_entry && !windows && parent.kind() == "statement_list" {
            windows = std::iter::successors(child.prev_named_sibling(), Node::prev_named_sibling)
                .any(|statement| returns_on_non_windows(statement, runtime, source));
        }
        child = parent;
    }
    windows
}

fn returns_on_non_windows(statement: Node<'_>, runtime: &str, source: &str) -> bool {
    if statement.kind() != "if_statement" || statement.has_error() {
        return false;
    }
    let Some(equal) = statement
        .child_by_field_name("condition")
        .and_then(|test| tests_windows(test, runtime, source))
    else {
        return false;
    };
    let field = if equal { "alternative" } else { "consequence" };
    statement
        .child_by_field_name(field)
        .filter(|branch| branch.kind() == "block")
        .and_then(|branch| parts(branch).find(|part| part.kind() == "statement_list"))
        .and_then(single_child)
        .is_some_and(|terminal| terminal.kind() == "return_statement")
}

fn tests_windows(test: Node<'_>, runtime: &str, source: &str) -> Option<bool> {
    let test = unparenthesized(test)?;
    let equal = match test.child_by_field_name("operator")?.kind() {
        "==" => true,
        "!=" => false,
        _ => return None,
    };
    let left = test.child_by_field_name("left")?;
    let right = test.child_by_field_name("right")?;
    let is_goos = |node| selector(node, source) == Some((runtime, "GOOS"));
    let is_windows = |node| string(node, source).as_deref() == Some("windows");
    ((is_goos(left) && is_windows(right)) || (is_goos(right) && is_windows(left))).then_some(equal)
}

fn windows_drive_base(path: &str) -> bool {
    let [drive, b':', b'\\', ..] = path.as_bytes() else {
        return false;
    };
    if !drive.is_ascii_alphabetic() {
        return false;
    }
    let directories = path[3..].trim_end_matches('\\');
    directories.is_empty() || directories.split('\\').all(windows_component)
}

fn unc_root(path: &str) -> bool {
    let Some(mut parts) = path.strip_prefix("//").map(|path| path.split('/')) else {
        return false;
    };
    parts.next().is_some_and(windows_component) && parts.next().is_some_and(windows_component)
}

fn windows_component(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-$".contains(&byte))
}

fn may_build_on_windows(file: &File) -> bool {
    const GOARCH: &[&str] = &[
        "386",
        "amd64",
        "amd64p32",
        "arm",
        "armbe",
        "arm64",
        "arm64be",
        "loong64",
        "mips",
        "mipsle",
        "mips64",
        "mips64le",
        "mips64p32",
        "mips64p32le",
        "ppc",
        "ppc64",
        "ppc64le",
        "riscv",
        "riscv64",
        "s390",
        "s390x",
        "sparc",
        "sparc64",
        "wasm",
    ];
    const OTHER_GOOS: &[&str] = &[
        "aix",
        "android",
        "darwin",
        "dragonfly",
        "freebsd",
        "hurd",
        "illumos",
        "ios",
        "js",
        "linux",
        "nacl",
        "netbsd",
        "openbsd",
        "plan9",
        "solaris",
        "wasip1",
        "zos",
    ];
    let name = file.path.rsplit('/').next().unwrap_or(&file.path);
    if name.starts_with(['.', '_']) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name);
    let mut suffix = stem.strip_suffix("_test").unwrap_or(stem).rsplit('_');
    let last = suffix.next().unwrap_or_default();
    let os = if GOARCH.contains(&last) {
        let preceding = suffix.next();
        if preceding.is_some() && !matches!(last, "386" | "amd64" | "arm" | "arm64") {
            return false;
        }
        preceding.unwrap_or_default()
    } else {
        last
    };
    if suffix.next().is_some() && OTHER_GOOS.contains(&os) {
        return false;
    }

    // Evaluate only the untagged and explicit Windows cases.
    children(file.root())
        .take_while(|node| node.kind() != "package_clause")
        .filter(|node| node.kind() == "comment")
        .filter_map(|comment| {
            let line = text(comment, &file.source).strip_prefix("//")?;
            line.strip_prefix("go:build")
                .or_else(|| line.trim_start().strip_prefix("+build"))
                .filter(|constraint| constraint.starts_with(char::is_whitespace))
        })
        .all(|constraint| constraint.trim() == "windows")
}

fn unparenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        let mut expressions = parts(node);
        node = expressions.next()?;
        if expressions.next().is_some() {
            return None;
        }
    }
    Some(node)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|node| node.kind() != "comment")
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn go_filesystem_path_join_requires_a_windows_volume_and_direct_os_use() {
        let source = r#"
package nativepaths
import (
    filesystem "os"
    logical "path"
    "path/filepath"
    "runtime"
)
func paths() {
    _, _ = filesystem.ReadFile( // drive sink
        logical.Join(`C:\project\cache`, "..", "item.txt"), // drive path
    )
    _ = filesystem.Rename( // unc sink
        "ordinary.txt", logical.Join("//example-files/share", "item.txt"), // unc path
    )
    _ = logical.Join(`C:\project\cache`, "..", "item.txt")
    _, _ = filesystem.ReadFile(logical.Join("docs", "item.txt"))
    _, _ = filesystem.ReadFile(filepath.FromSlash(logical.Join("docs", "item.txt")))
}
func guarded() {
    if runtime.GOOS != "windows" {
        _, _ = filesystem.Stat(logical.Join("//example-files/share", "item.txt"))
    }
}
"#;
        let directory = tempfile::tempdir().unwrap();
        let cases = [
            ("comment/paths.go", "/*\n//go:build !windows\n*/\n"),
            ("dotted/paths.notes_linux.go", ""),
            ("generic/paths.go", ""),
            ("window/paths_windows_arm64.go", "//go:build windows\n"),
            ("other/paths_linux_amd64.go", ""),
            ("other-dotted/paths_linux.notes.go", ""),
            ("arch/paths_ppc64le.go", ""),
            ("tag/paths.go", "//go:build !windows\n"),
        ];
        let mut paths = Vec::new();
        for (path, header) in cases {
            let absolute = directory.path().join(path);
            std::fs::create_dir_all(absolute.parent().unwrap()).unwrap();
            std::fs::write(absolute, format!("{header}{source}")).unwrap();
            paths.push(path.into());
        }
        let findings: Vec<_> = run_framework_checks(directory.path(), &paths)
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        let line = |marker| {
            source
                .lines()
                .position(|line| line.ends_with(marker))
                .unwrap() as u32
                + 1
        };
        let mut actual = Vec::new();
        for finding in findings {
            let related = finding.related_locations.as_deref().unwrap();
            assert_eq!(related.len(), 1);
            for snippet in [&finding.location.snippet, &related[0].snippet] {
                assert!(!snippet.contains("example-files"));
                assert!(!snippet.contains("project"));
            }
            actual.push((
                finding.location.path,
                finding.location.range.start_line,
                related[0].range.start_line,
            ));
        }
        actual.sort_unstable();
        let expected = cases[..4]
            .iter()
            .flat_map(|(file, header)| {
                let extra = header.lines().count() as u32;
                [
                    (
                        file.to_string(),
                        line("// drive path") + extra,
                        line("// drive sink") + extra,
                    ),
                    (
                        file.to_string(),
                        line("// unc path") + extra,
                        line("// unc sink") + extra,
                    ),
                ]
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }
}
