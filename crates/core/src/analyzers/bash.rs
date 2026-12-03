use std::path::Path;

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, LocationRange, Severity};
use tree_sitter::{Node, Parser};

use super::artifact_policy::{read_snapshot_file, Rule};
use super::framework_checks::{descendants, text};

mod download;

const TOOL: &str = "autoreview-bash";
const VARIABLE_CHECK: u8 = 1;
const SUBSTITUTION_CHECK: u8 = 2;
const LS_LOOP_CHECK: u8 = 4;
const EXPANSION_CHECKS: u8 = VARIABLE_CHECK | SUBSTITUTION_CHECK;
const ALL_CHECKS: u8 = EXPANSION_CHECKS | LS_LOOP_CHECK;
const VARIABLE: Rule = Rule {
    id: "bash-unquoted-variable-in-command",
    category: "correctness",
    subcategory: "correctness.shell-expansion",
    tool: TOOL,
    title: "Unquoted parameter expansion can split a command word",
    reference: "https://www.shellcheck.net/wiki/SC2086",
    enabled_by: "Shell source",
};
const SUBSTITUTION: Rule = Rule {
    id: "bash-unquoted-command-substitution",
    title: "Unquoted command substitution can split a command word",
    reference: "https://www.shellcheck.net/wiki/SC2046",
    ..VARIABLE
};
const LS_LOOP: Rule = Rule {
    id: "bash-for-loop-over-ls-output",
    title: "A for loop splits filenames from ls output",
    reference: "https://www.shellcheck.net/wiki/SC2045",
    ..VARIABLE
};

pub(super) const RULES: [&Rule; 4] = [
    &VARIABLE,
    &SUBSTITUTION,
    &LS_LOOP,
    &download::DOWNLOAD_EXECUTION,
];

pub fn is_target(path: &str) -> bool {
    matches!(
        Path::new(path).extension().and_then(|ext| ext.to_str()),
        Some("sh" | "bash")
    )
}

pub(super) fn executes_download(source: &str, bash_shell: bool) -> bool {
    if !source.contains("curl") && !source.contains("wget") {
        return false;
    }
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        return false;
    }
    let Some(tree) = parser
        .parse(source, None)
        .filter(|tree| !tree.root_node().has_error())
    else {
        return false;
    };
    if !bash_shell
        && descendants(tree.root_node()).any(|node| node.kind() == "process_substitution")
    {
        return false;
    }
    let mut findings = Vec::new();
    download::inspect("", source, tree.root_node(), &mut findings);
    !findings.is_empty()
}

pub fn run(
    root: &Path,
    paths: &[String],
) -> anyhow::Result<(Vec<AgentFinding>, Vec<AnalysisCoverageIssue>)> {
    let mut findings = Vec::new();
    let mut coverage = Vec::new();
    if paths.is_empty() {
        return Ok((findings, coverage));
    }
    let root = root.canonicalize()?;
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_bash::LANGUAGE.into())?;
    for path in paths.iter().filter(|path| is_target(path)) {
        let source = read_snapshot_file(&root, Path::new(path));
        if source
            .as_ref()
            .is_some_and(|source| other_interpreter(source))
        {
            continue;
        }
        let result = source
            .as_ref()
            .and_then(|source| parser.parse(source, None));
        if let (Some(source), Some(tree)) =
            (&source, result.filter(|tree| !tree.root_node().has_error()))
        {
            inspect(path, source, tree.root_node(), &mut findings);
        } else {
            let reason = if source.is_some() {
                "parse_failed"
            } else {
                "read_failed"
            };
            coverage.push(AnalysisCoverageIssue {
                analyzer: TOOL.into(),
                reason: reason.into(),
                scope: "file".into(),
                path: Some(path.clone()),
                line: None,
                rule: None,
                detail: format!("Could not fully analyze shell source in {path}."),
            });
        }
    }
    Ok((findings, coverage))
}

pub(super) fn other_interpreter(source: &str) -> bool {
    let Some(shebang) = source
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("#!"))
    else {
        return false;
    };
    let mut words = shebang.split_ascii_whitespace();
    fn executable(word: &str) -> &str {
        word.rsplit('/').next().unwrap_or(word)
    }
    let Some(command) = words.next().map(executable) else {
        return true;
    };
    let shell = if command == "env" {
        words.find(|word| !word.starts_with('-')).map(executable)
    } else {
        Some(command)
    };
    !matches!(shell, Some("bash" | "sh" | "dash"))
}

fn inspect(path: &str, source: &str, root: Node<'_>, findings: &mut Vec<AgentFinding>) {
    download::inspect(path, source, root, findings);
    let mut global = 0;
    for comment in
        super::framework_checks::children(root).take_while(|node| node.kind() == "comment")
    {
        global |= disabled_checks(text(comment, source));
    }
    let ls_shadowed = descendants(root).any(|node| shadows_ls(node, source));
    for node in descendants(root) {
        let mut cursor = node.walk();
        match node.kind() {
            "command" if global & EXPANSION_CHECKS != EXPANSION_CHECKS => {
                let disabled = global | statement_checks(node, root, source);
                for word in node.children_by_field_name("argument", &mut cursor) {
                    inspect_word(path, source, word, disabled, findings);
                }
            }
            "for_statement"
                if !ls_shadowed
                    && node.child(0).is_some_and(|keyword| keyword.kind() == "for")
                    && (global | statement_checks(node, root, source)) & LS_LOOP_CHECK == 0 =>
            {
                for value in node.children_by_field_name("value", &mut cursor) {
                    if is_direct_ls(value, source) {
                        findings.push(
                            LS_LOOP.finding(
                                path,
                                location(value),
                                text(value, source),
                                "Use a pathname glob, or consume a null-delimited filename stream."
                                    .into(),
                            ),
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn statement_checks(statement: Node<'_>, root: Node<'_>, source: &str) -> u8 {
    let mut disabled = 0;
    let mut ancestor = Some(statement);
    while let Some(node) = ancestor.filter(|node| *node != root) {
        let mut preceding = node.prev_named_sibling();
        while let Some(comment) = preceding.filter(|node| node.kind() == "comment") {
            let offset = comment.start_byte();
            let prefix = source[..offset].rsplit('\n').next().unwrap_or("");
            if prefix.trim().is_empty() {
                disabled |= disabled_checks(text(comment, source));
            }
            preceding = comment.prev_named_sibling();
        }
        ancestor = node.parent();
    }
    disabled
}

fn shadows_ls(node: Node<'_>, source: &str) -> bool {
    let name = node
        .child_by_field_name("name")
        .map(|name| text(name, source));
    match (node.kind(), name) {
        ("function_definition", Some("ls")) => true,
        ("command", Some("alias")) => {
            let mut cursor = node.walk();
            let mut arguments = node.children_by_field_name("argument", &mut cursor);
            arguments.any(|arg| {
                text(arg, source)
                    .trim_start_matches(['\'', '"'])
                    .starts_with("ls=")
            })
        }
        _ => false,
    }
}

fn is_direct_ls(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "command_substitution" {
        return false;
    }
    let mut statements =
        super::framework_checks::children(node).filter(|child| child.kind() != "comment");
    statements.next().is_some_and(|command| {
        command.kind() == "command"
            && command
                .child_by_field_name("name")
                .is_some_and(|name| text(name, source) == "ls")
    }) && statements.next().is_none()
}

fn disabled_checks(comment: &str) -> u8 {
    let Some(body) = comment
        .strip_prefix('#')
        .map(str::trim_start)
        .and_then(|body| body.strip_prefix("shellcheck"))
        .filter(|body| body.starts_with([' ', '\t']))
    else {
        return 0;
    };
    let mut disabled = 0;
    for directive in body
        .split('#')
        .next()
        .unwrap_or("")
        .split_ascii_whitespace()
    {
        if let Some(codes) = directive.strip_prefix("disable=") {
            for code in codes
                .split(',')
                .map(|code| code.strip_prefix("SC").unwrap_or(code))
            {
                if let Some((start, end)) = code.split_once('-') {
                    let start = start.parse::<u16>();
                    let end = end.strip_prefix("SC").unwrap_or(end).parse::<u16>();
                    if let (Ok(start), Ok(end)) = (start, end) {
                        for (id, check) in [
                            (2086, VARIABLE_CHECK),
                            (2046, SUBSTITUTION_CHECK),
                            (2045, LS_LOOP_CHECK),
                        ] {
                            if (start..=end).contains(&id) {
                                disabled |= check;
                            }
                        }
                    }
                    continue;
                }
                match code {
                    "2086" => disabled |= VARIABLE_CHECK,
                    "2046" => disabled |= SUBSTITUTION_CHECK,
                    "2045" => disabled |= LS_LOOP_CHECK,
                    "all" => disabled |= ALL_CHECKS,
                    _ => {}
                }
            }
        }
    }
    disabled
}

fn inspect_word(
    path: &str,
    source: &str,
    word: Node<'_>,
    disabled: u8,
    findings: &mut Vec<AgentFinding>,
) {
    let mut pending = vec![word];
    while let Some(node) = pending.pop() {
        let (rule, message) = match node.kind() {
            "concatenation" => {
                let parts: Vec<_> = super::framework_checks::children(node).collect();
                pending.extend(parts.into_iter().rev());
                continue;
            }
            "simple_expansion" | "expansion"
                if disabled & VARIABLE_CHECK == 0 && parameter_can_split(node, source) =>
            {
                (
                    &VARIABLE,
                    "Quote this expansion if the value should remain one argument.",
                )
            }
            "command_substitution" if disabled & SUBSTITUTION_CHECK == 0 => (
                &SUBSTITUTION,
                "Quote this substitution if its output should remain one argument.",
            ),
            _ => continue,
        };
        let mut finding = rule.finding(path, location(node), text(node, source), message.into());
        finding.severity = Severity::Info;
        findings.push(finding);
    }
}

fn location(node: Node<'_>) -> LocationRange {
    LocationRange {
        start_line: node.start_position().row as u32 + 1,
        end_line: Some(node.end_position().row as u32 + 1),
        start_col: Some(node.start_position().column as u32 + 1),
        end_col: Some(node.end_position().column as u32 + 1),
    }
}

fn parameter_can_split(node: Node<'_>, source: &str) -> bool {
    if text(node, source).starts_with("${#") {
        return false;
    }
    if node
        .child_by_field_name("operator")
        .is_some_and(|operator| {
            matches!(operator.kind(), "+" | ":+")
                && operator.next_named_sibling().is_some_and(|alternate| {
                    matches!(alternate.kind(), "string" | "raw_string" | "ansi_c_string")
                })
        })
    {
        return false;
    }
    super::framework_checks::children(node)
        .next()
        .is_some_and(|name| match name.kind() {
            "variable_name" | "subscript" => true,
            "special_variable_name" => matches!(text(name, source), "@" | "*" | "_"),
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_command_words_from_quoted_and_assignment_contexts() {
        let source = r#"#!/usr/bin/env bash
printf '%s' $name # variable
printf '%s' ${name}.txt # variable
printf '%s' $1 # variable
printf '%s' $_name # variable
printf '%s' $_ # variable
printf '%s' "head"$(produce) # substitution
printf '%s' `produce` # substitution
printf '%s' "$(printf '%s' $inner)" # variable
printf '%s' "$name" "${name}".txt "$(produce)" "$$" $$ "${items[@]}"
printf '%s' ${debug:+"optional flag"} ${debug+'optional flag'}
printf '%s' ${debug:-"default flag"} # variable
printf '%s' $((2+2)) ${#name}
saved=$name
saved=$(produce)
PATH=$name:$PATH printf '%s' ok
if [[ $name == expected ]]; then :; fi
# shellcheck disable=SC2086
printf '%s' $name $(produce) # substitution
# shellcheck disable=2046
printf '%s' "$(produce)" $(produce)
# shellcheck disable=SC2046-SC2086
printf '%s' $name $(produce)
printf '%s' ok # shellcheck disable=SC2086
printf '%s' $name # variable
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut actual = Vec::new();
        inspect("source.bash", source, tree.root_node(), &mut actual);
        let mut actual: Vec<_> = actual
            .into_iter()
            .map(|hit| (hit.location.range.start_line, hit.source.rule_id.unwrap()))
            .collect();
        actual.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(i, line)| {
                let id = if line.ends_with("# variable") {
                    VARIABLE.id
                } else if line.ends_with("# substitution") {
                    SUBSTITUTION.id
                } else {
                    return None;
                };
                Some((i as u32 + 1, id.to_owned()))
            })
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn checks_for_values_from_one_direct_ls_command() {
        let cases = [
            (
                r#"for file in $(ls dir); do :; done
for file in `ls dir`
do
    :
done
for file in "$(ls dir)"; do :; done
for file in dir/*; do :; done
for file in $(ls dir | wc -l); do :; done
for file in $(ls dir; printf '%s' end); do :; done
for file in item; do printf '%s' "$(ls dir)"; done
select file in $(ls dir); do :; done
# shellcheck disable=SC2045
for file in $(ls dir); do :; done
"#,
                vec![1, 2],
            ),
            (
                "ls() { printf '%s' example; }\nfor file in $(ls dir); do :; done",
                vec![],
            ),
            (
                "alias ls='printf example'\nfor file in $(ls dir); do :; done",
                vec![],
            ),
        ];
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .unwrap();
        for (source, expected) in cases {
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let mut actual = Vec::new();
            inspect("source.bash", source, tree.root_node(), &mut actual);
            let lines: Vec<_> = actual
                .into_iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(LS_LOOP.id))
                .map(|hit| hit.location.range.start_line)
                .collect();
            assert_eq!(lines, expected, "{source}");
        }
    }
}
