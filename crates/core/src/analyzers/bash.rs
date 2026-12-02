use std::path::Path;

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, LocationRange, Severity};
use tree_sitter::{Node, Parser};

use super::artifact_policy::{read_snapshot_file, Rule};
use super::framework_checks::{descendants, text};

const TOOL: &str = "autoreview-bash";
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

pub(super) const RULES: [&Rule; 2] = [&VARIABLE, &SUBSTITUTION];

pub fn is_target(path: &str) -> bool {
    matches!(
        Path::new(path).extension().and_then(|ext| ext.to_str()),
        Some("sh" | "bash")
    )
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

fn other_interpreter(source: &str) -> bool {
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
    let mut global = 0;
    for comment in
        super::framework_checks::children(root).take_while(|node| node.kind() == "comment")
    {
        global |= disabled_checks(text(comment, source));
    }
    for command in descendants(root).filter(|node| node.kind() == "command") {
        let mut disabled = global;
        let mut ancestor = Some(command);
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
        if disabled == 3 {
            continue;
        }
        let mut cursor = command.walk();
        let words = command.children_by_field_name("argument", &mut cursor);
        for word in words {
            inspect_word(path, source, word, disabled, findings);
        }
    }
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
                        disabled |= u8::from((start..=end).contains(&2086));
                        disabled |= u8::from((start..=end).contains(&2046)) << 1;
                    }
                    continue;
                }
                match code {
                    "2086" => disabled |= 1,
                    "2046" => disabled |= 2,
                    "all" => disabled |= 3,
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
                if disabled & 1 == 0 && parameter_can_split(node, source) =>
            {
                (
                    &VARIABLE,
                    "Quote this expansion if the value should remain one argument.",
                )
            }
            "command_substitution" if disabled & 2 == 0 => (
                &SUBSTITUTION,
                "Quote this substitution if its output should remain one argument.",
            ),
            _ => continue,
        };
        let mut finding = rule.finding(
            path,
            LocationRange {
                start_line: node.start_position().row as u32 + 1,
                end_line: Some(node.end_position().row as u32 + 1),
                start_col: Some(node.start_position().column as u32 + 1),
                end_col: Some(node.end_position().column as u32 + 1),
            },
            text(node, source),
            message.into(),
        );
        finding.severity = Severity::Info;
        findings.push(finding);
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
}
