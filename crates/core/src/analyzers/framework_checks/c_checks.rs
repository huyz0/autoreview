mod lifetime;
mod provenance;
mod random_device;
mod strings;

use std::{collections::HashSet, path::Path};

use autoreview_langsupport::{language_for_path, parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{location, text, Rule};
use crate::analyzers::artifact_policy::read_snapshot_file;

const GETS: Rule = Rule {
    id: "c-unbounded-gets",
    category: "security",
    subcategories: &["memory.buffer-bounds"],
    title: "gets reads input without a buffer bound",
    message: "Replace gets with a size-limited input function such as fgets, and handle a truncated line.",
    reference: "https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/recommendations/miscellaneous-msc/msc24-c/",
};

const ATO: Rule = Rule {
    id: "c-integer-conversion-without-error-reporting",
    category: "correctness",
    subcategories: &["error.handling"],
    title: "C integer conversion cannot report invalid input",
    message: "Use strtol or strtoll with end-pointer, range, and error checks.",
    reference: "https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/error-handling-err/err34-c/",
};

const GOTO: Rule = Rule {
    id: "c-duplicate-goto-after-unbraced-if",
    category: "correctness",
    subcategories: &["control.flow"],
    title: "Repeated goto bypasses the preceding condition",
    message: "The second goto jumps to the same label regardless of the condition. Remove the extra jump or put both intended statements in a braced block.",
    reference: "https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/recommendations/expressions/exp19-c/",
};

pub(super) const RULES: [&Rule; 13] = [
    &GETS,
    &ATO,
    &GOTO,
    &lifetime::DOUBLE_FREE,
    &lifetime::USE_AFTER_FREE,
    &provenance::ARGV_FORMAT,
    &provenance::DEAD_KEY_WIPE,
    &random_device::UNCHECKED_READ,
    &strings::ADDRESS_EQUALITY,
    &strings::NUMERIC_SCAN,
    &strings::ARRAY_SCAN,
    &strings::ARRAY_COPY,
    &strings::ARRAY_APPEND,
];

pub(super) fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let mut files = paths
        .iter()
        .filter(|path| language_for_path(Path::new(path)) == Some(Language::C))
        .peekable();
    let mut findings = Vec::new();
    if files.peek().is_none() {
        return findings;
    }
    let (Ok(root), Some(mut parser)) = (root.canonicalize(), parser_for(Language::C)) else {
        return findings;
    };
    for path in files {
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        if let Some(tree) = parser.parse(&source, None) {
            inspect(path, &source, tree.root_node(), &mut findings);
        }
    }
    findings
}

fn standard_library(name: &str) -> Option<(&'static Rule, &'static str)> {
    match name {
        "gets" => Some((&GETS, "<stdio.h>")),
        "atoi" | "atol" | "atoll" => Some((&ATO, "<stdlib.h>")),
        _ => None,
    }
}

fn inspect(path: &str, source: &str, root: Node<'_>, findings: &mut Vec<AgentFinding>) {
    let mut cursor = root.walk();
    let includes = root
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "preproc_include")
        .filter_map(|node| node.child_by_field_name("path"))
        .filter(|node| node.kind() == "system_lib_string")
        .map(|node| text(node, source))
        .collect::<HashSet<_>>();
    let mut shadows = HashSet::new();
    let mut macros = HashSet::new();
    let mut functions = HashSet::new();
    let mut calls = Vec::new();
    let mut provenance_calls = Vec::new();
    let mut strings = strings::Checks::new(
        includes.contains("<stdio.h>"),
        includes.contains("<string.h>"),
    );
    let mut nodes = vec![root];
    while let Some(node) = nodes.pop() {
        if matches!(node.kind(), "preproc_if" | "preproc_elif") {
            let alternative = node.child_by_field_name("alternative");
            match node
                .child_by_field_name("condition")
                .map(|value| text(value, source))
            {
                Some("0") => {
                    nodes.extend(alternative);
                    continue;
                }
                Some("1") => {
                    nodes.extend(
                        node.named_children(&mut cursor)
                            .filter(|child| Some(*child) != alternative),
                    );
                    continue;
                }
                _ => {}
            }
        }
        if node.kind() == "sizeof_expression" {
            nodes.extend(node.child_by_field_name("type"));
            continue;
        }
        match node.kind() {
            "preproc_def" | "preproc_function_def" => {
                if let Some(name) = node.child_by_field_name("name") {
                    let name = text(name, source);
                    shadows.insert(name);
                    macros.insert(name);
                }
            }
            "function_definition" | "parameter_declaration" | "declaration" => {
                for declarator in node.children_by_field_name("declarator", &mut cursor) {
                    let Some((name, function)) = declared_name(declarator) else {
                        continue;
                    };
                    let name = text(name, source);
                    // A plain function prototype can repeat the standard library declaration.
                    if node.kind() != "declaration" || !function {
                        shadows.insert(name);
                    }
                    if function && node.kind() != "parameter_declaration" {
                        functions.insert(name);
                    }
                    strings.bind(node, declarator, name, source);
                }
            }
            "call_expression" => {
                if let Some(callee) = direct_callee(node) {
                    let name = text(callee, source);
                    if let Some((rule, header)) = standard_library(name) {
                        if includes.contains(header) {
                            calls.push((callee, rule));
                        }
                    }
                    if provenance::tracks(name) {
                        provenance_calls.push(node);
                    }
                    strings.record_call(name, node);
                }
            }
            "binary_expression" if !node.has_error() => strings.record_comparison(node),
            "if_statement" if !node.has_error() => {
                if let Some(repeated) = repeated_goto(node, source) {
                    findings.push(GOTO.finding(
                        location(path, node, source),
                        vec![location(path, repeated, source)],
                    ));
                }
            }
            _ => {}
        }
        nodes.extend(node.named_children(&mut cursor));
    }

    calls.sort_unstable_by_key(|(name, _)| name.start_byte());
    for (name, rule) in calls {
        if !shadows.contains(text(name, source)) {
            findings.push(rule.finding(location(path, name, source), Vec::new()));
        }
    }
    strings.report(path, source, &shadows, &macros, findings);
    provenance::inspect(path, source, &includes, &shadows, provenance_calls, findings);
    if includes.contains("<stdlib.h>") && source.contains("free") {
        lifetime::inspect(path, source, root, &shadows, &macros, &functions, findings);
    }
    if includes.contains("<fcntl.h>")
        && includes.contains("<unistd.h>")
        && !shadows.contains("open")
        && !shadows.contains("read")
    {
        random_device::inspect(path, source, root, &macros, findings);
    }
}

fn direct_callee(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "call_expression" || node.has_error() {
        return None;
    }
    node.child_by_field_name("function")
        .filter(|callee| callee.kind() == "identifier")
}

fn repeated_goto<'tree>(condition: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if condition.child_by_field_name("alternative").is_some() {
        return None;
    }
    let first = condition.child_by_field_name("consequence")?;
    if first.kind() != "goto_statement" {
        return None;
    }
    let mut next = condition.next_named_sibling()?;
    while next.kind() == "comment" {
        next = next.next_named_sibling()?;
    }
    if next.kind() != "goto_statement" || next.has_error() {
        return None;
    }
    let first_label = first.child_by_field_name("label")?;
    let second_label = next.child_by_field_name("label")?;
    (text(first_label, source) == text(second_label, source)).then_some(next)
}

fn declared_name(mut declarator: Node<'_>) -> Option<(Node<'_>, bool)> {
    let mut function = false;
    loop {
        declarator = match declarator.kind() {
            "identifier" => return Some((declarator, function)),
            "function_declarator" | "pointer_declarator" | "array_declarator" => {
                function = declarator.kind() == "function_declarator";
                declarator.child_by_field_name("declarator")?
            }
            "init_declarator" => declarator.child_by_field_name("declarator")?,
            "parenthesized_declarator" | "attributed_declarator" => {
                let mut cursor = declarator.walk();
                let inner = declarator
                    .named_children(&mut cursor)
                    .find(|node| !matches!(node.kind(), "comment" | "ms_call_modifier"));
                inner?
            }
            _ => return None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_library_bounds_match_local_arrays_and_keep_bounded_writes_clean() {
        let source = r#"#include <stdio.h>
#include <string.h>
void inputs(int width) {
    char unbounded[width];
    scanf("%s", unbounded); /* scan */
    char bounded[8];
    scanf("%8s", bounded); /* scan */
    scanf("%7s", bounded);
    scanf("%8c", bounded);
    scanf("%9c", bounded); /* scan */
    scanf("%ls", bounded);
    char *ptr = bounded;
    scanf("%s", ptr);
}
void copies(const char *value) {
    char exact[4];
    strcpy(exact, "abc");
    strcpy(exact, "abcd"); /* copy */
    strcpy(exact, value);
    strncpy(exact, value, 5); /* copy */
    strncpy(exact, value, 4);
}
void appends(void) {
    char short_buffer[4] = "ab";
    strcat(short_buffer, "cd"); /* append */
    char limited[4] = "ab";
    strncat(limited, "cd", 2); /* append */
    char fits[4] = "ab";
    strncat(fits, "cd", 1);
    char used[4] = "ab";
    consume(used);
    strcat(used, "cd");
}
"#;
        let tree = parser_for(Language::C)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let mut findings = Vec::new();
        inspect("array.c", source, tree.root_node(), &mut findings);
        let mut actual: Vec<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line as usize,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        actual.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(index, line)| {
                let rule = if line.ends_with("/* scan */") {
                    strings::ARRAY_SCAN.id
                } else if line.ends_with("/* copy */") {
                    strings::ARRAY_COPY.id
                } else if line.ends_with("/* append */") {
                    strings::ARRAY_APPEND.id
                } else {
                    return None;
                };
                Some((index + 1, rule))
            })
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn c_string_checks_resolve_operands_and_numeric_formats() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"#include <stdio.h>
int parse(const char *input, double *output, const double *read_only) {
    const char *word = "start";
    char bytes[] = "item";
    char *other = "word";
    (void)(word == "stop");
    (void)("tail" != (bytes));
    (void)(input == "stop");
    (void)(word == other);
    (void)(word == 0);
    double number;
    int signed_value;
    unsigned long long unsigned_value;
    const int constant = 0;
    sscanf(input, "%lf", &number);
    sscanf(input, "%d", &signed_value);
    sscanf(input, "%llx", &unsigned_value);
    sscanf(input, "%llf", &number);
    sscanf(input, "%1d", &signed_value);
    sscanf(input, "%d", &unsigned_value);
    sscanf(input, "%d", &constant);
    sscanf(input, "%lf %d", &number, &signed_value);
    {
        const char *nested = "start";
        (void)(nested == "stop");
    }
    (void)(nested == "stop");
    {
        int other = 0;
        (void)(other == 0);
    }
    (void)(other == "stop");
    sscanf("1", "%d", &signed_value);
    sscanf("0x20", "%i", &signed_value);
    sscanf("9999999999999999999999999", "%d", &signed_value);
#if 1
    (void)signed_value;
#else
    sscanf(input, "%d", &signed_value);
    (void)(word == "stop");
#endif
    sscanf(input, "%lf", output);
    sscanf(input, "%lf", read_only);
    return 0;
}
"#;
        std::fs::write(directory.path().join("input.c"), source).unwrap();
        let findings = run(directory.path(), &["input.c".into()]);
        let sites: HashSet<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        let address = strings::ADDRESS_EQUALITY.id;
        let scan = strings::NUMERIC_SCAN.id;
        assert_eq!(
            sites,
            HashSet::from([
                (address, 6),
                (address, 7),
                (address, 8),
                (address, 25),
                (scan, 15),
                (scan, 16),
                (scan, 17),
                (scan, 35),
                (scan, 42),
            ])
        );
    }

    #[test]
    fn c_checks_ignore_inactive_and_unevaluated_calls_and_anchor_both_jumps() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"#include <stdio.h>
#include <stdlib.h>
#if 0
#define gets local_gets
#endif
int parse(char *input, int fail) {
    char buf[20];
#if 0
    gets(buf);
#else
    gets(buf);
#endif
    (void)sizeof(atoi(input));
    if (fail)
        goto end;
    /* The second goto is unconditional. */
    goto end;
end:
    return atol(input);
}
"#;
        std::fs::write(directory.path().join("input.c"), source).unwrap();
        let findings = run(directory.path(), &["input.c".into()]);
        let sites: HashSet<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            sites,
            HashSet::from([(GETS.id, 11), (GOTO.id, 14), (ATO.id, 19)])
        );
        let repeated = findings
            .iter()
            .find(|finding| finding.source.rule_id.as_deref() == Some(GOTO.id))
            .unwrap();
        assert_eq!(
            repeated.related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            17
        );
    }
}
