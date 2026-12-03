use std::collections::{HashMap, HashSet};
use std::path::Path;

use autoreview_langsupport::{language_for_path, parser_for, Language};
use autoreview_schema::{
    AgentFinding, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
};
use tree_sitter::Node;

pub(super) const RULE_ID: &str = "duplicate-code-block-normalized";
const MIN_STATEMENTS: usize = 4;
const MIN_TOKENS: usize = 35;
const MAX_BLOCK_NODES: usize = 2048;

type Fingerprint = Vec<(u16, Option<String>)>;

struct Occurrence<'a> {
    path: &'a str,
    text: &'a str,
    start: u32,
    end: u32,
}

pub(super) fn find(files: &[(String, String)]) -> Vec<AgentFinding> {
    let mut first: HashMap<(Language, Fingerprint), Occurrence<'_>> = HashMap::new();
    let mut findings = Vec::new();
    for (path, source) in files {
        let Some(language) = language_for_path(Path::new(path)) else {
            continue;
        };
        let Some(tree) = parser_for(language).and_then(|mut parser| parser.parse(source, None))
        else {
            continue;
        };
        let mut blocks = vec![tree.root_node()];
        let mut reported_through = 0;
        while let Some(block) = blocks.pop() {
            let offset = blocks.len();
            blocks.extend(block.named_children(&mut block.walk()));
            blocks[offset..].reverse();
            let start = block.start_position().row as u32 + 1;
            if start <= reported_through
                || !matches!(block.kind(), "block" | "statement_block")
                || block.has_error()
            {
                continue;
            }
            let Some(key) = fingerprint(block, source) else {
                continue;
            };
            let current = Occurrence {
                path,
                text: &source[block.byte_range()],
                start,
                end: block.end_position().row as u32 + 1,
            };
            match first.entry((language, key)) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(current);
                }
                std::collections::hash_map::Entry::Occupied(entry) => {
                    let previous = entry.get();
                    if (previous.path != path || previous.end < current.start)
                        && !previous
                            .text
                            .lines()
                            .map(str::trim)
                            .eq(current.text.lines().map(str::trim))
                    {
                        reported_through = current.end;
                        findings.push(finding(&current, previous));
                    }
                }
            }
        }
    }
    findings
}

fn fingerprint(block: Node<'_>, source: &str) -> Option<Fingerprint> {
    let mut cursor = block.walk();
    let direct: Vec<_> = block
        .named_children(&mut cursor)
        .filter(|node| !comment(*node))
        .collect();
    // Go places executable statements inside a statement_list.
    let statements = if let [list] = direct.as_slice() {
        if list.kind() != "statement_list" {
            return None;
        }
        list.named_children(&mut cursor)
            .filter(|node| !comment(*node))
            .collect()
    } else {
        direct
    };
    if statements.len() < MIN_STATEMENTS {
        return None;
    }

    let mut locals = HashMap::new();
    for stmt in statements {
        let binding = match stmt.kind() {
            "let_declaration" => stmt.child_by_field_name("pattern"),
            "local_variable_declaration" | "lexical_declaration" | "variable_declaration" => {
                let mut cursor = stmt.walk();
                let declaration = stmt
                    .named_children(&mut cursor)
                    .find(|node| node.kind() == "variable_declarator");
                declaration.and_then(|node| node.child_by_field_name("name"))
            }
            "short_var_declaration" => stmt
                .child_by_field_name("left")
                .filter(|list| list.named_child_count() == 1)
                .and_then(|list| list.named_child(0)),
            "property_declaration" => {
                let mut cursor = stmt.walk();
                let declaration = stmt
                    .named_children(&mut cursor)
                    .find(|node| node.kind() == "variable_declaration");
                declaration.and_then(|node| node.named_child(0))
            }
            _ => None,
        };
        if let Some(binding) = binding.filter(|node| node.kind() == "identifier") {
            let name = &source[binding.byte_range()];
            let next = locals.len();
            locals.entry(name).or_insert(next);
        }
    }

    let mut seen = 0;
    let mut out = Vec::new();
    let mut stack = vec![(block, false)];
    let mut used_locals = HashSet::new();
    while let Some((node, closing)) = stack.pop() {
        if closing {
            out.push((u16::MAX, None));
            continue;
        }
        seen += 1;
        if seen > MAX_BLOCK_NODES {
            return None;
        }
        if comment(node) {
            continue;
        }
        if node.child_count() == 0 {
            let raw = &source[node.byte_range()];
            let value = if node.kind() == "identifier" && local_value(node) {
                locals.get(raw).map_or_else(
                    || raw.to_owned(),
                    |index| {
                        used_locals.insert(*index);
                        format!("\0{index}")
                    },
                )
            } else {
                raw.to_owned()
            };
            out.push((node.kind_id(), Some(value)));
        } else {
            out.push((node.kind_id(), None));
            stack.push((node, true));
            let offset = stack.len();
            stack.extend(node.children(&mut node.walk()).map(|child| (child, false)));
            stack[offset..].reverse();
        }
    }
    (seen >= MIN_TOKENS && !used_locals.is_empty()).then_some(out)
}

fn comment(node: Node<'_>) -> bool {
    matches!(node.kind(), "comment" | "line_comment" | "block_comment")
}

fn local_value(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    !matches!(
        parent.kind(),
        "field_expression"
            | "selector_expression"
            | "navigation_expression"
            | "labeled_statement"
            | "labeled_expression"
            | "pair"
            | "field_initializer"
    ) && parent.child_by_field_name("function") != Some(node)
        && parent.child_by_field_name("field") != Some(node)
        && parent.child_by_field_name("method") != Some(node)
        && !(parent.kind() == "method_invocation"
            && parent.child_by_field_name("name") == Some(node))
        && !(parent.kind() == "call_expression" && parent.named_child(0) == Some(node))
}

fn finding(current: &Occurrence<'_>, previous: &Occurrence<'_>) -> AgentFinding {
    let location = |block: &Occurrence<'_>| Location {
        path: block.path.into(),
        range: LocationRange {
            start_line: block.start,
            end_line: Some(block.end),
            ..Default::default()
        },
        snippet: block.text.lines().take(5).collect::<Vec<_>>().join("\n"),
        side: Side::New,
    };
    AgentFinding {
        source: FindingSource { kind: FindingSourceKind::Analyzer, tool: "autoreview-duplication".into(), rule_id: Some(RULE_ID.into()), aspect: None, backend: None },
        category: "duplication".into(),
        severity: Severity::Low,
        confidence: 0.75,
        title: "Similar code blocks with matching syntax".into(),
        message: "These blocks have the same syntax after local-name normalization. Check whether they represent the same behavior before sharing an implementation.".into(),
        location: location(current),
        related_locations: Some(vec![location(previous)]),
        suggestion: None,
        tags: None,
        meta: None,
        suggested_patch: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_local_names_without_normalizing_calls_or_operators() {
        let block = |name: &str, op: &str, call: &str| {
            format!(
            "function f(input: number) {{\n  const {name} = prepare(input);\n  if ({name} {op} 10) {{ audit({name}); }}\n  {call}({name});\n  return finish({name});\n}}"
        )
        };
        let files = vec![
            ("a.ts".into(), block("candidate", ">", "save")),
            ("b.ts".into(), block("value", ">", "save")),
            ("c.ts".into(), block("value", "<", "save")),
            ("d.ts".into(), block("value", ">", "discard")),
            ("e.ts".into(), block("candidate", ">", "save")),
        ];
        let findings = find(&files);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert_eq!(findings[0].location.path, "b.ts");
        assert_eq!(
            findings[0].related_locations.as_ref().unwrap()[0].path,
            "a.ts"
        );
    }
}
