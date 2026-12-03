use std::collections::{hash_map::Entry, HashMap};
use std::path::Path;

use autoreview_langsupport::{language_for_path, parser_for, Language};
use autoreview_schema::{
    AgentFinding, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
};
use tree_sitter::Node;

use crate::analyzers::rust_review::syntax::descendants;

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

type BlockIndex<'a> = HashMap<(Language, Fingerprint), Occurrence<'a>>;

pub(super) fn find(files: &[(String, String)]) -> Vec<AgentFinding> {
    let mut first = BlockIndex::new();
    files
        .iter()
        .flat_map(|(path, source)| find_in_file(path, source, &mut first))
        .collect()
}

fn find_in_file<'a>(
    path: &'a str,
    source: &'a str,
    first: &mut BlockIndex<'a>,
) -> Vec<AgentFinding> {
    let Some(language) = language_for_path(Path::new(path)) else {
        return Vec::new();
    };
    let Some(tree) = parser_for(language).and_then(|mut parser| parser.parse(source, None)) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let mut reported_through = 0;
    for block in descendants(tree.root_node())
        .filter(|node| matches!(node.kind(), "block" | "statement_block"))
    {
        let start = block.start_position().row as u32 + 1;
        if start <= reported_through || block.has_error() {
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
        if let Some(finding) = compare_occurrence(first.entry((language, key)), current) {
            reported_through = finding.location.range.end_line.unwrap_or(start);
            findings.push(finding);
        }
    }
    findings
}

fn compare_occurrence<'a>(
    entry: Entry<'_, (Language, Fingerprint), Occurrence<'a>>,
    current: Occurrence<'a>,
) -> Option<AgentFinding> {
    match entry {
        Entry::Vacant(entry) => {
            entry.insert(current);
            None
        }
        Entry::Occupied(entry) => {
            let previous = entry.get();
            let distinct = previous.path != current.path || previous.end < current.start;
            let differs_from_exact = !previous
                .text
                .lines()
                .map(str::trim)
                .eq(current.text.lines().map(str::trim));
            (distinct && differs_from_exact).then(|| finding(&current, previous))
        }
    }
}

fn direct_statements(block: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = block.walk();
    let direct: Vec<_> = block
        .named_children(&mut cursor)
        .filter(|node| !comment(*node))
        .collect();
    // Go places executable statements inside a statement_list.
    match direct.as_slice() {
        [list] if list.kind() == "statement_list" => list
            .named_children(&mut cursor)
            .filter(|node| !comment(*node))
            .collect(),
        _ => direct,
    }
}

fn local_binding(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let binding = match node.kind() {
        "let_declaration" => node.child_by_field_name("pattern"),
        "local_variable_declaration" | "lexical_declaration" | "variable_declaration" => node
            .named_children(&mut cursor)
            .find(|part| part.kind() == "variable_declarator")?
            .child_by_field_name("name"),
        "short_var_declaration" => node
            .child_by_field_name("left")
            .filter(|list| list.named_child_count() == 1)
            .and_then(|list| list.named_child(0)),
        "property_declaration" => node
            .named_children(&mut cursor)
            .find(|part| part.kind() == "variable_declaration")?
            .named_child(0),
        _ => None,
    };
    binding.filter(|node| node.kind() == "identifier")
}

fn fingerprint(block: Node<'_>, source: &str) -> Option<Fingerprint> {
    let statements = direct_statements(block);
    if statements.len() < MIN_STATEMENTS {
        return None;
    }
    let mut locals = HashMap::new();
    for binding in statements.into_iter().filter_map(local_binding) {
        let next = locals.len();
        locals.entry(&source[binding.byte_range()]).or_insert(next);
    }
    if locals.is_empty() {
        return None;
    }
    fingerprint_tokens(block, source, &locals)
}

fn fingerprint_tokens(
    block: Node<'_>,
    source: &str,
    locals: &HashMap<&str, usize>,
) -> Option<Fingerprint> {
    let mut seen = 0;
    let mut out = Vec::new();
    let mut stack = vec![(block, false)];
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
            let normalized = node.kind() == "identifier" && local_value(node);
            let value = match locals.get(raw).filter(|_| normalized) {
                Some(index) => format!("\0{index}"),
                None => raw.to_owned(),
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
    (seen >= MIN_TOKENS).then_some(out)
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
