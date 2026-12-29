mod guards;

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
type BlockKey = (Language, Fingerprint);

#[derive(Clone, Copy)]
struct Occurrence<'a> {
    path: &'a str,
    text: &'a str,
    start: u32,
    end: u32,
}

#[derive(Default)]
struct BlockIndex<'a> {
    exact: HashMap<BlockKey, Occurrence<'a>>,
    guarded: HashMap<BlockKey, (Occurrence<'a>, Occurrence<'a>)>,
}

pub(super) fn find(files: &[(String, String)]) -> Vec<AgentFinding> {
    let mut first = BlockIndex::default();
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
        let statements = direct_statements(block);
        let Some(locals) = local_names(&statements, source) else {
            continue;
        };
        let Some(key) = fingerprint_tokens(block, source, &locals, None) else {
            continue;
        };
        let guarded = guards::single(language, &statements).and_then(|guard| {
            let key = fingerprint_tokens(block, source, &locals, Some(guard))?;
            Some(((language, key), occurrence(path, source, guard)))
        });
        let current = occurrence(path, source, block);
        if let Some(finding) = first.compare((language, key), guarded, current) {
            reported_through = finding.location.range.end_line.unwrap_or(start);
            findings.push(finding);
        }
    }
    findings
}

fn occurrence<'a>(path: &'a str, source: &'a str, node: Node<'_>) -> Occurrence<'a> {
    Occurrence {
        path,
        text: &source[node.byte_range()],
        start: node.start_position().row as u32 + 1,
        end: node.end_position().row as u32 + 1,
    }
}

impl<'a> BlockIndex<'a> {
    fn compare(
        &mut self,
        key: BlockKey,
        guarded: Option<(BlockKey, Occurrence<'a>)>,
        current: Occurrence<'a>,
    ) -> Option<AgentFinding> {
        let near = match guarded {
            Some((body, guard)) => {
                let other = self.exact.get(&body).copied();
                self.guarded.entry(body).or_insert((current, guard));
                other.map(|other| (other, guard))
            }
            None => self.guarded.get(&key).copied(),
        };
        compare_occurrence(self.exact.entry(key), current).or_else(|| {
            let (other, guard) = near?;
            distinct(&other, &current).then(|| finding(&current, &other, Some(&guard)))
        })
    }
}

fn distinct(previous: &Occurrence<'_>, current: &Occurrence<'_>) -> bool {
    previous.path != current.path || previous.end < current.start
}

fn compare_occurrence<'a>(
    entry: Entry<'_, BlockKey, Occurrence<'a>>,
    current: Occurrence<'a>,
) -> Option<AgentFinding> {
    match entry {
        Entry::Vacant(entry) => {
            entry.insert(current);
            None
        }
        Entry::Occupied(entry) => {
            let previous = entry.get();
            let differs_from_exact = !previous
                .text
                .lines()
                .map(str::trim)
                .eq(current.text.lines().map(str::trim));
            (distinct(previous, &current) && differs_from_exact)
                .then(|| finding(&current, previous, None))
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

fn local_names<'a>(statements: &[Node<'_>], source: &'a str) -> Option<HashMap<&'a str, usize>> {
    if statements.len() < MIN_STATEMENTS {
        return None;
    }
    let mut locals = HashMap::new();
    for binding in statements.iter().copied().filter_map(local_binding) {
        let next = locals.len();
        locals.entry(&source[binding.byte_range()]).or_insert(next);
    }
    (!locals.is_empty()).then_some(locals)
}

fn fingerprint_tokens(
    block: Node<'_>,
    source: &str,
    locals: &HashMap<&str, usize>,
    skip: Option<Node<'_>>,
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
        if comment(node) || skip == Some(node) {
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
    matches!(node.kind(), "comment" | "documentation_comment" | "line_comment" | "block_comment")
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

fn finding(
    current: &Occurrence<'_>,
    previous: &Occurrence<'_>,
    guard: Option<&Occurrence<'_>>,
) -> AgentFinding {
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
    let mut related = vec![location(previous)];
    let (title, message) = if let Some(guard) = guard {
        related.push(location(guard));
        (
            "Similar code blocks with one extra early return",
            "The shared statements have matching syntax after local-name normalization. One block also has the linked early-return guard. Preserve that difference if extracting the shared statements.",
        )
    } else {
        (
            "Similar code blocks with matching syntax",
            "These blocks have the same syntax after local-name normalization. Check whether they represent the same behavior before sharing an implementation.",
        )
    };
    AgentFinding {
        source: FindingSource { kind: FindingSourceKind::Analyzer, tool: "autoreview-duplication".into(), rule_id: Some(RULE_ID.into()), aspect: None, backend: None },
        category: "duplication".into(),
        severity: Severity::Low,
        confidence: 0.75,
        title: title.into(),
        message: message.into(),
        location: location(current),
        related_locations: Some(related),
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

    #[test]
    fn reports_one_extra_guard_with_its_own_evidence() {
        let block = |name: &str, guard: &str, limit: usize| {
            format!(
                "function f(input: number, skip: boolean) {{\n{guard}\n  const {name} = prepare(input);\n  if ({name} > {limit}) {{ audit({name}); }}\n  save({name});\n  finish({name});\n}}"
            )
        };
        let short = ("z.ts".into(), block("value", "", 10));
        let long = ("a.ts".into(), block("candidate", "  if (skip) { return; }", 10));
        for files in [[short.clone(), long.clone()], [long, short.clone()]] {
            let findings = find(&files);
            assert_eq!(findings.len(), 1, "{findings:#?}");
            let evidence = findings[0].related_locations.as_ref().unwrap();
            assert_eq!(evidence.len(), 2);
            assert_eq!(evidence[1].path, "a.ts");
            assert_eq!(evidence[1].range.start_line, 2);
        }

        for (guard, limit) in [
            ("if (skip()) { return; }", 10),
            ("if (skip) { return 1; }", 10),
            ("if (skip) { return; }", 11),
            ("if (skip) { return; } if (stop) { return; }", 10),
        ] {
            assert!(find(&[short.clone(), ("a.ts".into(), block("candidate", guard, limit))]).is_empty());
        }
    }

    #[test]
    fn reports_one_extra_guard_in_go_and_java() {
        for (path, base, guard) in [
            (
                "example.go",
                "package example\nfunc first(skip bool) {\nvalue := prepare()\nlog(value)\ncheck(value)\nnotify(value)\n}",
                "if skip { return }",
            ),
            (
                "Example.java",
                "class Example { void first(boolean skip) {\nint value = prepare();\nlog(value);\ncheck(value);\nnotify(value);\n} }",
                "if (skip) { return; }",
            ),
        ] {
            let second = base
                .replace("first", "second")
                .replace("value", "candidate")
                .replacen("{\n", &format!("{{\n{guard}\n"), 1);
            let findings = find(&[(path.into(), base.into()), (format!("other/{path}"), second)]);
            assert_eq!(findings.len(), 1, "{path}: {findings:#?}");
            assert!(findings[0].title.contains("extra early return"));
        }
    }
}
