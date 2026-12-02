use autoreview_schema::{AgentFinding, Location, Severity, Side};
use tree_sitter::Node;

use super::{
    descendants, parts, simple_value, source_lines, strip_parentheses, text, within_extension,
    Rule, BOOLEAN,
};

pub(super) const TEMP_FILE_REOPEN: Rule = Rule {
    id: "ocaml-temporary-file-reopened-by-name",
    category: "security",
    subcategory: "filesystem.temporary-files",
    title: "OCaml reopens a fresh temporary file by pathname",
    reference: "https://ocaml.org/manual/5.4/api/Filename.html",
    ..BOOLEAN
};

pub(super) const UNRANDOMIZED_HASHTABLE: Rule = Rule {
    id: "ocaml-hashtbl-randomization-disabled",
    category: "security",
    subcategory: "performance.collections",
    title: "OCaml hash table explicitly disables randomization",
    reference: "https://ocaml.org/manual/5.4/api/Hashtbl.html",
    ..BOOLEAN
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>, findings: &mut Vec<AgentFinding>) {
    for node in descendants(root)
        .filter(|node| matches!(node.kind(), "application_expression" | "let_expression"))
    {
        if within_extension(node) {
            continue;
        }
        if let Some((consumer, creation)) = reopened_temp_file(node, source) {
            let mut finding = TEMP_FILE_REOPEN.finding(
                path,
                source_lines(source, &consumer.byte_range()),
                "Temporary file is reopened by name",
                "Use Filename.open_temp_file to keep the output channel opened atomically with the temporary file.".into(),
            );
            finding.related_locations = Some(vec![Location {
                path: path.into(),
                range: source_lines(source, &creation.byte_range()),
                snippet: "The same temporary pathname is created here".into(),
                side: Side::New,
            }]);
            if let Some(meta) = finding.meta.as_mut() {
                meta.insert("cwe".into(), serde_json::json!(["CWE-367"]));
            }
            findings.push(finding);
        } else if let Some((factory, label)) = disabled_randomization(node, source) {
            let mut finding = UNRANDOMIZED_HASHTABLE.finding(
                path,
                source_lines(source, &factory.byte_range()),
                "Standard hash table is created here",
                "Enable hash-table randomization when keys can come from untrusted input.".into(),
            );
            finding.severity = Severity::Low;
            finding.related_locations = Some(vec![Location {
                path: path.into(),
                range: source_lines(source, &label.byte_range()),
                snippet: "Hash-table randomization is explicitly false".into(),
                side: Side::New,
            }]);
            if let Some(meta) = finding.meta.as_mut() {
                meta.insert("cwe".into(), serde_json::json!(["CWE-407"]));
            }
            findings.push(finding);
        }
    }
}

fn reopened_temp_file<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    if node.kind() != "let_expression" {
        return None;
    }
    let definition = parts(node).next()?;
    if definition.kind() != "value_definition" || definition.child(0)?.kind() != "let" {
        return None;
    }
    let mut cursor = definition.walk();
    if definition
        .children(&mut cursor)
        .any(|child| child.kind() == "rec")
    {
        return None;
    }
    let mut bindings = parts(definition);
    let binding = bindings.next()?;
    if bindings.next().is_some() || binding.kind() != "let_binding" || parts(binding).count() != 2 {
        return None;
    }
    let name = binding.child_by_field_name("pattern")?;
    if name.kind() != "value_name" {
        return None;
    }
    let creation = strip_parentheses(binding.child_by_field_name("body")?);
    let (factory, arguments) = application(creation)?;
    if text(factory, source) != "Stdlib.Filename.temp_file"
        || arguments.len() != 2
        || !arguments.iter().all(|arg| arg.kind() == "string")
    {
        return None;
    }
    let body = strip_parentheses(node.child_by_field_name("body")?);
    let (consumer, arguments) = application(body)?;
    if !matches!(
        text(consumer, source),
        "Stdlib.open_out" | "Stdlib.open_out_bin"
    ) {
        return None;
    }
    let [argument] = arguments.as_slice() else {
        return None;
    };
    (text(simple_value(*argument)?, source) == text(name, source)).then_some((consumer, creation))
}

fn disabled_randomization<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let (factory, arguments) = application(node)?;
    if text(factory, source) != "Stdlib.Hashtbl.create" {
        return None;
    }
    let [one, two] = arguments.as_slice() else {
        return None;
    };
    let (label, capacity) = match (one.kind(), two.kind()) {
        ("labeled_argument", "number") => (*one, *two),
        ("number", "labeled_argument") => (*two, *one),
        _ => return None,
    };
    let label_name = parts(label).find(|part| part.kind() == "label_name")?;
    let value = strip_parentheses(label.child_by_field_name("expression")?);
    (text(label, source).starts_with('~')
        && text(label_name, source) == "random"
        && value.kind() == "boolean"
        && text(value, source) == "false"
        && text(capacity, source)
            .bytes()
            .all(|byte| byte.is_ascii_digit()))
    .then_some((factory, label))
}

fn application(node: Node<'_>) -> Option<(Node<'_>, Vec<Node<'_>>)> {
    if node.kind() != "application_expression" {
        return None;
    }
    let function = strip_parentheses(node.child_by_field_name("function")?);
    let mut cursor = node.walk();
    let arguments = node
        .children_by_field_name("argument", &mut cursor)
        .map(strip_parentheses)
        .collect();
    Some((function, arguments))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn standard_io_and_randomization_evidence_use_the_exact_operands() {
        let input = r#"let legacy () =
  let path = Stdlib.Filename.temp_file "sample" ".txt" in
  Stdlib.open_out path
let atomic () = Stdlib.Filename.open_temp_file "sample" ".txt"
let disabled () =
  Stdlib.Hashtbl.create
    ~random:false 8
let unchanged () = Stdlib.Hashtbl.create 8
let enabled () = Stdlib.Hashtbl.create ~random:true 8
"#;
        let tree = parser_for(Language::Ocaml)
            .unwrap()
            .parse(input, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let mut hits = Vec::new();
        super::super::inspect(
            "fixture.ml",
            input,
            tree.root_node(),
            &mut hits,
            false,
            true,
        );
        let hits = hits
            .iter()
            .filter_map(|hit| {
                let id = hit.source.rule_id.as_deref()?;
                (id == TEMP_FILE_REOPEN.id || id == UNRANDOMIZED_HASHTABLE.id).then_some((
                    id,
                    hit.location.range.start_line,
                    hit.related_locations.as_ref().unwrap()[0].range.start_line,
                ))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            hits,
            [
                (TEMP_FILE_REOPEN.id, 3, 2),
                (UNRANDOMIZED_HASHTABLE.id, 6, 7)
            ]
        );
    }
}
