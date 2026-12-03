use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::{Node, Parser};

mod declarations;
mod profile;

use profile::{profile, Profile};

use super::{append_function_findings, ComplexityThresholds, FunctionMetrics, MakeFinding};
use crate::analyzers::rust_review::syntax::descendants;

#[derive(Clone, Copy)]
pub(super) enum SyntaxLanguage {
    Source(Language),
    Bash,
}

impl SyntaxLanguage {
    fn parser(self) -> Option<Parser> {
        match self {
            Self::Source(language) => parser_for(language),
            Self::Bash => {
                let mut parser = Parser::new();
                parser
                    .set_language(&tree_sitter_bash::LANGUAGE.into())
                    .ok()?;
                Some(parser)
            }
        }
    }
}

struct Function<'tree> {
    body: Node<'tree>,
    parameters: usize,
}

pub(super) fn findings(
    language: SyntaxLanguage,
    path: &str,
    source: &str,
    limits: &ComplexityThresholds,
    make_finding: &MakeFinding<'_>,
) -> Vec<AgentFinding> {
    if matches!(language, SyntaxLanguage::Bash) && super::super::bash::other_interpreter(source) {
        return Vec::new();
    }
    let Some(tree) = language
        .parser()
        .and_then(|mut parser| parser.parse(source, None))
    else {
        return Vec::new();
    };
    let grammar = profile(language);
    let mut findings = Vec::new();
    for node in descendants(tree.root_node()).filter(|node| !node.has_error()) {
        if let Some(function) = function(language, &grammar, node, source) {
            append_function_findings(
                &mut findings,
                path,
                measure(language, &grammar, node, function, source),
                limits,
                make_finding,
            );
        }
        findings.extend(declarations::dispatch_finding(
            node,
            path,
            source,
            limits,
            make_finding,
        ));
        if grammar.owners.contains(&node.kind()) {
            findings.extend(declarations::owner_finding(
                language,
                node,
                path,
                limits,
                make_finding,
            ));
        }
    }
    findings
}

fn function<'tree>(
    language: SyntaxLanguage,
    grammar: &Profile,
    node: Node<'tree>,
    source: &str,
) -> Option<Function<'tree>> {
    match language {
        SyntaxLanguage::Source(Language::Elixir) => return elixir_function(node, source),
        _ if !grammar.functions.contains(&node.kind()) => return None,
        _ => {}
    }
    let mut body = node.child_by_field_name("body")?;
    let mut parameters = match language {
        SyntaxLanguage::Source(Language::C) => c_parameters(node, source),
        SyntaxLanguage::Source(Language::Ocaml | Language::Solidity) => parameter_nodes(node),
        _ => node
            .child_by_field_name("parameters")
            .map_or(0, count_parameters),
    };
    if matches!(language, SyntaxLanguage::Source(Language::Ocaml))
        && node.kind() == "let_binding"
        && parameters == 0
    {
        if !grammar.closures.contains(&body.kind()) {
            return None;
        }
        if let Some(expression) = body.child_by_field_name("body") {
            parameters = parameter_nodes(body);
            body = expression;
        }
    }
    Some(Function { body, parameters })
}

fn count_parameters(node: Node<'_>) -> usize {
    node.named_children(&mut node.walk())
        .filter(|child| {
            !child.is_extra()
                && !matches!(
                    child.kind(),
                    "positional_separator" | "keyword_separator" | "attribute_list"
                )
        })
        .count()
}

fn parameter_nodes(node: Node<'_>) -> usize {
    node.named_children(&mut node.walk())
        .filter(|child| child.kind() == "parameter")
        .count()
}

fn c_parameters(node: Node<'_>, source: &str) -> usize {
    let Some(declarator) = node.child_by_field_name("declarator") else {
        return 0;
    };
    let Some(parameters) = std::iter::successors(Some(declarator), |part| {
        part.child_by_field_name("declarator")
    })
    .filter(|part| part.kind() == "function_declarator")
    .last()
    .and_then(|part| part.child_by_field_name("parameters")) else {
        return 0;
    };
    let is_void = |child: Node<'_>| {
        child.child_by_field_name("declarator").is_none()
            && child
                .child_by_field_name("type")
                .is_some_and(|part| &source[part.byte_range()] == "void")
    };
    parameters
        .named_children(&mut parameters.walk())
        .filter(|part| !part.is_extra() && !is_void(*part))
        .count()
}

fn elixir_function<'tree>(node: Node<'tree>, source: &str) -> Option<Function<'tree>> {
    if !elixir_declaration(node, source) {
        return None;
    }
    let mut signature = direct_child(node, "arguments")?.named_child(0)?;
    if signature.kind() == "binary_operator"
        && signature
            .child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "when")
    {
        signature = signature.child_by_field_name("left")?;
    }
    let parameters = direct_child(signature, "arguments").map_or(0, count_parameters);
    let body = direct_child(node, "do_block").or_else(|| {
        let arguments = direct_child(node, "arguments")?;
        direct_child(arguments, "keywords")?
            .named_children(&mut arguments.walk())
            .find_map(|pair| {
                let key = pair.child_by_field_name("key")?;
                source[key.byte_range()]
                    .trim()
                    .eq("do:")
                    .then(|| pair.child_by_field_name("value"))
                    .flatten()
            })
    })?;
    Some(Function { body, parameters })
}

fn elixir_declaration(node: Node<'_>, source: &str) -> bool {
    matches!(
        elixir_call(node, source),
        Some("def" | "defp" | "defmacro" | "defmacrop")
    )
}

fn elixir_call<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "call" {
        return None;
    }
    let target = node.child_by_field_name("target")?;
    (target.kind() == "identifier").then(|| &source[target.byte_range()])
}

fn direct_child<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    let found = node
        .named_children(&mut cursor)
        .find(|part| part.kind() == kind);
    found
}

fn measure(
    language: SyntaxLanguage,
    grammar: &Profile,
    node: Node<'_>,
    function: Function<'_>,
    source: &str,
) -> FunctionMetrics {
    let mut metrics = FunctionMetrics {
        start_line: line(node),
        end_line: end_line(node),
        line_count: (end_line(function.body) - line(function.body) + 1) as usize,
        param_count: function.parameters,
        max_nesting: 0,
        branch_count: 0,
        return_count: 0,
        cognitive_score: 0,
    };
    let mut pending = vec![(function.body, 0)];
    while let Some((part, depth)) = pending.pop() {
        if part != function.body && is_boundary(language, grammar, part, source) {
            continue;
        }
        let (nest, branches) = decisions(language, grammar, part, source);
        metrics.branch_count += branches;
        if nest {
            metrics.cognitive_score += depth + 1;
            metrics.max_nesting = metrics.max_nesting.max(depth + 1);
        }
        metrics.return_count += usize::from(grammar.returns.contains(&part.kind()));
        let alternative = part.child_by_field_name("alternative");
        pending.extend(part.named_children(&mut part.walk()).map(|child| {
            let same_level = is_else_if(child.kind())
                || alternative == Some(child)
                    && grammar.controls.contains(&child.kind())
                    && child.kind() == part.kind();
            (child, depth + usize::from(nest && !same_level))
        }));
    }
    metrics
}

fn is_boundary(language: SyntaxLanguage, grammar: &Profile, node: Node<'_>, source: &str) -> bool {
    let kind = node.kind();
    if matches!(language, SyntaxLanguage::Source(Language::Ocaml)) && kind == "let_binding" {
        // Value bindings participate in their containing function's flow.
        return function(language, grammar, node, source).is_some();
    }
    grammar.functions.contains(&kind)
        || grammar.closures.contains(&kind)
        || grammar.owners.contains(&kind)
        || matches!(language, SyntaxLanguage::Source(Language::Elixir))
            && elixir_declaration(node, source)
}

fn is_else_if(kind: &str) -> bool {
    matches!(kind, "elif_clause" | "elsif" | "else_if_clause")
}

fn decisions(
    language: SyntaxLanguage,
    grammar: &Profile,
    node: Node<'_>,
    source: &str,
) -> (bool, usize) {
    let kind = node.kind();
    if is_else_if(kind) {
        return (true, 1);
    }
    if grammar.alternatives.contains(&kind) {
        let default = node
            .child(0)
            .is_some_and(|keyword| keyword.kind() == "default");
        return (false, usize::from(!default));
    }
    if grammar.controls.contains(&kind) {
        let dispatch = matches!(
            kind,
            "switch_statement"
                | "switch_expression"
                | "match_statement"
                | "match_expression"
                | "case_statement"
                | "case"
                | "case_match"
        );
        // In C case_statement is an arm, handled by the alternatives above.
        return (true, usize::from(!dispatch));
    }
    if matches!(language, SyntaxLanguage::Source(Language::Elixir)) {
        return match elixir_call(node, source) {
            Some("if" | "unless" | "for" | "with") => (true, 1),
            Some("case" | "cond" | "receive" | "try") => (true, 0),
            _ if kind == "stab_clause" => (false, 1),
            _ => (false, usize::from(short_circuit(node))),
        };
    }
    (false, usize::from(short_circuit(node)))
}

fn short_circuit(node: Node<'_>) -> bool {
    node.child_by_field_name("operator")
        .is_some_and(|op| matches!(op.kind(), "&&" | "||" | "and" | "or"))
}

fn line(node: Node<'_>) -> u32 {
    node.start_position().row as u32 + 1
}

fn end_line(node: Node<'_>) -> u32 {
    node.end_position().row as u32 + 1
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use super::*;
    use crate::analyzers::complexity::{
        detect_complexity_in_file_with_thresholds, language_for_file,
    };

    fn analyze(path: &str, source: &str, thresholds: &ComplexityThresholds) -> Vec<AgentFinding> {
        detect_complexity_in_file_with_thresholds(
            path,
            source,
            language_for_file(path).unwrap(),
            thresholds,
            &HashMap::new(),
        )
    }

    #[test]
    fn counts_parameters_nesting_and_branches_in_each_new_grammar() {
        let limits = ComplexityThresholds {
            long_parameter_list: 1,
            deep_nesting: 1,
            cyclomatic_complexity: 2,
            ..ComplexityThresholds::default()
        };
        let cases = [
            ("probe.py", "def f(a, b):\n    if a:\n        if b:\n            return 1\n    return 0\n"),
            ("probe.rb", "def f(a, b)\n  if a\n    if b\n      return 1\n    end\n  end\n  0\nend\n"),
            ("probe.php", "<?php\nfunction f($a, $b) { if ($a) { if ($b) { return 1; } } return 0; }\n"),
            ("probe.cs", "class Sample { int F(bool a, bool b) { if (a) { if (b) { return 1; } } return 0; } }\n"),
            ("probe.c", "int f(int a, int b) { if (a) { if (b) { return 1; } } return 0; }\n"),
            ("probe.sol", "contract Probe { function f(bool a, bool b) external pure returns (uint) { if (a) { if (b) { return 1; } } return 0; } }\n"),
            ("probe.ml", "let f a b = if a then (if b then 1 else 0) else 0\n"),
            ("probe.ex", "defmodule Probe do\n  def f(a, b) do\n    if a do\n      if b, do: 1, else: 0\n    end\n  end\nend\n"),
            ("probe.sh", "#!/bin/sh\nf() { if test \"$1\"; then if test \"$2\"; then echo ok; fi; fi; }\n"),
        ];
        for (path, source) in cases {
            let findings = analyze(path, source, &limits);
            let ids: BTreeSet<_> = findings
                .iter()
                .filter_map(|f| f.source.rule_id.as_deref())
                .collect();
            let mut expected = BTreeSet::from(["deep-nesting", "cyclomatic-complexity"]);
            if !path.ends_with(".sh") {
                expected.insert("long-parameter-list");
            }
            assert_eq!(ids, expected, "{path}: {findings:#?}");
        }
    }

    #[test]
    fn keeps_nested_callable_control_flow_separate() {
        let findings = analyze(
            "probe.py",
            "def outer(a, /, *, b):\n    def inner(a, b):\n        if a:\n            if b:\n                return 1\n    return inner(a, b)\n",
            &ComplexityThresholds {
                long_parameter_list: 2,
                deep_nesting: 1,
                cyclomatic_complexity: 2,
                ..ComplexityThresholds::default()
            },
        );
        assert_eq!(findings.len(), 2, "{findings:#?}");
        assert!(findings
            .iter()
            .all(|finding| finding.location.range.start_line == 2));
    }

    #[test]
    fn counts_the_body_of_an_elif_as_nested_without_penalizing_the_chain() {
        let limits = ComplexityThresholds {
            deep_nesting: 1,
            ..ComplexityThresholds::default()
        };
        let flat = "def f(a, b):\n    if a:\n        return 1\n    elif b:\n        return 2\n    return 3\n";
        assert!(analyze("probe.py", flat, &limits).is_empty());
        let nested = flat.replace(
            "        return 2",
            "        if a > 1:\n            return 2",
        );
        let findings = analyze("probe.py", &nested, &limits);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert_eq!(findings[0].source.rule_id.as_deref(), Some("deep-nesting"));
    }

    #[test]
    fn counts_only_direct_owner_methods() {
        let limits = ComplexityThresholds {
            god_class: 1,
            ..ComplexityThresholds::default()
        };
        for (path, source) in [
            ("probe.py", "class Probe:\n    @staticmethod\n    def first(): pass\n    def second(self): pass\n    class Nested:\n        def work(self): pass\n"),
            ("probe.rb", "class Probe\n  def first; end\n  def self.second; end\n  class Nested\n    def work; end\n  end\nend\n"),
            ("probe.php", "<?php class Probe { function first() {} function second() {} }"),
            ("probe.cs", "class Probe { void First() {} void Second() {} class Nested { void Work() {} } }"),
            ("probe.sol", "contract Probe { function first() external {} function second() external {} }"),
            ("probe.ml", "class probe = object method first = 1 method second = 2 end\n"),
        ] {
            let findings = analyze(path, source, &limits);
            assert_eq!(findings.len(), 1, "{path}: {findings:#?}");
            assert_eq!(findings[0].source.rule_id.as_deref(), Some("god-class"), "{path}");
            assert!(findings[0].title.contains("2 methods"), "{path}: {findings:#?}");
        }
    }

    #[test]
    fn counts_dispatch_arms_in_each_supported_grammar() {
        let limits = ComplexityThresholds {
            large_switch: 1,
            ..ComplexityThresholds::default()
        };
        for (path, source) in [
            ("probe.py", "def f(x):\n    match x:\n        case 0: return 1\n        case _: return 2\n"),
            ("probe.rb", "def f(x)\n  case x\n  when 0 then 1\n  else 2\n  end\nend\n"),
            ("probe.php", "<?php function f($x) { return match ($x) { 0 => 1, default => 2 }; }"),
            ("probe.cs", "class P { int F(int x) => x switch { 0 => 1, _ => 2 }; }"),
            ("probe.c", "int f(int x) { switch (x) { case 0: return 1; default: return 2; } }"),
            ("probe.ml", "let f x = match x with 0 -> 1 | _ -> 2\n"),
            ("probe.ex", "defmodule P do\n  def f(x) do\n    case x do\n      0 -> 1\n      _ -> 2\n    end\n  end\nend\n"),
            ("probe.sh", "#!/bin/sh\nf() { case \"$1\" in 0) echo one ;; *) echo two ;; esac; }\n"),
        ] {
            let findings = analyze(path, source, &limits);
            assert_eq!(findings.len(), 1, "{path}: {findings:#?}");
            assert_eq!(findings[0].source.rule_id.as_deref(), Some("large-switch"), "{path}");
            assert!(findings[0].title.contains("2 branches"), "{path}: {findings:#?}");
        }
    }

    #[test]
    fn ignores_shell_named_files_that_select_another_interpreter() {
        let findings = analyze(
            "probe.sh",
            "#!/usr/bin/env python\nf() { if true; then if true; then echo ok; fi; fi; }\n",
            &ComplexityThresholds {
                deep_nesting: 1,
                ..ComplexityThresholds::default()
            },
        );
        assert!(findings.is_empty());
    }
}
