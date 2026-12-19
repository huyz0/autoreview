//! Shared language dispatch and parser setup for `autoreview`. Analyzers
//! can use their own language subsets when they support fewer grammars.
//!
//! TypeScript/TSX/JavaScript are three distinct tree-sitter grammars (JSX
//! syntax is handled by the JavaScript grammar itself, not a separate one —
//! same split `ast-grep`'s own `language:` values use), not one "JS-family"
//! language — a `.tsx` file parsed with the plain TypeScript grammar fails
//! on JSX syntax, and vice versa a `.ts` file parsed with the Tsx grammar
//! technically works but is the wrong grammar to advertise.

mod generated;

pub use generated::{
    has_generated_marker, is_generated_path, is_lockfile, is_lockfile_or_generated,
    is_not_hand_written, is_vendored_path, looks_minified,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    Apex,
    C,
    CSharp,
    Elixir,
    Ocaml,
    OcamlInterface,
    Solidity,
    Go,
    Java,
    Kotlin,
    Scala,
    TypeScript,
    Tsx,
    JavaScript,
    Rust,
    Python,
    Php,
    Ruby,
}

impl Language {
    pub fn from_rule_name(name: &str) -> Option<Self> {
        Some(match name {
            "C" => Self::C,
            "CSharp" => Self::CSharp,
            "Elixir" => Self::Elixir,
            "Solidity" => Self::Solidity,
            "Go" => Self::Go,
            "Java" => Self::Java,
            "Kotlin" => Self::Kotlin,
            "Scala" => Self::Scala,
            "JavaScript" => Self::JavaScript,
            "TypeScript" => Self::TypeScript,
            "Tsx" => Self::Tsx,
            "Rust" => Self::Rust,
            "Python" => Self::Python,
            "Php" => Self::Php,
            "Ruby" => Self::Ruby,
            _ => return None,
        })
    }

    /// TypeScript packs also cover TSX. An explicitly TSX rule stays scoped
    /// to that grammar.
    pub fn matches_rule_language(self, rule_language: Self) -> bool {
        self == rule_language || (self == Self::Tsx && rule_language == Self::TypeScript)
    }
}

/// Extension-based language dispatch — the same convention already used
/// (independently, three times) across the codebase.
pub fn language_for_path(path: &std::path::Path) -> Option<Language> {
    match path.extension().and_then(|e| e.to_str())? {
        "cls" | "trigger" => Some(Language::Apex),
        "c" => Some(Language::C),
        "cs" => Some(Language::CSharp),
        "ex" | "exs" => Some(Language::Elixir),
        "ml" => Some(Language::Ocaml),
        "mli" => Some(Language::OcamlInterface),
        "sol" => Some(Language::Solidity),
        "go" => Some(Language::Go),
        "java" => Some(Language::Java),
        "kt" | "kts" => Some(Language::Kotlin),
        "scala" | "sbt" => Some(Language::Scala),
        "ts" | "mts" | "cts" => Some(Language::TypeScript),
        "tsx" => Some(Language::Tsx),
        "js" | "jsx" | "mjs" | "cjs" => Some(Language::JavaScript),
        "rs" => Some(Language::Rust),
        "py" | "pyi" => Some(Language::Python),
        "php" => Some(Language::Php),
        "rb" | "rake" | "gemspec" => Some(Language::Ruby),
        _ => None,
    }
}

/// Classifies every path into a `Language` (dropping any that don't match
/// a known extension) and collects the distinct set present — the "which
/// languages does this diff touch" question every rule-group apply
/// condition is ultimately answering, computed once and shared rather
/// than re-derived per analyzer.
pub fn languages_present<'a>(
    paths: impl IntoIterator<Item = &'a str>,
) -> std::collections::HashSet<Language> {
    paths
        .into_iter()
        .filter_map(|p| language_for_path(std::path::Path::new(p)))
        .collect()
}

fn ts_language(language: Language) -> tree_sitter::Language {
    match language {
        // Kotlin uses `tree-sitter-kotlin-ng` (the actively-maintained
        // `tree-sitter-grammars` org fork), not the stale `tree-sitter-kotlin`
        // crate this project originally evaluated and rejected for pinning
        // an incompatible `tree-sitter` core version.
        Language::Apex => tree_sitter_sfapex::apex::LANGUAGE.into(),
        Language::Go => tree_sitter_go::LANGUAGE.into(),
        Language::C => tree_sitter_c::LANGUAGE.into(),
        Language::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        Language::Elixir => tree_sitter_elixir::LANGUAGE.into(),
        Language::Ocaml => tree_sitter_ocaml::LANGUAGE_OCAML.into(),
        Language::OcamlInterface => tree_sitter_ocaml::LANGUAGE_OCAML_INTERFACE.into(),
        Language::Solidity => tree_sitter_solidity::LANGUAGE.into(),
        Language::Java => tree_sitter_java::LANGUAGE.into(),
        Language::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
        Language::Scala => tree_sitter_scala::LANGUAGE.into(),
        Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Language::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Language::Rust => tree_sitter_rust::LANGUAGE.into(),
        Language::Python => tree_sitter_python::LANGUAGE.into(),
        Language::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        Language::Ruby => tree_sitter_ruby::LANGUAGE.into(),
    }
}

/// A ready-to-use `tree_sitter::Parser` for `language`, or `None` if the
/// grammar fails to load (shouldn't happen in practice — kept fallible to
/// match `Parser::set_language`'s own signature rather than panicking).
pub fn parser_for(language: Language) -> Option<tree_sitter::Parser> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_language(language)).ok()?;
    Some(parser)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_by_extension() {
        assert_eq!(
            language_for_path(std::path::Path::new("main.go")),
            Some(Language::Go)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("Foo.java")),
            Some(Language::Java)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.kt")),
            Some(Language::Kotlin)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.kts")),
            Some(Language::Kotlin)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.ts")),
            Some(Language::TypeScript)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.mts")),
            Some(Language::TypeScript)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.cts")),
            Some(Language::TypeScript)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.tsx")),
            Some(Language::Tsx)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.js")),
            Some(Language::JavaScript)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.jsx")),
            Some(Language::JavaScript)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.mjs")),
            Some(Language::JavaScript)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.cjs")),
            Some(Language::JavaScript)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("main.rs")),
            Some(Language::Rust)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.py")),
            Some(Language::Python)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("foo.pyi")),
            Some(Language::Python)
        );
        assert_eq!(Language::from_rule_name("Python"), Some(Language::Python));
        assert_eq!(Language::from_rule_name("Ruby"), Some(Language::Ruby));
        assert_eq!(
            language_for_path(std::path::Path::new("app/controllers/users_controller.rb")),
            Some(Language::Ruby)
        );
        assert_eq!(
            language_for_path(std::path::Path::new("app/views/users/index.html.erb")),
            None
        );
    }

    #[test]
    fn languages_present_collects_the_distinct_set_and_drops_unknown_extensions() {
        let present = languages_present(["main.go", "helper.go", "App.java", "README.md"]);
        assert_eq!(
            present,
            [Language::Go, Language::Java].into_iter().collect()
        );
    }

    #[test]
    fn languages_present_is_empty_for_no_matching_files() {
        assert!(languages_present(["README.md", "config.yaml"]).is_empty());
    }

    #[test]
    fn parser_for_each_language_parses_a_trivial_snippet() {
        for (lang, src) in [
            (Language::Go, "package main\n"),
            (Language::Java, "class Foo {}\n"),
            (Language::Kotlin, "class Foo\n"),
            (Language::Scala, "object Example { val label = \"bob\" }"),
            (Language::Scala, "Compile / scalacOptions += \"-Ydebug\""),
            (Language::Apex, "public class Example { public Integer count = 0; }"),
            (Language::TypeScript, "const x: number = 1;\n"),
            (Language::Tsx, "const x = <div>{1}</div>;\n"),
            (Language::JavaScript, "const x = 1;\n"),
            (Language::Rust, "fn main() { let x = 1; }\n"),
            (Language::Python, "def f():\n    return 1\n"),
            (Language::Ruby, "def example\n  1\nend\n"),
            (Language::Php, "<?php function example() { return 1; }"),
            (Language::C, "int example(void) { return 1; }"),
            (
                Language::Elixir,
                "defmodule Example do\n  def value, do: 1\nend",
            ),
            (Language::Solidity, "contract Example {}"),
            (Language::Ocaml, "let value = if true then 1 else 0"),
            (Language::OcamlInterface, "val value : int"),
            (
                Language::CSharp,
                "class Example { static int Value() => 1; }",
            ),
        ] {
            let mut parser = parser_for(lang).expect("parser should load");
            let tree = parser.parse(src, None).expect("should parse");
            assert!(
                !tree.root_node().has_error(),
                "{lang:?} produced an error tree for: {src}"
            );
        }
    }
}

/// The 1-based line span of the outermost function, method, constructor or
/// closure that contains `line`, or `None` when the line is outside any
/// function or the file does not parse. Outermost, so a gap inside a nested
/// closure covers the whole function it lives in.
pub fn enclosing_function_lines(language: Language, source: &str, line: u32) -> Option<(u32, u32)> {
    let row = usize::try_from(line.checked_sub(1)?).ok()?;
    let tree = parser_for(language)?.parse(source, None)?;
    // Breadth-first over the nodes that span `row`, so the first function
    // found is the outermost one.
    let mut level = vec![tree.root_node()];
    while !level.is_empty() {
        if let Some(function) = level.iter().find(|node| is_function_kind(node.kind())) {
            let start = u32::try_from(function.start_position().row + 1).ok()?;
            let end = u32::try_from(function.end_position().row + 1).ok()?;
            return Some((start, end));
        }
        let mut next = Vec::new();
        for node in level {
            let mut cursor = node.walk();
            next.extend(
                node.children(&mut cursor)
                    .filter(|child| child.start_position().row <= row && row <= child.end_position().row),
            );
        }
        level = next;
    }
    None
}

fn is_function_kind(kind: &str) -> bool {
    ["function", "method", "constructor", "lambda", "closure"]
        .iter()
        .any(|word| kind.contains(word))
        && !["call", "type", "signature", "parameter", "modifier", "identifier", "name", "elem", "spec"]
            .iter()
            .any(|word| kind.contains(word))
}

#[cfg(test)]
mod enclosing_function_tests {
    use super::*;

    #[test]
    fn finds_the_outermost_function_around_a_line() {
        let source = "use std::fs;\n\nfn outer() {\n    let f = || {\n        fs::remove_file(\"a\");\n    };\n    f();\n}\n\nstruct S;\nimpl S {\n    fn method(&self) {\n        work();\n    }\n}\n";
        assert_eq!(enclosing_function_lines(Language::Rust, source, 5), Some((3, 8)));
        assert_eq!(enclosing_function_lines(Language::Rust, source, 13), Some((12, 14)));
        assert_eq!(enclosing_function_lines(Language::Rust, source, 1), None);
        assert_eq!(enclosing_function_lines(Language::Rust, source, 10), None);
    }

    #[test]
    fn works_for_other_grammars() {
        let java = "class A {\n  void run() {\n    go();\n  }\n}\n";
        assert_eq!(enclosing_function_lines(Language::Java, java, 3), Some((2, 4)));
        let python = "def run():\n    go()\n\nx = 1\n";
        assert_eq!(enclosing_function_lines(Language::Python, python, 2), Some((1, 2)));
        let js = "export const run = async () => {\n  await go();\n};\n";
        assert_eq!(enclosing_function_lines(Language::JavaScript, js, 2), Some((1, 3)));
        let one_line = "import { a } from './a';\nexport function run() { a(); }\n";
        assert_eq!(enclosing_function_lines(Language::JavaScript, one_line, 2), Some((2, 2)));
    }
}
