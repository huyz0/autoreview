//! Post-patch syntax validation via a real tree-sitter reparse — the piece
//! of the plan's "Patch-suggestion sanity check" section explicitly deferred
//! at M2 time ("Full tree-sitter re-parse validation... is deferred —
//! `git apply --check` already rejects the failure mode that actually
//! matters"). `git apply --check` proves a patch applies cleanly against
//! the *current* tree; it says nothing about whether the *result* is still
//! syntactically valid Go/Java — an LLM-suggested patch can apply cleanly
//! and still produce broken code (a missing brace, an unterminated string).
//! This module answers exactly that second question, narrowly.
//!
//! Language coverage follows `autoreview_langsupport`.

use std::path::Path;

use autoreview_langsupport::{language_for_path, parser_for};

/// Parses `content` as the language implied by `path`'s extension and
/// reports whether the resulting tree is error-free. Returns `None` (not a
/// verdict) when the language isn't supported or the parser itself fails to
/// load — callers should treat `None` as "skip this check", never as
/// "failed".
pub fn parses_cleanly(path: &Path, content: &str) -> Option<bool> {
    let mut parser = parser_for(language_for_path(path)?)?;
    let tree = parser.parse(content, None)?;
    Some(!tree.root_node().has_error())
}

/// Whether an edit from `before` (`None` for a new file) to `after` broke the
/// syntax. The parser doesn't know all that compilers accept, so in a file
/// that it rejected before, only a new error counts. An old one is known by
/// the text of the line it starts on: an edit of that very line must leave it
/// without one.
pub fn breaks_syntax(path: &Path, before: Option<&str>, after: &str) -> bool {
    if parses_cleanly(path, after) != Some(false) {
        return false;
    }
    let Some(before) = before.filter(|before| parses_cleanly(path, before) == Some(false)) else {
        return true;
    };
    let mut known = error_lines(path, before).unwrap_or_default();
    error_lines(path, after).unwrap_or_default().into_iter().any(|line| match known.iter().position(|old| *old == line) {
        Some(at) => {
            known.swap_remove(at);
            false
        }
        None => true,
    })
}

/// The line that each syntax error starts on, once per error. The parser
/// doesn't show a missing token that it keeps for itself, such as the end of a
/// Python line. Then the smallest part around it counts.
fn error_lines<'a>(path: &Path, content: &'a str) -> Option<Vec<&'a str>> {
    let tree = parser_for(language_for_path(path)?)?.parse(content, None)?;
    let lines: Vec<&str> = content.split('\n').map(str::trim).collect();
    let (mut found, mut open) = (Vec::new(), vec![tree.root_node()]);
    while let Some(node) = open.pop() {
        let inside: Vec<_> = node.children(&mut node.walk()).filter(|child| child.has_error()).collect();
        if node.is_error() || node.is_missing() || (node.has_error() && inside.is_empty()) {
            found.push(lines.get(node.start_position().row).copied().unwrap_or_default());
        }
        open.extend(inside);
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn valid_go_parses_cleanly() {
        let content = "package main\n\nfunc main() {\n\tprintln(\"hi\")\n}\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("main.go"), content),
            Some(true)
        );
    }

    #[test]
    fn go_with_a_missing_brace_fails_to_parse_cleanly() {
        let content = "package main\n\nfunc main() {\n\tprintln(\"hi\")\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("main.go"), content),
            Some(false)
        );
    }

    #[test]
    fn an_edit_breaks_syntax_only_with_a_new_error() {
        let (fine, broken) = ("package main\n", "package main\nfunc {\n");
        // Valid in Go 1.26, which the parser doesn't know.
        let odd = "package main\n\nvar m = new(map[string]int{\"a\": 1})\n\nfunc f() int { return 1 }\n";
        assert_eq!(parses_cleanly(Path::new("a.go"), odd), Some(false), "take another example");
        let edit = |old: &str, new: &str| odd.replace(old, new);
        for (path, before, after, expected) in [
            ("a.go", Some(fine), broken, true),
            ("a.go", None, broken, true),
            ("a.go", Some(broken), broken, false),
            ("a.go", Some(broken), fine, false),
            ("a.go", Some(fine), fine, false),
            ("a.go", Some(odd), &edit("return 1", "return 2"), false),
            ("a.go", Some(odd), &edit("package main\n", "package main\n\n// Moved down.\n"), false),
            ("a.go", Some(odd), &edit("var m", "\tvar m"), false),
            ("a.go", Some(odd), &edit("return 1", "return ((1"), true),
            ("a.go", Some(odd), &edit("1 }", "1"), true),
            // Errors that the parser only shows on the part around them.
            ("a.py", Some("def f(x):\n    return x\n"), "def f(x):\n    x += 1 return x\n", true),
            ("a.go", Some(fine), "package main\n\nvar (\n\ta int b int\n)\n", true),
            ("a.go", Some(odd), &edit("return 1 }\n", "return 1 }\n\nvar (\n\ta int b int\n)\n"), true),
            // Twice the same error is one more.
            ("a.go", Some(odd), &edit("var m = new(map[string]int{\"a\": 1})\n", "var m = new(map[string]int{\"a\": 1})\nvar m = new(map[string]int{\"a\": 1})\n"), true),
            // The bug is the syntax error, and it is still there.
            ("a.py", Some("def f():\n    return (1\n"), "def f():\n    return ((1\n", true),
            ("a.js", Some("function f() {\n  return (1;\n}\n"), "function f() {\n  return ((1;\n}\n", true),
            ("a.py", Some("def f():\n    return (1\n"), "def f():\n    return (1)\n", false),
            ("a.txt", Some(fine), broken, false),
        ] {
            assert_eq!(breaks_syntax(Path::new(path), before, after), expected, "{path} {before:?} {after:?}");
        }
    }

    #[test]
    fn valid_java_parses_cleanly() {
        let content = "class Main {\n    static void main(String[] args) {\n        System.out.println(\"hi\");\n    }\n}\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("Main.java"), content),
            Some(true)
        );
    }

    #[test]
    fn java_with_an_unterminated_string_fails_to_parse_cleanly() {
        let content = "class Main {\n    static void main(String[] args) {\n        System.out.println(\"hi);\n    }\n}\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("Main.java"), content),
            Some(false)
        );
    }

    #[test]
    fn valid_kotlin_parses_cleanly() {
        let content = "fun main() {\n    println(\"hi\")\n}\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("Main.kt"), content),
            Some(true)
        );
    }

    #[test]
    fn kotlin_with_a_missing_brace_fails_to_parse_cleanly() {
        let content = "fun main() {\n    println(\"hi\")\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("Main.kt"), content),
            Some(false)
        );
    }

    #[test]
    fn valid_typescript_parses_cleanly() {
        let content = "function main(): void {\n    console.log(\"hi\");\n}\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("main.ts"), content),
            Some(true)
        );
    }

    #[test]
    fn typescript_with_a_missing_brace_fails_to_parse_cleanly() {
        let content = "function main(): void {\n    console.log(\"hi\");\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("main.ts"), content),
            Some(false)
        );
    }

    #[test]
    fn valid_tsx_parses_cleanly() {
        let content = "function App() {\n    return <div>hi</div>;\n}\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("App.tsx"), content),
            Some(true)
        );
    }

    #[test]
    fn valid_javascript_parses_cleanly() {
        let content = "function main() {\n    console.log(\"hi\");\n}\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("main.js"), content),
            Some(true)
        );
    }

    #[test]
    fn javascript_with_a_missing_brace_fails_to_parse_cleanly() {
        let content = "function main() {\n    console.log(\"hi\");\n";
        assert_eq!(
            parses_cleanly(&PathBuf::from("main.js"), content),
            Some(false)
        );
    }

    #[test]
    fn unsupported_language_returns_none_not_a_verdict() {
        assert_eq!(
            parses_cleanly(&PathBuf::from("README.md"), "# broken (("),
            None
        );
    }

    #[test]
    fn parses_rust_and_rejects_an_unclosed_function() {
        let path = Path::new("main.rs");
        assert_eq!(
            parses_cleanly(path, "fn main() { println!(\"hello\"); }"),
            Some(true)
        );
        assert_eq!(
            parses_cleanly(path, "fn main() { println!(\"hello\");"),
            Some(false)
        );
    }

    #[test]
    fn a_file_with_no_extension_returns_none() {
        assert_eq!(
            parses_cleanly(&PathBuf::from("Makefile"), "all:\n\techo hi\n"),
            None
        );
    }
}
