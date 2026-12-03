use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{bindings, children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-pattern-from-string-parameter",
    category: "security",
    subcategories: &["availability"],
    title: "Java compiles a regular expression from a method parameter",
    message: "Validate or constrain regular expressions before compiling them, and quote literal input with Pattern.quote.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/util/regex/Pattern.html",
};

const PATTERN: &str = "java.util.regex.Pattern";

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if !java.source.contains("Pattern") {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|call| call.kind() == "method_invocation" && !call.has_error())
        .filter_map(|call| inspect(java, types, call))
        .collect()
}

fn inspect(java: &Java<'_>, types: &Hierarchy, call: Node<'_>) -> Option<AgentFinding> {
    let method = java.field(call, "name")?;
    if !matches!(method, "compile" | "matches") {
        return None;
    }
    let receiver = call.child_by_field_name("object")?;
    if !jdk::standard_receiver(java, types, receiver, PATTERN) {
        return None;
    }
    let args = children(call.child_by_field_name("arguments")?)
        .filter(|argument| !matches!(argument.kind(), "line_comment" | "block_comment"));
    let args = args.collect::<Vec<_>>();
    let (pattern, safe_literal_mode) = match (method, args.as_slice()) {
        ("compile", [pattern]) => (*pattern, false),
        ("compile", [pattern, flag]) => (*pattern, literal_flag(java, types, *flag, 12)),
        ("matches", [pattern, _input]) => (*pattern, false),
        _ => return None,
    };
    if safe_literal_mode {
        return None;
    }
    if pattern.kind() != "identifier" {
        return None;
    }
    let name = java.text(pattern);
    let (binding, ty) = bindings::visible_declaration(java, pattern, name)?;
    if binding.parent()?.kind() != "formal_parameter"
        || !matches!(java.text(ty), "String" | "java.lang.String")
        || assigned_before(java, binding, call, name)
    {
        return None;
    }
    let mut anchor = java.location(call);
    anchor.snippet = if method == "compile" {
        "Pattern.compile(methodParameter)".into()
    } else {
        "Pattern.matches(methodParameter, …)".into()
    };
    Some(RULE.finding(anchor, Vec::new()))
}

fn literal_flag(java: &Java<'_>, types: &Hierarchy, flag: Node<'_>, limit: u8) -> bool {
    if limit == 0 {
        return false;
    }
    match flag.kind() {
        "field_access" => {
            java.field(flag, "field") == Some("LITERAL")
                && flag
                    .child_by_field_name("object")
                    .is_some_and(|owner| jdk::standard_receiver(java, types, owner, PATTERN))
        }
        "parenthesized_expression" => children(flag)
            .find(|child| !child.is_extra())
            .is_some_and(|child| literal_flag(java, types, child, limit - 1)),
        "binary_expression" if java.field(flag, "operator") == Some("|") => ["left", "right"]
            .into_iter()
            .filter_map(|side| flag.child_by_field_name(side))
            .any(|child| literal_flag(java, types, child, limit - 1)),
        _ => false,
    }
}

fn assigned_before(java: &Java<'_>, binding: Node<'_>, call: Node<'_>, name: &str) -> bool {
    let Some(method) = std::iter::successors(call.parent(), Node::parent)
        .find(|node| node.kind() == "method_declaration")
    else {
        return true;
    };
    descendants(method).any(|node| {
        if node.start_byte() >= call.start_byte() {
            return false;
        }
        let target = match node.kind() {
            "assignment_expression" | "operator_assignment" => node.child_by_field_name("left"),
            "update_expression" => node.child_by_field_name("argument"),
            _ => None,
        };
        let Some(target) =
            target.filter(|target| target.kind() == "identifier" && java.text(*target) == name)
        else {
            return false;
        };
        bindings::visible_declaration(java, target, name)
            .is_some_and(|(assigned, _)| assigned == binding)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn reports_pattern_parameter_calls_and_preserves_literal_controls() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"import java.util.regex.Pattern;
class Cases {
    void run(String regex, CharSequence input) {
        Pattern.matches(regex, input);
        Pattern.compile(regex);
        Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        Pattern.compile(Pattern.quote(regex));
        Pattern.compile("[a-z]+");
        String quoted = Pattern.quote(regex);
        Pattern.compile(quoted);
        Pattern.compile(regex, Pattern.LITERAL);
        Pattern.compile(regex, (Pattern.CASE_INSENSITIVE | Pattern.LITERAL));
        Pattern.matches(regex, input, input);
        input.toString().matches("[0-9]+");
    }
    void reassigned(String regex) {
        regex = "[a-z]+";
        Pattern.compile(regex);
    }
    void quotedParameter(String regex) {
        regex = Pattern.quote(regex);
        Pattern.matches(regex, "input");
    }
}
"#;
        let path = directory.path().join("Cases.java");
        std::fs::write(&path, source).unwrap();
        let mut parser = parser_for(Language::Java).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let java = Java::new("Cases.java", source, &tree);
        let types = Hierarchy::load(directory.path());
        let hits = findings(&java, &types)
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect::<Vec<_>>();
        assert_eq!(hits, [4, 5, 6]);
    }

    #[test]
    fn ignores_lookalike_pattern_types_and_non_parameter_values() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"package example;
class Pattern {
    static Object compile(String input) { return input; }
}
class Cases {
    void run(String regex) {
        Pattern.compile(regex);
        String allowed = "[a-z]+";
        java.util.regex.Pattern.compile(allowed);
    }
}
"#;
        let path = directory.path().join("Cases.java");
        std::fs::write(&path, source).unwrap();
        let mut parser = parser_for(Language::Java).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let java = Java::new("Cases.java", source, &tree);
        let types = Hierarchy::load(directory.path());
        assert!(findings(&java, &types).is_empty());
    }
}
