use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::Rule;
use super::{bindings, descendants, jdk, Hierarchy, Java};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-structural-mutation-of-arrays-as-list",
    category: "correctness",
    subcategories: &["collections.mutation"],
    title: "Structural mutation of an Arrays.asList view",
    message: "Arrays.asList returns a fixed-size view. Adding or removing elements can throw UnsupportedOperationException. Copy it into an ArrayList when the list must change size.",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Arrays.html#asList(T...)",
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| node.kind() == "method_invocation")
        .filter(|call| {
            matches!(
                java.field(*call, "name"),
                Some(
                    "add"
                        | "addFirst"
                        | "addLast"
                        | "addAll"
                        | "remove"
                        | "removeFirst"
                        | "removeLast"
                        | "removeIf"
                        | "removeAll"
                        | "retainAll"
                        | "clear"
                )
            )
        })
        .filter_map(|call| {
            let receiver = call.child_by_field_name("object")?;
            let origin = origin(java, types, receiver)?;
            let related = (origin != receiver).then(|| java.location(origin));
            Some(RULE.finding(java.location(call), related.into_iter().collect()))
        })
        .collect()
}

fn origin<'a>(java: &Java<'a>, types: &Hierarchy, receiver: Node<'a>) -> Option<Node<'a>> {
    let value = if receiver.kind() == "identifier" {
        let name = java.text(receiver);
        let (binding, _) = bindings::visible_value(java, receiver, name)?;
        let declaration = binding
            .parent()
            .filter(|node| node.kind() == "local_variable_declaration")?;
        let scope = declaration.parent()?;
        // A write after this call can also change its receiver on the next loop iteration.
        if descendants(scope).any(|node| {
            node.kind() == "assignment_expression" && java.field(node, "left") == Some(name)
        }) {
            return None;
        }
        binding.child_by_field_name("value")?
    } else {
        receiver
    };
    if value.kind() != "method_invocation" || java.field(value, "name") != Some("asList") {
        return None;
    }
    let qualifier = value.child_by_field_name("object")?;
    jdk::standard_receiver_with_imports(java, types, qualifier, "java.util.Arrays", true)
        .then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_a_local_fixed_size_view_through_nested_branches() {
        let source = r#"import java.util.*;
import java.io.*;
class Example {
    void fixed(String[] input) {
        var values = Arrays.asList(input);
        for (String value : values) {
            if (value.isEmpty()) { values.remove(value); }
        }
        values.set(0, "ok");
    }
    void resized(String[] input) {
        var values = Arrays.asList(input);
        values = new java.util.ArrayList<>(values);
        values.add("ok");
    }
    void shadowed(String[] input, Other Arrays) {
        Arrays.asList(input).add("ok");
    }
    void direct(String[] input) {
        java.util.Arrays.asList(input).clear();
    }
}
"#;
        let tree = autoreview_langsupport::parser_for(autoreview_langsupport::Language::Java)
            .unwrap()
            .parse(source, None)
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("Example.java"), source).unwrap();
        let findings = findings(
            &Java::new("Example.java", source, &tree),
            &Hierarchy::load(root.path()),
        );
        let lines: Vec<_> = findings
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(lines, [7, 20], "{findings:#?}");
        assert_eq!(
            findings[0].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            5
        );
    }
}
