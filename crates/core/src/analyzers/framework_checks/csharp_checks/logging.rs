use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, identifier, local_receiver, location, names::Names, strip_parens, text,
    Rule,
};

const NAMESPACE: &str = "Microsoft.Extensions.Logging";

pub(in crate::analyzers::framework_checks) const INTERPOLATED_MESSAGE: Rule = Rule {
    id: "csharp-logger-interpolated-message",
    category: "maintainability",
    subcategories: &["observability.logging"],
    title: "Interpolated .NET log message loses structured fields",
    message: "Use a constant message template with named placeholders and pass the values as separate arguments.",
    reference: "https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/ca2254",
};

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    syntax: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("Log") || !source.contains('$') {
        return Vec::new();
    }
    let names = Names::in_directory(NAMESPACE, workspace, Path::new(path), syntax, source);
    descendants(syntax)
        .filter(|node| node.kind() == "invocation_expression")
        .filter_map(|call| {
            let (owner, message) = log_message(call, source, &names)?;
            runtime_interpolation(message, source).then(|| {
                INTERPOLATED_MESSAGE.finding(
                    location(path, call, source),
                    vec![
                        location(path, owner, source),
                        location(path, message, source),
                    ],
                )
            })
        })
        .collect()
}

fn log_message<'tree>(
    call: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let target = call
        .child_by_field_name("function")
        .filter(|node| node.kind() == "member_access_expression")?;
    let method = identifier(target.child_by_field_name("name")?, source);
    if !matches!(
        method,
        "LogTrace" | "LogDebug" | "LogInformation" | "LogWarning" | "LogError" | "LogCritical"
    ) {
        return None;
    }
    let receiver = strip_parens(target.child_by_field_name("expression")?);
    if !names.resolves(receiver, source, &["LoggerExtensions"], true) {
        return None;
    }
    let argument_list = call.child_by_field_name("arguments")?;
    let args = || children(argument_list).filter(|node| node.kind() == "argument");
    if args().any(|arg| arg.child_by_field_name("name").is_some()) {
        return None;
    }
    let message = args().nth(1)?;
    let expression = children(message).find(|node| !node.is_extra())?;
    Some((receiver, strip_parens(expression)))
}

fn runtime_interpolation(message: Node<'_>, source: &str) -> bool {
    message.kind() == "interpolated_string_expression"
        && children(message)
            .filter(|node| node.kind() == "interpolation")
            .filter_map(|hole| {
                children(hole).find(|node| !node.is_extra() && node.kind() != "interpolation_brace")
            })
            .filter_map(|expression| local_receiver(strip_parens(expression), source))
            .any(|binding| {
                binding.kind() == "parameter"
                    || binding
                        .parent()
                        .and_then(|declaration| declaration.parent())
                        .is_some_and(|statement| {
                            !children(statement).any(|part| {
                                part.kind() == "modifier" && text(part, source) == "const"
                            })
                        })
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn checks_only_bound_static_logger_messages_with_runtime_values() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"
using Microsoft.Extensions.Logging;
class Worker {
    void Write(ILogger<Worker> output, int count) {
        const string Label = "all";
        output.LogInformation($"Read {count} items");
        output.LogInformation($"Read {Label}");
        output.LogInformation("Read {Count}", $"Count is {count}");
        LoggerExtensions.LogWarning(output, $"Read {count} items");
        LoggerExtensions.LogWarning(output, $"Read {Label}");
        LoggerExtensions.LogWarning(output, "Read {Count}", $"Count is {count}");
        output.LogError(message: $"Read {count} items");
    }
}
"#;
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let findings = inspect(directory.path(), "Program.cs", source, tree.root_node());
        assert_eq!(
            findings
                .into_iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            [9],
        );
    }
}
