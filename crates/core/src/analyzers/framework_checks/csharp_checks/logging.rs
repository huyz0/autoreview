use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    binding_initializer, binding_type, children, compact, descendants, identifier, is_trivia, local_receiver,
    location, names::Names, strip_parens, text, Rule,
};

const MICROSOFT: &str = "Microsoft.Extensions.Logging";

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
    let names =
        |namespace| Names::in_directory(namespace, workspace, Path::new(path), syntax, source);
    let microsoft = (source.contains("ILogger")
        || source.contains("LoggerExtensions")
        || source.contains("LoggerFactory"))
    .then(|| names(MICROSOFT));
    let serilog =
        (source.contains("ILogger") || source.contains("Serilog") || source.contains("Log."))
            .then(|| names("Serilog"));
    let nlog = source.contains("NLog").then(|| names("NLog"));
    let system = source.contains("Exception").then(|| names("System"));
    descendants(syntax)
        .filter(|node| node.kind() == "invocation_expression")
        .filter_map(|call| {
            let (owner, message) = log_message(
                call,
                source,
                microsoft.as_ref(),
                serilog.as_ref(),
                nlog.as_ref(),
                system.as_ref(),
            )?;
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
    microsoft: Option<&Names>,
    serilog: Option<&Names>,
    nlog: Option<&Names>,
    system: Option<&Names>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let target = call
        .child_by_field_name("function")
        .filter(|node| node.kind() == "member_access_expression")?;
    let method = identifier(target.child_by_field_name("name")?, source);
    let receiver = strip_parens(target.child_by_field_name("expression")?);
    let (owner, position, key, event_names) = match method {
        "LogTrace" | "LogDebug" | "LogInformation" | "LogWarning" | "LogError" | "LogCritical" => {
            let microsoft = microsoft?;
            if microsoft.resolves(receiver, source, &["LoggerExtensions"], true) {
                (receiver, 1, "message", Some(microsoft))
            } else {
                if microsoft.has_extension_method(method)
                    || !microsoft.resolves_spelling(
                        "LoggerExtensions",
                        &["LoggerExtensions"],
                        false,
                    )
                {
                    return None;
                }
                let receiver = local_receiver(receiver, source)?;
                let owner = microsoft_logger(receiver, source, microsoft, serilog)?;
                (owner, 0, "message", Some(microsoft))
            }
        }
        "Verbose" | "Debug" | "Information" | "Warning" | "Error" | "Fatal" => {
            if serilog.is_some_and(|names| names.resolves(receiver, source, &["Log"], true)) {
                (receiver, 0, "messageTemplate", None)
            } else {
                let ty = binding_type(local_receiver(receiver, source)?)?;
                if serilog.is_some_and(|names| names.resolves(ty, source, &["ILogger"], false))
                    && !microsoft
                        .is_some_and(|names| names.resolves(ty, source, &["ILogger"], false))
                {
                    (ty, 0, "messageTemplate", None)
                } else if matches!(method, "Debug" | "Error" | "Fatal")
                    && nlog_logger(ty, source, nlog)
                {
                    (ty, 0, "message", None)
                } else {
                    return None;
                }
            }
        }
        "Trace" | "Info" | "Warn" => {
            let ty = binding_type(local_receiver(receiver, source)?)?;
            nlog_logger(ty, source, nlog).then_some(())?;
            (ty, 0, "message", None)
        }
        _ => return None,
    };
    Some((
        owner,
        message_argument(call, source, position, key, event_names, system)?,
    ))
}

fn nlog_logger(ty: Node<'_>, source: &str, nlog: Option<&Names>) -> bool {
    matches!(
        compact(ty, source).as_str(),
        "NLog.Logger" | "global::NLog.Logger"
    ) && nlog.is_some_and(|names| names.resolves(ty, source, &["Logger"], false))
}

fn microsoft_logger<'tree>(
    binding: Node<'tree>,
    source: &str,
    microsoft: &Names,
    serilog: Option<&Names>,
) -> Option<Node<'tree>> {
    let ty = binding_type(binding)?;
    let spelling = compact(ty, source);
    if let Some((head, _)) = spelling.split_once('<') {
        let generic = if ty.kind() == "generic_name" {
            ty
        } else {
            ty.child_by_field_name("name")?
        };
        return (microsoft.resolves_spelling(head, &["ILogger"], false)
            && single_generic_argument(generic))
        .then_some(ty);
    }
    if microsoft.resolves(ty, source, &["ILogger"], false)
        && !serilog.is_some_and(|names| names.resolves(ty, source, &["ILogger"], false))
    {
        return Some(ty);
    }
    if spelling != "var" || microsoft.has_extension_method("CreateLogger") {
        return None;
    }
    let logger_call = binding_initializer(binding)?;
    let (factory, method, args) = member_call(logger_call)?;
    if !single_generic_argument(method)
        || !children(method)
            .any(|node| node.kind() == "identifier" && identifier(node, source) == "CreateLogger")
        || children(args).any(|node| node.kind() == "argument")
    {
        return None;
    }
    let factory_call = if factory.kind() == "invocation_expression" {
        factory
    } else {
        let binding = local_receiver(factory, source)?;
        let ty = binding_type(binding)?;
        if compact(ty, source) != "var" {
            return None;
        }
        binding_initializer(binding)?
    };
    let (owner, method, args) = member_call(factory_call)?;
    (identifier(method, source) == "Create"
        && microsoft.resolves(owner, source, &["LoggerFactory"], true)
        && children(args)
            .filter(|node| node.kind() == "argument")
            .count()
            == 1)
        .then_some(owner)
}

fn member_call(call: Node<'_>) -> Option<(Node<'_>, Node<'_>, Node<'_>)> {
    if call.kind() != "invocation_expression" {
        return None;
    }
    let target = call.child_by_field_name("function")?;
    Some((
        strip_parens(target.child_by_field_name("expression")?),
        target.child_by_field_name("name")?,
        call.child_by_field_name("arguments")?,
    ))
}

fn single_generic_argument(node: Node<'_>) -> bool {
    node.kind() == "generic_name"
        && children(node)
            .find(|child| child.kind() == "type_argument_list")
            .is_some_and(|args| children(args).filter(|node| !is_trivia(node)).count() == 1)
}

fn message_argument<'tree>(
    call: Node<'tree>,
    source: &str,
    position: usize,
    key: &str,
    microsoft: Option<&Names>,
    system: Option<&Names>,
) -> Option<Node<'tree>> {
    let argument_list = call.child_by_field_name("arguments")?;
    let args = || children(argument_list).filter(|node| node.kind() == "argument");
    let mut named = args().filter(|node| {
        node.child_by_field_name("name")
            .is_some_and(|name| identifier(name, source) == key)
    });
    let argument = match named.next() {
        Some(argument) if named.next().is_none() => argument,
        Some(_) => return None,
        None if args().all(|arg| arg.child_by_field_name("name").is_none()) => {
            let mut args = args().skip(position);
            let mut candidate = argument_value(args.next()?)?;
            if microsoft.is_some_and(|names| is_event_id(candidate, source, names)) {
                candidate = argument_value(args.next()?)?;
            }
            if system.is_some_and(|names| is_exception(candidate, source, names)) {
                candidate = argument_value(args.next()?)?;
            }
            return Some(candidate);
        }
        None => return None,
    };
    argument_value(argument)
}

fn argument_value(argument: Node<'_>) -> Option<Node<'_>> {
    let name = argument.child_by_field_name("name");
    let mut values = children(argument).filter(|node| !is_trivia(node) && Some(*node) != name);
    let value = values.next()?;
    values.next().is_none().then(|| strip_parens(value))
}

fn is_event_id(value: Node<'_>, source: &str, names: &Names) -> bool {
    if value.kind() == "integer_literal" {
        return text(value, source).parse::<i32>().is_ok();
    }
    argument_type(value, source).is_some_and(|typ| {
        names.resolves(typ, source, &["EventId"], false)
            || (typ.kind() == "predefined_type" && text(typ, source) == "int")
    })
}

fn is_exception(value: Node<'_>, source: &str, names: &Names) -> bool {
    argument_type(value, source)
        .is_some_and(|typ| names.resolves(typ, source, &["Exception"], false))
}

fn argument_type<'tree>(value: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let typ = match value.kind() {
        "cast_expression" | "object_creation_expression" => value.child_by_field_name("type"),
        _ => binding_type(local_receiver(value, source)?),
    }?;
    if typ.kind() == "nullable_type" {
        typ.child_by_field_name("type")
            .or_else(|| children(typ).find(|node| !is_trivia(node)))
    } else {
        Some(typ)
    }
}

fn runtime_interpolation(message: Node<'_>, source: &str) -> bool {
    message.kind() == "interpolated_string_expression"
        && children(message)
            .filter(|node| node.kind() == "interpolation")
            .filter_map(|hole| {
                children(hole).find(|node| !is_trivia(node) && node.kind() != "interpolation_brace")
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
    fn checks_bound_logger_messages_with_runtime_values() {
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
            [6, 9, 12],
        );
    }

    #[test]
    fn checks_provider_specific_log_calls_and_known_factory_provenance() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"
using Microsoft.Extensions.Logging;
class Worker {
    void Write(Serilog.ILogger journal, NLog.Logger sink, int count) {
        var factory = LoggerFactory.Create(builder => {});
        var output = factory.CreateLogger<Worker>();
        output.LogInformation($"Read {count} items"); // expected
        journal.Information(messageTemplate: $"Read {count} items"); // expected
        global::Serilog.Log.Information($"Read {count} items"); // expected
        sink.Info($"Read {count} items"); // expected
        sink.Error($"Read {count} items"); // expected
        journal.Information("Read {Count} items", $"Value is {count}");
        sink.Info("Read {Count} items", $"Value is {count}");
    }
}
"#;
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("// expected"))
            .map(|(line, _)| line as u32 + 1)
            .collect();
        assert_eq!(
            inspect(directory.path(), "Worker.cs", source, tree.root_node())
                .into_iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            expected,
        );
    }

    #[test]
    fn abstains_on_competing_extensions_and_ambiguous_logger_types() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("LoggingExtensions.cs"),
            r#"
using Microsoft.Extensions.Logging;
static class LocalLog {
    public static void LogWarning(this ILogger logger, string message) {}
}
"#,
        )
        .unwrap();
        let source = r#"
using Microsoft.Extensions.Logging;
using Serilog;
class Worker {
    void Write(Microsoft.Extensions.Logging.ILogger real, ILogger ambiguous, int count) {
        real.LogWarning($"Read {count} items");
        ambiguous.LogInformation($"Read {count} items");
        ambiguous.Information($"Read {count} items");
        real.LogInformation("Read {Count}", $"Value is {count}");
    }
}
"#;
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        assert!(inspect(directory.path(), "Worker.cs", source, tree.root_node()).is_empty());
    }
}
