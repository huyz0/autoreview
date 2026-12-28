use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::names::{identifier, Names};
use super::{children, descendants, is_trivia, location, text, Rule};

const CULTURE: &str = "System.Globalization";
const PIPE: &str = "System.IO.Pipes";
const IO: &str = "System.IO";
const SECURITY: &str = "System.Net.Security";
const PIPE_STREAMS: &[&str] = &[
    "AnonymousPipeServerStream",
    "AnonymousPipeClientStream",
    "NamedPipeServerStream",
    "NamedPipeClientStream",
];

const REGIONINFO_INTEROP: Rule = Rule {
    id: "correctness-regioninfo-interop",
    category: "correctness",
    subcategories: &["interop.serialization"],
    title: "Short RegionInfo code is written across a pipe boundary",
    message: "Write CultureInfo.Name when the receiving process expects a culture identifier. Write TwoLetterISORegionName explicitly when it expects a region code.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.globalization.regioninfo.tostring",
};

const TRUST_HANDSHAKE: Rule = Rule {
    id: "correctness-sslcertificatetrust-handshake-no-trust",
    category: "correctness",
    subcategories: &["network.tls"],
    title: "TLS trust list advertisement is explicitly requested",
    message: "Verify that the deployment supports trust list advertisement. Enable it when clients need the server's authority list to select a client certificate.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslcertificatetrust.createforx509collection",
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] =
    [&REGIONINFO_INTEROP, &TRUST_HANDSHAKE];

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    syntax: Node<'_>,
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    if source.contains("SslCertificateTrust") {
        let names = Names::in_directory(SECURITY, workspace, Path::new(path), syntax, source);
        findings.extend(inspect_trust_handshake(path, source, syntax, &names));
    }
    if source.contains("RegionInfo") && PIPE_STREAMS.iter().any(|kind| source.contains(kind)) {
        let culture = Names::in_directory(CULTURE, workspace, Path::new(path), syntax, source);
        let pipe = Names::in_directory(PIPE, workspace, Path::new(path), syntax, source);
        let io = Names::in_directory(IO, workspace, Path::new(path), syntax, source);
        findings.extend(inspect_region_pipe(
            path, source, syntax, &culture, &pipe, &io,
        ));
    }
    findings
}

fn inspect_trust_handshake(
    path: &str,
    source: &str,
    syntax: Node<'_>,
    names: &Names,
) -> Vec<AgentFinding> {
    descendants(syntax)
        .filter(|node| node.kind() == "invocation_expression")
        .filter_map(|call| {
            let function = call.child_by_field_name("function")?;
            let name = function.child_by_field_name("name")?;
            let primary_name = match text(name, source) {
                "CreateForX509Collection" => "trustList",
                "CreateForX509Store" => "store",
                _ => return None,
            };
            let owner = function.child_by_field_name("expression")?;
            if !names.resolves(owner, source, &["SslCertificateTrust"], true) {
                return None;
            }
            let args: Vec<_> = children(call.child_by_field_name("arguments")?)
                .filter(|node| node.kind() == "argument")
                .collect();
            let [first, second] = args.as_slice() else {
                return None;
            };
            let flag = match (
                argument_name(*first, source),
                argument_name(*second, source),
            ) {
                (None, None | Some("sendTrustInHandshake")) => *second,
                (Some(primary), None | Some("sendTrustInHandshake")) if primary == primary_name => {
                    *second
                }
                (Some("sendTrustInHandshake"), Some(primary)) if primary == primary_name => *first,
                _ => return None,
            };
            let evidence = argument_value(flag)?;
            (evidence.kind() == "boolean_literal" && text(evidence, source) == "true").then(|| {
                TRUST_HANDSHAKE.finding(
                    location(path, call, source),
                    vec![location(path, evidence, source)],
                )
            })
        })
        .collect()
}

fn inspect_region_pipe(
    path: &str,
    source: &str,
    syntax: Node<'_>,
    culture: &Names,
    pipe: &Names,
    io: &Names,
) -> Vec<AgentFinding> {
    let declarations: Vec<_> = descendants(syntax)
        .filter(|node| node.kind() == "variable_declarator")
        .collect();
    descendants(syntax)
        .filter(|node| node.kind() == "invocation_expression")
        .filter_map(|call| {
            let function = call.child_by_field_name("function")?;
            let method = function.child_by_field_name("name")?;
            let asynchronous = match text(method, source) {
                "Write" | "WriteLine" => false,
                "WriteAsync" | "WriteLineAsync" => true,
                _ => return None,
            };
            let writer_ref = function.child_by_field_name("expression")?;
            let writer_name = identifier_node(writer_ref, source)?;
            let writer_decl = unique_local(&declarations, writer_name, call, source)?;
            let writer_init = typed_initializer(writer_decl, io, source, &["StreamWriter"])?;
            let pipe_value = writer_stream(writer_init, source)?;
            let pipe_name = identifier_node(pipe_value, source)?;
            let pipe_decl = unique_local(&declarations, pipe_name, writer_decl, source)?;
            typed_initializer(pipe_decl, pipe, source, PIPE_STREAMS)?;
            let mut args = children(call.child_by_field_name("arguments")?)
                .filter(|node| node.kind() == "argument");
            let arg = args.next()?;
            if args.next().is_some() {
                return None;
            }
            let value = if asynchronous {
                if !matches!(argument_name(arg, source), None | Some("value")) {
                    return None;
                }
                by_value_argument(arg)?
            } else {
                argument_value(arg)?
            };
            let region_name = region_receiver(value, source, !asynchronous)?;
            let region_decl = unique_local(&declarations, region_name, call, source)?;
            let region_init = if asynchronous {
                typed_initializer(region_decl, culture, source, &["RegionInfo"])?
            } else {
                initializer(region_decl)?
            };
            let region_type = culture.new_type(region_init, source, &["RegionInfo"])?;
            let region_args = children(region_init.child_by_field_name("arguments")?)
                .filter(|node| node.kind() == "argument")
                .collect::<Vec<_>>();
            if region_args.len() != 1 {
                return None;
            }
            let code = argument_value(region_args[0])?;
            if code.kind() != "string_literal" {
                return None;
            }
            let code = text(code, source).trim_matches(['\'', '"']);
            (code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase())).then(|| {
                REGIONINFO_INTEROP.finding(
                    location(path, call, source),
                    vec![
                        location(path, region_type, source),
                        location(path, pipe_value, source),
                    ],
                )
            })
        })
        .collect()
}

fn writer_stream<'tree>(creation: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    // The stock stream overloads share this prefix and parameter order.
    // The file overloads start with path and cannot use stream.
    let parameters = ["stream", "encoding", "bufferSize", "leaveOpen"];
    let args = children(creation.child_by_field_name("arguments")?)
        .filter(|node| node.kind() == "argument");
    let mut used = [false; 4];
    let mut positional = true;
    let mut stream = None;
    for (index, arg) in args.enumerate() {
        let parameter = match argument_name(arg, source) {
            Some(name) => parameters.iter().position(|&parameter| parameter == name)?,
            None if positional => index,
            None => return None,
        };
        let previous = used.get_mut(parameter)?;
        if *previous {
            return None;
        }
        *previous = true;
        positional &= parameter == index;
        let value = by_value_argument(arg)?;
        if parameter == 0 {
            stream = Some(value);
        }
    }
    stream
}

fn typed_initializer<'tree>(
    declaration: Node<'tree>,
    names: &Names,
    source: &str,
    allowed: &[&str],
) -> Option<Node<'tree>> {
    let declared = declaration.parent()?.child_by_field_name("type")?;
    let value = initializer(declaration)?;
    let kind = allowed
        .iter()
        .find(|&&name| names.new_type(value, source, &[name]).is_some())?;
    (declared.kind() == "implicit_type" || names.resolves(declared, source, &[*kind], false))
        .then_some(value)
}

fn region_receiver<'source>(
    value: Node<'_>,
    source: &'source str,
    accepts_object: bool,
) -> Option<&'source str> {
    let property = match value.kind() {
        "identifier" if accepts_object => return identifier_node(value, source),
        "member_access_expression" => "Name",
        "invocation_expression" => "ToString",
        _ => return None,
    };
    let member = if property == "ToString" {
        let args = value.child_by_field_name("arguments")?;
        if children(args).any(|arg| arg.kind() == "argument") {
            return None;
        }
        value.child_by_field_name("function")?
    } else {
        value
    };
    if text(member.child_by_field_name("name")?, source) != property {
        return None;
    }
    identifier_node(member.child_by_field_name("expression")?, source)
}

fn initializer(declaration: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = declaration.walk();
    let mut values = declaration
        .children(&mut cursor)
        .skip_while(|node| node.kind() != "=");
    values.next()?;
    values
        .find(|node| node.is_named() && !is_trivia(node))
        .map(strip)
}

fn strip(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut values = children(node).filter(|child| !is_trivia(child));
        let Some(value) = values.next() else { break };
        if values.next().is_some() {
            break;
        }
        node = value;
    }
    node
}

fn argument_value(argument: Node<'_>) -> Option<Node<'_>> {
    children(argument)
        .rfind(|node| !is_trivia(node) && node.kind() != "name_colon")
        .map(strip)
}

fn argument_name<'source>(argument: Node<'_>, source: &'source str) -> Option<&'source str> {
    argument
        .child_by_field_name("name")
        .map(|name| identifier(name, source))
}

fn by_value_argument(argument: Node<'_>) -> Option<Node<'_>> {
    let name = argument.child_by_field_name("name");
    let mut values = children(argument).filter(|node| !is_trivia(node) && Some(*node) != name);
    let value = values.next()?;
    (values.next().is_none()
        && !argument
            .children(&mut argument.walk())
            .any(|node| matches!(node.kind(), "ref" | "out" | "in")))
    .then(|| strip(value))
}

fn identifier_node<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    (node.kind() == "identifier").then(|| identifier(node, source))
}

fn unique_local<'tree>(
    declarations: &[Node<'tree>],
    name: &str,
    before: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    let function = enclosing_function(before)?;
    let mut candidates = declarations.iter().copied().filter_map(|declaration| {
        let scope = std::iter::successors(declaration.parent(), Node::parent).find(|ancestor| {
            matches!(
                ancestor.kind(),
                "block" | "using_statement" | "for_statement" | "switch_section"
            )
        })?;
        let binding = declaration.child_by_field_name("name")?;
        (declaration.start_byte() < before.start_byte()
            && identifier(binding, source) == name
            && enclosing_function(declaration) == Some(function)
            && std::iter::successors(before.parent(), Node::parent).any(|parent| parent == scope))
        .then_some(declaration)
    });
    let binding = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    let replaced = descendants(function).any(|candidate| {
        if candidate.start_byte() <= binding.end_byte()
            || candidate.start_byte() >= before.start_byte()
            || enclosing_function(candidate) != Some(function)
        {
            return false;
        }
        let written = match candidate.kind() {
            "assignment_expression" => candidate.child_by_field_name("left"),
            "argument"
                if candidate
                    .child(0)
                    .is_some_and(|token| matches!(token.kind(), "ref" | "out")) =>
            {
                argument_value(candidate)
            }
            _ => None,
        };
        written.is_some_and(|target| identifier_node(target, source) == Some(name))
    });
    (!replaced).then_some(binding)
}

fn enclosing_function(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "method_declaration" | "constructor_declaration" | "local_function_statement"
        ) {
            return Some(parent);
        }
        node = parent;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn detects_the_two_scoped_csharp_correctness_cases_and_controls() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Net.Security;
class Example {
    void Check(X509Certificate2Collection certificates) {
        _ = SslCertificateTrust.CreateForX509Collection(certificates, true); // report: trust
        _ = SslCertificateTrust.CreateForX509Store(certificates, sendTrustInHandshake: true); // report: trust
        _ = SslCertificateTrust.CreateForX509Collection(certificates, false);
        _ = SslCertificateTrust.CreateForX509Store(certificates);
        _ = Other.SslCertificateTrust.CreateForX509Collection(certificates, true);
        using (AnonymousPipeServerStream pipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable))
        using (StreamWriter writer = new StreamWriter(pipe)) {
            var shortRegion = new RegionInfo("US");
            writer.WriteLine(shortRegion); // report: region
            var fullCulture = new RegionInfo(new CultureInfo("en-US", false).LCID);
            writer.WriteLine(fullCulture);
        }
        using (MemoryStream memory = new MemoryStream())
        using (StreamWriter writer = new StreamWriter(memory)) {
            var shortRegion = new RegionInfo("US");
            writer.WriteLine(shortRegion);
        }
    }
}
"#;
        let syntax = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!syntax.root_node().has_error());
        let findings = inspect(root.path(), "Example.cs", source, syntax.root_node());
        let actual: Vec<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("correctness-sslcertificatetrust-handshake-no-trust", 7),
                ("correctness-sslcertificatetrust-handshake-no-trust", 8),
                ("correctness-regioninfo-interop", 15),
            ]
        );
    }
}
