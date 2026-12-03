use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::names::{identifier, Names};
use super::{
    binding_type, children, compact, descendants, local_receiver, location, member_owner,
    strip_parens, text, Rule,
};

mod developer_exceptions;

const DIRECTORY: Rule = Rule {
    id: "csharp-aspnet-directory-browsing-enabled",
    category: "security",
    subcategories: &["access-control.network"],
    title: "ASP.NET Core application calls UseDirectoryBrowser",
    message: "Keep directory browsing out of production or restrict access to the intended route and environment.",
    reference: "https://learn.microsoft.com/aspnet/core/fundamentals/static-files",
};

const LOCKOUT: Rule = Rule {
    id: "csharp-identity-password-failure-lockout-disabled",
    subcategories: &["authentication.account-lockout"],
    title: "ASP.NET Core Identity sign-in sets lockoutOnFailure to false",
    message: "Set lockoutOnFailure to true when failed password attempts should count toward the configured account lockout policy.",
    reference: "https://learn.microsoft.com/aspnet/core/security/authentication/identity-configuration",
    ..DIRECTORY
};

const LISTENER: Rule = Rule {
    id: "csharp-httplistener-top-level-wildcard-binding",
    title: "HttpListener prefix uses a top-level wildcard host",
    message: "Register the intended hostnames explicitly to limit the listener's host patterns.",
    reference: "https://learn.microsoft.com/dotnet/api/system.net.httplistenerprefixcollection.add",
    ..DIRECTORY
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 4] =
    [&DIRECTORY, &LOCKOUT, &LISTENER, &developer_exceptions::RULE];

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
) -> Vec<AgentFinding> {
    let directory = source.contains("UseDirectoryBrowser").then(|| {
        Names::in_directory(
            "Microsoft.AspNetCore.Builder",
            workspace,
            Path::new(path),
            tree,
            source,
        )
    });
    let lockout = (source.contains("PasswordSignInAsync") && source.contains("lockoutOnFailure"))
        .then(|| {
            Names::in_directory(
                "Microsoft.AspNetCore.Identity",
                workspace,
                Path::new(path),
                tree,
                source,
            )
        });
    let listener = (source.contains("HttpListener") && source.contains("Prefixes"))
        .then(|| Names::in_directory("System.Net", workspace, Path::new(path), tree, source));
    let mut findings: Vec<_> = developer_exceptions::inspect(workspace, path, source, tree)
        .into_iter()
        .collect();
    if directory.is_some() || lockout.is_some() || listener.is_some() {
        findings.extend(
            descendants(tree)
                .filter(|node| node.kind() == "invocation_expression")
                .filter_map(|call| {
                    let function = call.child_by_field_name("function")?;
                    let name = function.child_by_field_name("name")?;
                    let (rule, evidence) = match text(name, source) {
                        "UseDirectoryBrowser" => (
                            &DIRECTORY,
                            directory_evidence(call, function, source, directory.as_ref()?)?,
                        ),
                        "PasswordSignInAsync" => (
                            &LOCKOUT,
                            lockout_evidence(call, function, source, lockout.as_ref()?)?,
                        ),
                        "Add" => (
                            &LISTENER,
                            listener_evidence(call, function, source, listener.as_ref()?)?,
                        ),
                        _ => return None,
                    };
                    Some(rule.finding(
                        location(path, call, source),
                        vec![location(path, evidence, source)],
                    ))
                }),
        );
    }
    findings
}

fn directory_evidence<'tree>(
    call: Node<'tree>,
    function: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<Node<'tree>> {
    if names.has_extension_method("UseDirectoryBrowser") || arguments(call)?.next().is_some() {
        return None;
    }
    let statement = call
        .parent()
        .filter(|node| node.kind() == "expression_statement")?;
    let body = statement.parent().filter(|node| node.kind() == "block")?;
    let method = body
        .parent()
        .filter(|node| node.kind() == "method_declaration")?;
    let name = text(method.child_by_field_name("name")?, source);
    if !matches!(name, "Configure" | "Main")
        || children(body)
            .take_while(|node| *node != statement)
            .any(|node| {
                !node.is_extra()
                    && !matches!(
                        node.kind(),
                        "local_declaration_statement" | "expression_statement"
                    )
            })
    {
        return None;
    }
    let ty = receiver_type(function, "UseDirectoryBrowser", source)?;
    names
        .resolves(
            ty,
            source,
            &["IApplicationBuilder", "WebApplication"],
            false,
        )
        .then_some(ty)
}

fn lockout_evidence<'tree>(
    call: Node<'tree>,
    function: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<Node<'tree>> {
    let ty = receiver_type(function, "PasswordSignInAsync", source)?;
    let generic = if ty.kind() == "generic_name" {
        ty
    } else {
        ty.child_by_field_name("name")?
    };
    if generic.kind() != "generic_name" {
        return None;
    }
    let type_args = children(generic).find(|node| node.kind() == "type_argument_list")?;
    let spelling = compact(ty, source);
    let (head, _) = spelling.split_once('<')?;
    if children(type_args).filter(|node| !node.is_extra()).count() != 1
        || !names.resolves_spelling(head, &["SignInManager"], false)
    {
        return None;
    }
    let args: Vec<_> = arguments(call)?.collect();
    if args.len() != 4 {
        return None;
    }
    let mut lockout = args.iter().filter(|node| {
        node.child_by_field_name("name")
            .is_some_and(|name| identifier(name, source) == "lockoutOnFailure")
    });
    let argument = *lockout.next()?;
    let value = argument_value(argument)?;
    (lockout.next().is_none()
        && value.kind() == "boolean_literal"
        && text(value, source) == "false")
        .then_some(ty)
}

fn listener_evidence<'tree>(
    call: Node<'tree>,
    function: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<Node<'tree>> {
    let prefixes = member_owner(function, "Add", source)?;
    let ty = receiver_type(prefixes, "Prefixes", source)?;
    if !names.resolves(ty, source, &["HttpListener"], false) {
        return None;
    }
    let mut args = arguments(call)?;
    let value = argument_value(args.next()?)?;
    if args.next().is_some() || value.kind() != "string_literal" {
        return None;
    }
    let literal = text(value, source).strip_prefix('"')?.strip_suffix('"')?;
    wildcard_prefix(literal).then_some(ty)
}

fn wildcard_prefix(prefix: &str) -> bool {
    if !prefix.ends_with('/')
        || !prefix.bytes().all(|byte| {
            byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'"' | b'?' | b'#' | b'%')
        })
    {
        return false;
    }
    let Some(rem) = prefix
        .strip_prefix("http://")
        .or_else(|| prefix.strip_prefix("https://"))
    else {
        return false;
    };
    let Some((authority, _)) = rem.split_once('/') else {
        return false;
    };
    let Some((host, port)) = authority.split_once(':') else {
        return false;
    };
    matches!(host, "*" | "+")
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn receiver_type<'tree>(member: Node<'tree>, expected: &str, source: &str) -> Option<Node<'tree>> {
    let receiver = strip_parens(member_owner(member, expected, source)?);
    binding_type(local_receiver(receiver, source)?)
}

fn arguments(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(call.child_by_field_name("arguments")?).filter(|node| node.kind() == "argument"))
}

fn argument_value(argument: Node<'_>) -> Option<Node<'_>> {
    let name = argument.child_by_field_name("name");
    let mut values = children(argument).filter(|node| !node.is_extra() && Some(*node) != name);
    let value = values.next()?;
    values.next().is_none().then(|| strip_parens(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn keeps_guarded_routes_and_unproven_arguments_quiet() {
        let source = r#"using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
class Example {
    void Configure(IApplicationBuilder app) {
        app.UseDirectoryBrowser();
    }
    void Main(IApplicationBuilder app) {
        if (!IsDevelopment()) return;
        app.UseDirectoryBrowser();
    }
    void Login(global::Microsoft.AspNetCore.Identity.SignInManager<IdentityUser> manager) {
        manager.PasswordSignInAsync("user", password, false, lockoutOnFailure: false);
        manager.PasswordSignInAsync("user", password, false, false);
    }
    void Listen(HttpListener listener, string prefix) {
        listener.Prefixes.Add("http://*:8080/");
        listener.Prefixes.Add("http://*.example.invalid:8080/");
        listener.Prefixes.Add("http://*:8080");
        listener.Prefixes.Add(prefix);
    }
}"#;
        let root = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let ids: Vec<_> = inspect(root.path(), "Hosting.cs", source, tree.root_node())
            .into_iter()
            .filter_map(|finding| finding.source.rule_id)
            .collect();
        assert_eq!(ids, [DIRECTORY.id, LOCKOUT.id, LISTENER.id]);
    }

    #[test]
    fn abstains_when_a_project_extension_can_override_directory_browsing() {
        let source = r#"using Microsoft.AspNetCore.Builder;
class Startup {
    void Configure(WebApplication app) {
        app.UseDirectoryBrowser();
    }
}
static class Extensions {
    public static void UseDirectoryBrowser(this WebApplication app) {}
}"#;
        let root = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        assert!(inspect(root.path(), "Hosting.cs", source, tree.root_node()).is_empty());
    }
}
