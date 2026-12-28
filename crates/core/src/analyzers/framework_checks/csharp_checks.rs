use std::path::Path;

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use crate::analyzers::artifact_policy::read_snapshot_file;

use super::{children, descendants, location, text, Rule};

mod crypto;
mod deserialization;
mod hosting;
mod identity_model;
mod interop;
mod logging;
mod names;
mod regex;
mod x509;
mod xml;
pub(super) use crypto::RULES as CRYPTO_RULES;
pub(super) use deserialization::RULES as DESERIALIZATION_RULES;
pub(super) use hosting::RULES as HOSTING_RULES;
pub(super) use identity_model::RULES as IDENTITY_MODEL_RULES;
pub(super) use interop::RULES as INTEROP_RULES;
pub(super) use logging::INTERPOLATED_MESSAGE;
use names::identifier;
pub(super) use regex::INFINITE_TIMEOUT;
pub(super) use x509::PRIVATE_KEY as OBSOLETE_X509_PRIVATE_KEY;
pub(super) use x509::SUBJECT_ONLY as X509_SUBJECT_ONLY;
pub(super) use xml::RULES as XML_RULES;

pub(super) const DOUBLE_EPSILON: Rule = Rule {
    id: "csharp-double-epsilon-as-tolerance",
    category: "correctness",
    subcategories: &["logic.comparisons"],
    title: "Double.Epsilon is too small for an approximate equality tolerance",
    message: "Use a tolerance that reflects the domain and the scale of the values, or use exact equality if you need it.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.double.epsilon",
};

pub(super) fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    syntax: Node<'_>,
) -> Vec<AgentFinding> {
    if syntax.has_error() {
        return Vec::new();
    }
    let mut findings = crypto::inspect(root, path, source, syntax);
    findings.extend(interop::inspect(root, path, source, syntax));
    findings.extend(deserialization::inspect(root, path, source, syntax));
    findings.extend(identity_model::inspect(root, path, source, syntax));
    findings.extend(hosting::inspect(root, path, source, syntax));
    findings.extend(xml::inspect(root, path, source, syntax));
    findings.extend(logging::inspect(root, path, source, syntax));
    findings.extend(regex::inspect(root, path, source, syntax));
    findings.extend(x509::inspect(root, path, source, syntax));
    findings.extend(x509::inspect_callbacks(root, path, source, syntax));
    if !source.contains("Epsilon") {
        return without_partly_read(findings, syntax);
    }
    let mut names = StandardNames::default();
    names.observe(syntax, source, true);
    observe_siblings(root, Path::new(path), &mut names);
    findings.extend(
        descendants(syntax)
            .filter(|node| tolerance_comparison(*node, source, &names).is_some())
            .map(|node| DOUBLE_EPSILON.finding(location(path, node, source), Vec::new())),
    );
    without_partly_read(findings, syntax)
}

/// Drops findings in members of which the grammar skipped a part, from `#else` or
/// `#elif` on. The checks look at the rest of a member before they report something
/// in it, such as for a later assignment.
fn without_partly_read(mut findings: Vec<AgentFinding>, root: Node<'_>) -> Vec<AgentFinding> {
    if findings.is_empty() {
        return findings;
    }
    let line = |row: usize| row as u32 + 1;
    let unclear: Vec<_> = descendants(root)
        .filter(|node| node.kind() == "preproc_else")
        .filter_map(|skipped| {
            let member = std::iter::successors(Some(skipped), Node::parent).find(|node| {
                node.parent().is_some_and(|parent| {
                    parent == root || is_file_scoped_namespace(parent) || parent.kind() == "declaration_list"
                })
            })?;
            // Before the body of a type, it is about the type and not about its members.
            let members = member.child_by_field_name("body").filter(|body| body.kind() == "declaration_list");
            let end = members.map_or(member.end_position(), |members| members.start_position());
            Some(line(member.start_position().row)..=line(end.row))
        })
        .collect();
    findings.retain(|finding| {
        !unclear.iter().any(|lines| lines.contains(&finding.location.range.start_line))
    });
    findings
}

/// If the grammar skips code from an `#else` or `#elif` on: the file with the code of all
/// branches, as if there were no conditions. Good enough to see what a file can declare.
fn with_all_branches(root: Node<'_>, source: &str) -> Option<String> {
    if !descendants(root).any(|node| node.kind() == "preproc_else") {
        return None;
    }
    let is_condition = |line: &str| {
        line.trim_start().strip_prefix('#').is_some_and(|directive| {
            ["if", "elif", "else", "endif"].iter().any(|name| directive.trim_start().starts_with(name))
        })
    };
    Some(source.lines().map(|line| if is_condition(line) { "" } else { line }).collect::<Vec<_>>().join("\n"))
}

/// The declarations and directives of a file, also those that follow `namespace Name;`.
fn file_items(root: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(root).flat_map(|node| {
        let within = is_file_scoped_namespace(node).then(|| children(node));
        std::iter::once(node).chain(within.into_iter().flatten())
    })
}

/// Whether `node` is one of `file_items`.
fn at_file_level(node: Node<'_>, root: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| parent == root || is_file_scoped_namespace(parent))
}

fn is_file_scoped_namespace(node: Node<'_>) -> bool {
    node.kind() == "file_scoped_namespace_declaration"
}

#[derive(Default)]
struct StandardNames {
    system_import: bool,
    local_math: bool,
    local_double: bool,
    local_system: bool,
    source_system_math: bool,
    source_system_double: bool,
}

impl StandardNames {
    fn observe(&mut self, root: Node<'_>, source: &str, current: bool) {
        self.observe_tree(root, source, current, current);
        if let Some(all) = with_all_branches(root, source) {
            if let Some(tree) = parser_for(Language::CSharp).and_then(|mut parser| parser.parse(&all, None)) {
                // An import under a condition is not in effect for sure.
                self.observe_tree(tree.root_node(), &all, current, false);
            }
        }
    }

    fn observe_tree(&mut self, root: Node<'_>, source: &str, current: bool, imports: bool) {
        let file_namespace = children(root)
            .find(|node| node.kind() == "file_scoped_namespace_declaration")
            .and_then(|node| node.child_by_field_name("name"))
            .map(|node| text(node, source));
        for node in descendants(root) {
            if matches!(
                node.kind(),
                "namespace_declaration" | "file_scoped_namespace_declaration"
            ) && node.child_by_field_name("name").is_some_and(|name| {
                compact(name, source)
                    .rsplit('.')
                    .next()
                    .is_some_and(|segment| segment.trim_start_matches('@') == "System")
            }) {
                self.local_system = true;
            }
            if imports && node.kind() == "using_directive" && at_file_level(node, root) {
                self.system_import |= matches!(
                    compact(node, source).as_str(),
                    "usingSystem;"
                        | "globalusingSystem;"
                        | "usingglobal::System;"
                        | "globalusingglobal::System;"
                );
            }
            let type_declaration = matches!(
                node.kind(),
                "class_declaration"
                    | "struct_declaration"
                    | "interface_declaration"
                    | "record_declaration"
                    | "delegate_declaration"
                    | "enum_declaration"
            );
            if !current && !type_declaration && node.kind() != "using_directive" {
                continue;
            }
            if !type_declaration
                && !matches!(
                    node.kind(),
                    "parameter"
                        | "variable_declarator"
                        | "type_parameter"
                        | "property_declaration"
                        | "using_directive"
                        | "foreach_statement"
                        | "declaration_pattern"
                        | "catch_declaration"
                )
            {
                continue;
            }
            let name_field = if node.kind() == "foreach_statement" {
                "left"
            } else {
                "name"
            };
            match node
                .child_by_field_name(name_field)
                .map(|name| text(name, source).trim_start_matches('@'))
            {
                Some("Math") => {
                    self.local_math = true;
                    self.source_system_math |=
                        type_declaration && in_system_namespace(node, file_namespace, source);
                }
                Some("Double") => {
                    self.local_double = true;
                    self.source_system_double |=
                        type_declaration && in_system_namespace(node, file_namespace, source);
                }
                Some("System") => self.local_system = true,
                _ => {}
            }
        }
    }

    fn is_math(&self, node: Node<'_>, source: &str) -> bool {
        !self.source_system_math
            && match compact(node, source).as_str() {
                "global::System.Math" => true,
                "System.Math" => !self.local_system,
                "Math" => self.system_import && !self.local_math,
                _ => false,
            }
    }

    fn is_double(&self, node: Node<'_>, source: &str) -> bool {
        match compact(node, source).as_str() {
            "double" => true,
            "global::System.Double" => !self.source_system_double,
            "System.Double" => !self.source_system_double && !self.local_system,
            "Double" => !self.source_system_double && self.system_import && !self.local_double,
            _ => false,
        }
    }
}

fn observe_siblings(root: &Path, path: &Path, names: &mut StandardNames) {
    let Some(directory) = path.parent() else {
        return;
    };
    let Ok(root) = root.canonicalize() else {
        return;
    };
    let (Ok(entries), Some(mut parser)) = (
        root.join(directory).read_dir(),
        parser_for(Language::CSharp),
    ) else {
        return;
    };
    for entry in entries.flatten() {
        let sibling = directory.join(entry.file_name());
        if sibling == path || sibling.extension().and_then(|ext| ext.to_str()) != Some("cs") {
            continue;
        }
        let Some(source) = read_snapshot_file(&root, &sibling) else {
            continue;
        };
        if !(source.contains("Math") || source.contains("Double") || source.contains("System")) {
            continue;
        }
        if let Some(tree) = parser.parse(&source, None) {
            names.observe(tree.root_node(), &source, false);
        }
    }
}

fn in_system_namespace(mut node: Node<'_>, file_namespace: Option<&str>, source: &str) -> bool {
    let mut namespace = file_namespace;
    while let Some(parent) = node.parent() {
        if parent.kind() == "namespace_declaration" {
            if namespace.is_some() {
                return false;
            }
            namespace = parent
                .child_by_field_name("name")
                .map(|name| text(name, source));
        } else if matches!(
            parent.kind(),
            "class_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "interface_declaration"
        ) {
            return false;
        }
        node = parent;
    }
    namespace == Some("System")
}

fn tolerance_comparison(node: Node<'_>, source: &str, names: &StandardNames) -> Option<()> {
    if node.kind() != "binary_expression" {
        return None;
    }
    let left = expression_field(node, "left")?;
    let right = expression_field(node, "right")?;
    let (distance, limit) = match node.child_by_field_name("operator")?.kind() {
        "<" | "<=" => (left, right),
        ">" | ">=" => (right, left),
        _ => return None,
    };
    if !member_owner(limit, "Epsilon", source).is_some_and(|owner| names.is_double(owner, source))
        || distance.kind() != "invocation_expression"
    {
        return None;
    }
    let call = distance.child_by_field_name("function")?;
    if !member_owner(call, "Abs", source).is_some_and(|owner| names.is_math(owner, source)) {
        return None;
    }
    let argument = sole_child(distance.child_by_field_name("arguments")?)?;
    if argument.kind() != "argument" || argument.child_by_field_name("name").is_some() {
        return None;
    }
    let mut difference = strip_parens(sole_child(argument)?);
    if difference.kind() == "binary_expression"
        && difference.child_by_field_name("operator")?.kind() == "/"
    {
        difference = expression_field(difference, "left")?;
    }
    if difference.kind() != "binary_expression"
        || difference.child_by_field_name("operator")?.kind() != "-"
    {
        return None;
    }
    let method = enclosing_method(node)?;
    let left = expression_field(difference, "left")?;
    let right = expression_field(difference, "right")?;
    (is_double_operand(left, method, source, names)
        && is_double_operand(right, method, source, names))
    .then_some(())
}

fn member_owner<'tree>(node: Node<'tree>, member: &str, source: &str) -> Option<Node<'tree>> {
    if node.kind() != "member_access_expression"
        || text(node.child_by_field_name("name")?, source) != member
    {
        return None;
    }
    node.child_by_field_name("expression")
}

fn compact(node: Node<'_>, source: &str) -> String {
    text(node, source).split_ascii_whitespace().collect()
}

fn enclosing_method(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "method_declaration" | "local_function_statement" => return Some(parent),
            "lambda_expression" | "anonymous_method_expression" => return None,
            _ => node = parent,
        }
    }
    None
}

fn is_double_operand(
    node: Node<'_>,
    method: Node<'_>,
    source: &str,
    names: &StandardNames,
) -> bool {
    if node.kind() == "real_literal" {
        let literal = text(node, source);
        return !literal.ends_with(['f', 'F', 'm', 'M']) && !is_zero(node, source);
    }
    if node.kind() != "identifier" {
        return false;
    }
    let name = text(node, source);
    let mut bindings = 0;
    for item in descendants(method) {
        match item.kind() {
            "parameter" | "variable_declarator"
                if enclosing_method(item) == Some(method)
                    && item
                        .child_by_field_name("name")
                        .is_some_and(|id| text(id, source) == name) =>
            {
                if item.start_byte() >= node.start_byte() || !binding_in_scope(item, method, node) {
                    continue;
                }
                let type_owner = if item.kind() == "parameter" {
                    Some(item)
                } else {
                    item.parent()
                };
                if !type_owner
                    .and_then(|owner| owner.child_by_field_name("type"))
                    .is_some_and(|ty| names.is_double(ty, source))
                    || children(item)
                        .last()
                        .is_some_and(|value| is_zero(value, source))
                {
                    return false;
                }
                bindings += 1;
            }
            "assignment_expression"
                if enclosing_method(item) == Some(method)
                    && item.start_byte() < node.start_byte()
                    && expression_field(item, "left")
                        .is_some_and(|left| text(left, source) == name)
                    && item
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "=")
                    && expression_field(item, "right")
                        .is_some_and(|value| is_zero(value, source)) =>
            {
                return false
            }
            _ => {}
        }
    }
    bindings == 1
}

fn local_receiver<'tree>(receiver: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if receiver.kind() != "identifier" {
        return None;
    }
    let method = enclosing_method(receiver)?;
    let name = identifier(receiver, source);
    let mut bindings = descendants(method).filter(|node| {
        matches!(node.kind(), "parameter" | "variable_declarator")
            && node.start_byte() < receiver.start_byte()
            && enclosing_method(*node) == Some(method)
            && binding_in_scope(*node, method, receiver)
            && node
                .child_by_field_name("name")
                .is_some_and(|id| identifier(id, source) == name)
    });
    let binding = bindings.next()?;
    bindings.next().is_none().then_some(binding)
}

fn binding_initializer(binding: Node<'_>) -> Option<Node<'_>> {
    if binding.kind() != "variable_declarator" {
        return None;
    }
    let mut cursor = binding.walk();
    let mut values = binding
        .children(&mut cursor)
        .skip_while(|node| node.kind() != "=");
    values.next()?;
    values
        .find(|node| node.is_named() && !is_trivia(node))
        .map(strip_parens)
}

fn binding_type(binding: Node<'_>) -> Option<Node<'_>> {
    let declaration = if binding.kind() == "parameter" {
        binding
    } else {
        binding.parent()?
    };
    declaration.child_by_field_name("type")
}

fn binding_in_scope(mut binding: Node<'_>, method: Node<'_>, use_site: Node<'_>) -> bool {
    if binding.kind() == "parameter" {
        return binding.parent() == method.child_by_field_name("parameters");
    }
    while let Some(parent) = binding.parent().filter(|parent| *parent != method) {
        match parent.kind() {
            "block" => {
                return parent.start_byte() <= use_site.start_byte()
                    && parent.end_byte() >= use_site.end_byte();
            }
            "local_declaration_statement" | "variable_declaration" => binding = parent,
            _ => return false,
        }
    }
    false
}

fn is_zero(node: Node<'_>, source: &str) -> bool {
    let node = strip_parens(node);
    match node.kind() {
        "integer_literal" => {
            let literal = text(node, source).trim_end_matches(['u', 'U', 'l', 'L']);
            let digits = literal
                .strip_prefix("0x")
                .or_else(|| literal.strip_prefix("0X"))
                .or_else(|| literal.strip_prefix("0b"))
                .or_else(|| literal.strip_prefix("0B"))
                .unwrap_or(literal);
            digits.bytes().any(|byte| byte == b'0')
                && digits.bytes().all(|byte| matches!(byte, b'0' | b'_'))
        }
        "real_literal" => {
            let literal = text(node, source);
            let literal = literal.trim_end_matches(['d', 'D', 'f', 'F', 'm', 'M']);
            literal.replace('_', "").parse::<f64>() == Ok(0.0)
        }
        "prefix_unary_expression" if text(node, source).starts_with(['+', '-']) => {
            sole_child(node).is_some_and(|operand| is_zero(operand, source))
        }
        _ => false,
    }
}

fn expression_field<'tree>(node: Node<'tree>, field: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(field).map(strip_parens)
}

/// Whether `node` can be passed over: a comment, or a directive that doesn't choose
/// which code is compiled. With `#if`, what comes before or after is not known.
fn is_trivia(node: &Node<'_>) -> bool {
    node.is_extra() && !matches!(node.kind(), "preproc_if" | "preproc_else" | "preproc_endif")
}

fn sole_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut values = children(node).filter(|child| !is_trivia(child));
    let child = values.next()?;
    values.next().is_none().then_some(child)
}

fn strip_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = sole_child(node) else { break };
        node = inner;
    }
    node
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_upper_epsilon_tolerances_on_standard_double_differences() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"using System;
class Check {
    bool Upper(double a, double b) => Math.Abs(a - b) <= Double.Epsilon;
    bool Lower(double a, double b) => Double.Epsilon <= Math.Abs(a - b);
    bool Relative(double a, double b, double scale) => Math.Abs((a - b) / scale) < double.Epsilon;
    bool Zero(double a) {
        double b;
        b = 0;
        return Math.Abs(a - b) < double.Epsilon;
    }
    bool Reversed(double a, double b) => double.Epsilon >= global::System.Math.Abs(a - b);
    bool Integer(int a, int b) => Math.Abs(a - b) <= double.Epsilon;
    bool Documented(double a, double b) => (
        /// The difference.
        Math.Abs(a - b)) <= double.Epsilon;
}
"#;
        let mut parser = parser_for(Language::CSharp).unwrap();
        let syntax = parser.parse(source, None).unwrap();
        assert!(!syntax.root_node().has_error());
        let run = || {
            inspect(root.path(), "Check.cs", source, syntax.root_node())
                .into_iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>()
        };
        assert_eq!(run(), [3, 5, 11, 13]);
        std::fs::write(root.path().join("Peer.cs"), "class Math {} class Double {}").unwrap();
        assert_eq!(run(), [11]);
        std::fs::write(
            root.path().join("Peer.cs"),
            "namespace System { class Math {} }",
        )
        .unwrap();
        assert!(run().is_empty());
    }

    #[test]
    fn skips_relative_system_namespaces_and_literal_zero_checks() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"namespace Demo {
    namespace System {
        class Math { public static double Abs(double x) => x; }
    }
    class Check {
        bool Custom(double a, double b) => System.Math.Abs(a - b) <= double.Epsilon;
        bool Global(double a, double b) => global::System.Math.Abs(a - b) <= double.Epsilon;
        bool NegativeZero(double a) {
            double b = -0.0;
            return global::System.Math.Abs(a - b) <= double.Epsilon;
        }
        bool HexZero(double a) {
            double b = 0x0;
            return global::System.Math.Abs(a - b) <= double.Epsilon;
        }
    }
}"#;
        let syntax = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!syntax.root_node().has_error());
        let lines: Vec<_> = inspect(root.path(), "Check.cs", source, syntax.root_node())
            .into_iter()
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [7]);
    }

    fn rules(files: &[(&str, &str)]) -> Vec<(String, u32)> {
        let root = tempfile::tempdir().unwrap();
        for (path, source) in files {
            std::fs::write(root.path().join(path), source).unwrap();
        }
        let (path, source) = files[0];
        let syntax = parser_for(Language::CSharp).unwrap().parse(source, None).unwrap();
        assert!(!syntax.root_node().has_error(), "{source}");
        inspect(root.path(), path, source, syntax.root_node())
            .into_iter()
            .map(|hit| (hit.source.rule_id.unwrap(), hit.location.range.start_line))
            .collect()
    }

    #[test]
    fn a_namespace_for_the_whole_file_changes_nothing() {
        let usings = "using System;\nusing System.Security.Cryptography;\n";
        let class = "class Check {\n    bool Near(double a, double b) => Math.Abs(a - b) < double.Epsilon;\n    void Encrypt() => DES.Create();\n}\n";
        let expected = [("csharp-obsolete-symmetric-cipher".to_owned(), 6), (DOUBLE_EPSILON.id.to_owned(), 5)];
        for source in [format!("\n{usings}{class}"), format!("{usings}namespace App;\n{class}"), format!("namespace App;\n{usings}{class}")] {
            assert_eq!(rules(&[("Check.cs", &source)]), expected, "{source}");
        }

        let program = r#"using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;
namespace Shop;
public class Program {
    public static void Main(string[] args) {
        Host.CreateDefaultBuilder(args).ConfigureWebHostDefaults(web => web.UseStartup<Startup>()).Build().Run();
    }
}
public class Startup {
    public void Configure(IApplicationBuilder app, IWebHostEnvironment env) {
        if (!env.IsDevelopment()) {
            app.UseDeveloperExceptionPage();
        }
    }
}
"#;
        for source in [program.to_owned(), program.replace("namespace Shop;", "")] {
            assert_eq!(rules(&[("Program.cs", &source)]).len(), 1, "{source}");
        }
        let conditional = program.replace("public class Startup", "#if LEGACY\n#endif\npublic class Startup");
        assert!(rules(&[("Program.cs", &conditional)]).is_empty());
    }

    #[test]
    fn code_after_else_can_keep_a_check_quiet() {
        let key = r#"using System;
using System.Security.Cryptography;
class Keys {
    void Make(Aes aes, RandomNumberGenerator secure) {
        var random = new Random();
        byte[] key = new byte[32];
#if DEBUG
        random.NextBytes(key);
#else
        secure.GetBytes(key);
#endif
        aes.Key = key;
    }
    void Other() {
        DES.Create();
    }
}
"#;
        let cipher = |line| [("csharp-obsolete-symmetric-cipher".to_owned(), line)];
        assert_eq!(rules(&[("Keys.cs", key)]), cipher(15));
        assert_eq!(rules(&[("Keys.cs", &key.replace("#else\n        secure.GetBytes(key);\n", ""))]).len(), 2);

        let user = "using System.Security.Cryptography;\nclass User { void Run() => DES.Create(); }\n";
        assert_eq!(rules(&[("User.cs", user)]), cipher(2));
        for branch in ["#else", "#elif OTHER", "#elif OTHER\n#else"] {
            let own = format!("#if MODERN\nclass Unrelated {{ }}\n{branch}\nclass DES {{ }}\n#endif\n");
            assert!(rules(&[("User.cs", user), ("Own.cs", &own)]).is_empty(), "{branch}");
        }

        // What is declared there can be a member too.
        let near = "bool Near(double a, double b) => Math.Abs(a - b) < double.Epsilon;";
        for member in ["readonly Fuzzy Math = new Fuzzy();", "Fuzzy Math { get; set; }"] {
            let own = format!("using System;\nclass C {{\n#if A\n    int q;\n#else\n    {member}\n#endif\n    {near}\n}}\n");
            assert!(rules(&[("C.cs", &own)]).is_empty(), "{member}");
        }
        let logs = "using Microsoft.Extensions.Logging;\nclass W {\n    void Run(ILogger output, int count) {\n        output.LogInformation($\"Read {count} items\");\n    }\n}\n";
        let extension = "static class E {\n#if A\n#else\n    public static void LogInformation(this object log, string text) { }\n#endif\n}\n";
        assert_eq!(rules(&[("W.cs", logs)]).len(), 1);
        assert!(rules(&[("W.cs", logs), ("E.cs", extension)]).is_empty());
        let namespace = "namespace System.Security.Cryptography {\n#if A\nclass Z { }\n#else\nclass DES { }\n#endif\n}\n";
        let full = "class User { void Run() => System.Security.Cryptography.DES.Create(); }\n";
        assert_eq!(rules(&[("User.cs", full)]), cipher(1));
        assert!(rules(&[("User.cs", full), ("Own.cs", namespace)]).is_empty());

        // In a local function of a program without a class.
        let program = key.replace("class Keys {\n", "").replace("    void Other() {\n        DES.Create();\n    }\n}\n", "");
        assert!(rules(&[("Program.cs", &program)]).is_empty());

        // In front of a type, it says nothing about the members.
        for (start, end) in [("namespace N {", "}"), ("namespace N;", ""), ("", "")] {
            let class = format!("using System.Security.Cryptography;\n{start}\n#if NET\n[Serializable]\n#else\n[Obsolete]\n#endif\npublic class Foo {{\n    void A() {{ DES.Create(); }}\n}}\n{end}\n");
            assert_eq!(rules(&[("Foo.cs", &class)]), cipher(9), "{start}");
        }
    }
}
