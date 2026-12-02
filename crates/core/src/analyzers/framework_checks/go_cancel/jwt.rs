use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::package::{declaration_names, local_names, package_alias, package_declares, File};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-jwt-v5-claims-validation-disabled",
    category: "security",
    subcategories: &["auth.token-validation"],
    title: "Go JWT parser bypasses registered claim checks",
    message: "This golang-jwt v5 option skips parser claim validation. Keep claim validation enabled for authentication, or require an explicit validator before using the claims.",
    reference: "https://pkg.go.dev/github.com/golang-jwt/jwt/v5#WithoutClaimsValidation",
};

pub(in crate::analyzers::framework_checks) const UNVERIFIED: Rule = Rule {
    id: "go-jwt-parse-unverified",
    category: "security",
    subcategories: &["auth.token-validation"],
    title: "Go JWT parser call leaves the signature unverified",
    message: "ParseUnverified parses the token without checking its signature. Confirm that trusted signature and required-claim validation occurs before the token is used for authentication or authorization.",
    reference: "https://pkg.go.dev/github.com/golang-jwt/jwt/v5#Parser.ParseUnverified",
};

const SIGNATURE_PARSE_IMPORTS: &[(&str, bool)] = &[
    ("github.com/dgrijalva/jwt-go", false),
    ("gopkg.in/dgrijalva/jwt-go.v3", false),
    ("github.com/golang-jwt/jwt", false),
    ("github.com/golang-jwt/jwt/v4", true),
    ("github.com/golang-jwt/jwt/v5", true),
];

pub(super) fn unverified_findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    let source = &file.source;
    if !source.contains("ParseUnverified") || file.root().has_error() {
        return Vec::new();
    }
    let imports = SIGNATURE_PARSE_IMPORTS
        .iter()
        .filter_map(|(import, has_constructor)| {
            package_alias(file, import, "jwt").map(|alias| (alias, *has_constructor))
        })
        .collect::<Vec<_>>();
    if imports.is_empty() {
        return Vec::new();
    }
    let package_shadows_new = peers.iter().any(|peer| package_declares(peer, "new"))
        || descendants(file.root())
            .filter(|node| node.kind() == "import_spec")
            .filter_map(|node| node.child_by_field_name("name"))
            .any(|name| text(name, source) == "new");
    let mut findings = Vec::new();
    for item in children(file.root()).filter(|item| {
        matches!(
            item.kind(),
            "function_declaration" | "method_declaration" | "var_declaration"
        )
    }) {
        let mut locals = local_names(item, source);
        locals.extend(
            declaration_names(item)
                .into_iter()
                .map(|name| text(name, source)),
        );
        let scopes = imports
            .iter()
            .filter(|(alias, _)| !locals.contains(alias))
            .map(|&(alias, has_constructor)| ParserBinding {
                source,
                alias,
                has_constructor,
                builtin_new: !package_shadows_new && !locals.contains("new"),
            })
            .collect::<Vec<_>>();
        for call in descendants(item).filter(|node| node.kind() == "call_expression") {
            let Some(selector) = call
                .child_by_field_name("function")
                .and_then(unparenthesized)
                .filter(|node| node.kind() == "selector_expression")
            else {
                continue;
            };
            let Some(method) = selector
                .child_by_field_name("field")
                .filter(|node| text(*node, source) == "ParseUnverified")
            else {
                continue;
            };
            if arguments(call).count() != 2 {
                continue;
            }
            let Some(receiver) = selector.child_by_field_name("operand") else {
                continue;
            };
            let Some(evidence) = scopes
                .iter()
                .find_map(|scope| scope.receiver(call, receiver))
            else {
                continue;
            };
            let mut finding = UNVERIFIED.finding(
                location(&file.path, method, source),
                vec![location(&file.path, evidence, source)],
            );
            finding
                .meta
                .get_or_insert_with(Default::default)
                .insert("cwe".into(), serde_json::json!(["CWE-347"]));
            findings.push(finding);
        }
    }
    findings
}

struct ParserBinding<'a> {
    source: &'a str,
    alias: &'a str,
    has_constructor: bool,
    builtin_new: bool,
}

impl ParserBinding<'_> {
    fn receiver<'tree>(&self, call: Node<'tree>, receiver: Node<'tree>) -> Option<Node<'tree>> {
        let receiver = unparenthesized(receiver)?;
        if receiver.kind() != "identifier" {
            return self.constructor(receiver, false).then_some(receiver);
        }
        let statement = std::iter::successors(call.parent(), |node| node.parent())
            .take_while(|node| node.kind() != "func_literal")
            .find(|node| {
                node.parent()
                    .is_some_and(|parent| parent.kind() == "statement_list")
            })?;
        if !matches!(
            statement.kind(),
            "expression_statement"
                | "return_statement"
                | "assignment_statement"
                | "short_var_declaration"
                | "var_declaration"
                | "defer_statement"
                | "go_statement"
        ) {
            return None;
        }
        let mut sought = text(receiver, self.source);
        for prior in std::iter::successors(statement.prev_named_sibling(), |node| {
            node.prev_named_sibling()
        }) {
            let Some((explicit, value)) = self.local_declaration(prior, sought) else {
                continue;
            };
            if let Some(ty) = explicit {
                return self.parser_type(ty, true).then_some(ty);
            }
            let value = unparenthesized(value?)?;
            if value.kind() == "identifier" {
                sought = text(value, self.source);
                continue;
            }
            return self.constructor(value, true).then_some(value);
        }

        // A parameter is visible from the function body itself. An enclosing
        // conditional or loop can introduce a different binding in a nested block.
        let block = statement.parent()?.parent()?;
        let function = block.parent()?;
        if !matches!(
            function.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) || function.child_by_field_name("body") != Some(block)
        {
            return None;
        }
        children(function.child_by_field_name("parameters")?)
            .filter(|decl| decl.kind() == "parameter_declaration")
            .find_map(|decl| {
                let mut cursor = decl.walk();
                let ty = decl.child_by_field_name("type")?;
                let binds_name = decl
                    .children_by_field_name("name", &mut cursor)
                    .any(|name| text(name, self.source) == sought);
                (binds_name && self.parser_type(ty, true)).then_some(ty)
            })
    }

    fn local_declaration<'tree>(
        &self,
        statement: Node<'tree>,
        target: &str,
    ) -> Option<(Option<Node<'tree>>, Option<Node<'tree>>)> {
        match statement.kind() {
            "short_var_declaration" => {
                let left = statement.child_by_field_name("left")?;
                if !children(left)
                    .any(|name| name.kind() == "identifier" && text(name, self.source) == target)
                {
                    return None;
                }
                let value = single_child(left)
                    .and_then(|_| single_child(statement.child_by_field_name("right")?));
                Some((None, value))
            }
            "var_declaration" => descendants(statement)
                .filter(|node| {
                    node.kind() == "var_spec" && nearest_var_declaration(*node) == Some(statement)
                })
                .find_map(|spec| {
                    let mut cursor = spec.walk();
                    let names = spec
                        .children_by_field_name("name", &mut cursor)
                        .collect::<Vec<_>>();
                    if !names.iter().any(|name| text(*name, self.source) == target) {
                        return None;
                    }
                    let value = (names.len() == 1)
                        .then(|| spec.child_by_field_name("value").and_then(single_child))
                        .flatten();
                    Some((spec.child_by_field_name("type"), value))
                }),
            "const_declaration" | "type_declaration" => declaration_names(statement)
                .into_iter()
                .any(|name| text(name, self.source) == target)
                .then_some((None, None)),
            _ => None,
        }
    }

    fn constructor(&self, receiver: Node<'_>, allow_value_literal: bool) -> bool {
        if receiver.kind() == "call_expression" {
            if self.has_constructor
                && selector_call(receiver, self.alias, self.source) == Some("NewParser")
            {
                return true;
            }
            return self.builtin_new
                && receiver
                    .child_by_field_name("function")
                    .is_some_and(|function| {
                        function.kind() == "identifier" && text(function, self.source) == "new"
                    })
                && receiver
                    .child_by_field_name("arguments")
                    .and_then(single_child)
                    .is_some_and(|ty| self.parser_type(ty, false));
        }
        let literal = if receiver.kind() == "unary_expression"
            && receiver
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "&")
        {
            receiver
                .child_by_field_name("operand")
                .and_then(unparenthesized)
        } else {
            allow_value_literal.then_some(receiver)
        };
        literal
            .filter(|value| value.kind() == "composite_literal")
            .and_then(|value| value.child_by_field_name("type"))
            .is_some_and(|ty| self.parser_type(ty, false))
    }

    fn parser_type(&self, ty: Node<'_>, allow_pointer: bool) -> bool {
        let ty = unparenthesized(ty);
        let ty = ty.and_then(|ty| {
            if allow_pointer && ty.kind() == "pointer_type" {
                single_child(ty).and_then(unparenthesized)
            } else {
                Some(ty)
            }
        });
        ty.is_some_and(|ty| {
            matches!(ty.kind(), "qualified_type" | "selector_expression")
                && ty
                    .child_by_field_name("package")
                    .or_else(|| ty.child_by_field_name("operand"))
                    .is_some_and(|package| text(package, self.source) == self.alias)
                && ty
                    .child_by_field_name("name")
                    .or_else(|| ty.child_by_field_name("field"))
                    .is_some_and(|name| text(name, self.source) == "Parser")
        })
    }
}

fn nearest_var_declaration(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), |node| node.parent())
        .find(|node| node.kind() == "var_declaration")
}

fn single_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|part| !part.is_extra());
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}

fn unparenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(
        node.kind(),
        "parenthesized_expression" | "parenthesized_type"
    ) {
        node = single_child(node)?;
    }
    Some(node)
}

pub(super) fn findings(file: &File) -> Vec<AgentFinding> {
    if !file.source.contains("WithoutClaimsValidation") {
        return Vec::new();
    }
    let Some(alias) = package_alias(file, "github.com/golang-jwt/jwt/v5", "jwt") else {
        return Vec::new();
    };
    let source = &file.source;
    children(file.root())
        .filter(|item| {
            matches!(
                item.kind(),
                "function_declaration" | "method_declaration" | "var_declaration"
            )
        })
        .filter(|item| !local_names(*item, source).contains(alias))
        .flat_map(|item| descendants(item).flat_map(|call| options(call, alias, source)))
        .map(|(call, option)| {
            let mut finding = RULE.finding(
                location(&file.path, option, source),
                vec![location(&file.path, call, source)],
            );
            finding
                .meta
                .get_or_insert_with(Default::default)
                .insert("cwe".into(), serde_json::json!(["CWE-287"]));
            finding
        })
        .collect()
}

fn options<'t>(call: Node<'t>, alias: &str, source: &str) -> Vec<(Node<'t>, Node<'t>)> {
    let prefix = match selector_call(call, alias, source) {
        Some("NewParser") => 0,
        Some("Parse") => 2,
        Some("ParseWithClaims") => 3,
        _ => return Vec::new(),
    };
    arguments(call)
        .skip(prefix)
        .filter(|option| {
            selector_call(*option, alias, source) == Some("WithoutClaimsValidation")
                && arguments(*option).next().is_none()
        })
        .map(|option| (call, option))
        .collect()
}

fn arguments(call: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    call.child_by_field_name("arguments")
        .into_iter()
        .flat_map(children)
        .filter(|node| node.kind() != "comment")
}

fn selector_call<'s>(call: Node<'_>, alias: &str, source: &'s str) -> Option<&'s str> {
    if call.kind() != "call_expression" {
        return None;
    }
    let target = call.child_by_field_name("function")?;
    if target.kind() != "selector_expression"
        || text(target.child_by_field_name("operand")?, source) != alias
    {
        return None;
    }
    target
        .child_by_field_name("field")
        .map(|node| text(node, source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn unverified_calls_require_a_bound_jwt_parser() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"package example
import (
    legacy "github.com/dgrijalva/jwt-go"
    v4 "github.com/golang-jwt/jwt/v4"
    v5 "github.com/golang-jwt/jwt/v5"
)
func direct(input string, old legacy.Claims, current v5.Claims, previous v4.Claims) {
    _, _, _ = new(legacy.Parser).ParseUnverified(input, old) // expected
    _, _, _ = (&v5.Parser{}).ParseUnverified(input, current) // expected
    _, _, _ = v5.NewParser().ParseUnverified(input, current) // expected
    _, _, _ = v4.NewParser().ParseUnverified(input, previous) // expected
}
func locals(input string, current v5.Claims, parameter *v5.Parser) {
    parser := v5.NewParser()
    alias := parser
    _, _, _ = alias.ParseUnverified(input, current) // expected
    var typed *v5.Parser = parser
    _, _, _ = typed.ParseUnverified(input, current) // expected
    _, _, _ = parameter.ParseUnverified(input, current) // expected
    value := v5.Parser{}
    _, _, _ = value.ParseUnverified(input, current) // expected
}
func verified(input string, claims v5.Claims, key v5.Keyfunc) {
    _, _ = v5.NewParser().ParseWithClaims(input, claims, key)
    _, _ = new(v5.Parser).Parse(input, key)
}
type localParser struct{}
func (localParser) ParseUnverified(string, v5.Claims) (int, int, int) { return 0, 0, 0 }
type localFactory struct{}
func (localFactory) NewParser() localParser { return localParser{} }
func shadowedImport(input string, claims v5.Claims, v5 localFactory) {
    _, _, _ = v5.NewParser().ParseUnverified(input, claims)
}
func shadowedReceiver(input string, claims v5.Claims, p *v5.Parser) {
    if p := (localParser{}); true {
        _, _, _ = p.ParseUnverified(input, claims)
    }
}
func unrelatedParser(input string, claims v5.Claims, p localParser) {
    _, _, _ = p.ParseUnverified(input, claims)
}
func otherConstructor(input string, claims legacy.Claims, pick func() *legacy.Parser) {
    _, _, _ = pick().ParseUnverified(input, claims)
}
"#;
        let unrelated = r#"package unrelated
import jwt "example.invalid/package"
func use(input string, claims any) {
    value, _, _ := jwt.ParseUnverified(input, claims)
    _ = value
}
"#;
        let shadowed = r#"package shadowed
import jwt "github.com/dgrijalva/jwt-go"
func checked(input string, claims jwt.Claims) {
    _, _, _ = new(jwt.Parser).ParseUnverified(input, claims)
}
"#;
        for (path, text) in [
            ("supported/input.go", source),
            ("unrelated/input.go", unrelated),
            ("shadowed/input.go", shadowed),
            (
                "shadowed/sibling.go",
                "package shadowed\nfunc new(p any) any { return p }\n",
            ),
        ] {
            let target = directory.path().join(path);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(target, text).unwrap();
        }
        let paths = [
            "supported/input.go",
            "unrelated/input.go",
            "shadowed/input.go",
        ]
        .map(str::to_owned);
        let reported = run_framework_checks(directory.path(), &paths)
            .into_iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(UNVERIFIED.id))
            .collect::<Vec<_>>();
        let expected = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("// expected"))
            .map(|(index, _)| index as u32 + 1)
            .collect::<Vec<_>>();
        assert_eq!(
            reported
                .iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            expected,
        );
        assert!(reported
            .iter()
            .all(|hit| hit.location.path == "supported/input.go"));
    }
}
