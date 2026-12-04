use std::collections::HashMap;

use autoreview_langsupport::Language;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Severity};
use tree_sitter::Node;

use super::{children, descendants, location, text, Rule};

pub(super) const GO: Rule = Rule {
    id: "go-unreferenced-package-declaration",
    category: "design",
    subcategories: &["code-quality.dead-code"],
    title: "Unreferenced package-private declaration",
    message: "No reference to this declaration was found in the parsed Go files of its package. Check whether a caller is missing or the declaration can be removed.",
    reference: "https://go.dev/ref/spec#Exported_identifiers",
};

pub(super) const JAVA_METHOD: Rule = Rule {
    id: "unused-private-method",
    title: "Unreferenced private Java method",
    message: "No source reference to this private method was found outside its declaration. Verify that framework or reflective callers do not use it before removal.",
    reference: "https://docs.oracle.com/javase/specs/jls/se25/html/jls-6.html#jls-6.6.1",
    ..GO
};

pub(super) const JAVA_TYPE: Rule = Rule {
    id: "java-unreferenced-private-type",
    title: "Unreferenced private Java type",
    message: "No source reference to this private nested type was found outside its declaration. Verify that configuration or reflection does not instantiate it before removal.",
    ..JAVA_METHOD
};

pub(super) const TYPESCRIPT: Rule = Rule {
    id: "typescript-unreferenced-module-declaration",
    title: "Unreferenced module-local TypeScript declaration",
    message: "This module-local function or type is neither exported nor referenced outside its declaration. Check whether a caller is missing or it can be removed.",
    reference: "https://www.typescriptlang.org/docs/handbook/2/modules.html",
    ..GO
};

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    language: Language,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let declarations: Vec<_> = match language {
        Language::Java => descendants(root)
            .filter_map(|node| java_rule(node, source).map(|rule| (node, rule)))
            .collect(),
        Language::TypeScript | Language::Tsx if typescript_module(path, root) => children(root)
            .filter(|node| {
                matches!(
                    node.kind(),
                    "function_declaration" | "type_alias_declaration" | "interface_declaration"
                )
            })
            .map(|node| (node, &TYPESCRIPT))
            .collect(),
        _ => return Vec::new(),
    };
    if declarations.is_empty() {
        return Vec::new();
    }
    if let Some(site) = opaque_reference(language, source, root) {
        let mut rules: Vec<_> = declarations.iter().map(|(_, rule)| rule.id).collect();
        rules.sort_unstable();
        rules.dedup();
        coverage.extend(rules.into_iter().map(|rule| AnalysisCoverageIssue {
            analyzer: "autoreview-frameworks".into(),
            scope: "rule".into(),
            rule: Some(rule.into()),
            reason: "declaration_references_unresolved".into(),
            path: Some(path.into()),
            line: Some(site.start_position().row as u32 + 1),
            detail: format!(
                "{path} contains a dynamic lookup that can reference declarations by name"
            ),
        }));
        return Vec::new();
    }
    let mut references = References::default();
    references.add(path, source, root);
    declarations
        .into_iter()
        .filter_map(|(node, rule)| references.finding(rule, path, source, node))
        .collect()
}

fn java_rule(node: Node<'_>, source: &str) -> Option<&'static Rule> {
    let rule = match node.kind() {
        "method_declaration" => &JAVA_METHOD,
        "class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration" => &JAVA_TYPE,
        _ => return None,
    };
    let name = text(node.child_by_field_name("name")?, source);
    if [
        "readObject",
        "readObjectNoData",
        "writeObject",
        "readResolve",
        "writeReplace",
    ]
    .contains(&name)
    {
        return None;
    }
    let modifiers = modifiers(node)?;
    if !modifiers
        .children(&mut modifiers.walk())
        .any(|part| part.kind() == "private")
        || modifiers
            .children(&mut modifiers.walk())
            .any(|part| part.kind() == "native")
        || std::iter::successors(Some(node), |node| node.parent()).any(annotated)
    {
        return None;
    }
    Some(rule)
}

fn modifiers(node: Node<'_>) -> Option<Node<'_>> {
    children(node).find(|part| part.kind() == "modifiers")
}

fn annotated(node: Node<'_>) -> bool {
    modifiers(node).is_some_and(|node| {
        children(node).any(|part| matches!(part.kind(), "annotation" | "marker_annotation"))
    })
}

fn opaque_reference<'t>(language: Language, source: &str, root: Node<'t>) -> Option<Node<'t>> {
    let names: &[&str] = match language {
        Language::Java => &[
            "getDeclaredMethod",
            "getDeclaredMethods",
            "getDeclaredClasses",
            "forName",
            "findStatic",
            "findVirtual",
            "findSpecial",
            "findMethod",
        ],
        _ => &["eval"],
    };
    descendants(root)
        .find(|node| node.kind() == "identifier" && names.contains(&text(*node, source)))
}

fn typescript_module(path: &str, root: Node<'_>) -> bool {
    ![".d.ts", ".d.mts", ".d.cts"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
        && children(root).any(|node| matches!(node.kind(), "import_statement" | "export_statement"))
}

#[derive(Default)]
pub(super) struct References<'a> {
    sites: HashMap<&'a str, Vec<(&'a str, usize)>>,
}

impl<'a> References<'a> {
    pub(super) fn add(&mut self, path: &'a str, source: &'a str, root: Node<'_>) {
        for node in descendants(root) {
            let value = match node.kind() {
                "identifier"
                | "type_identifier"
                | "field_identifier"
                | "property_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
                | "package_identifier"
                | "string_fragment" => text(node, source),
                _ => continue,
            };
            self.sites
                .entry(value)
                .or_default()
                .push((path, node.start_byte()));
        }
    }

    pub(super) fn finding(
        &self,
        rule: &Rule,
        path: &str,
        source: &str,
        node: Node<'_>,
    ) -> Option<AgentFinding> {
        let name = node.child_by_field_name("name")?;
        let value = text(name, source);
        let used = self.sites.get(value).is_some_and(|sites| {
            sites
                .iter()
                .any(|(file, offset)| *file != path || !node.byte_range().contains(offset))
        });
        if used {
            return None;
        }
        let mut finding = rule.finding(location(path, name, source), Vec::new());
        finding.title = format!("{} ({value})", rule.title);
        finding.severity = Severity::Low;
        finding.confidence = 0.75;
        Some(finding)
    }
}
