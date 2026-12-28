use std::{collections::HashSet, path::Path};

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::names::{identifier, Names};
use super::{
    binding_initializer, binding_type, children, descendants, enclosing_method, expression_field,
    is_trivia, local_receiver, location, member_owner, sole_child, strip_parens, text, Rule,
};

const DOCUMENT: Rule = Rule {
    id: "csharp-xml-document-external-resolver",
    category: "security",
    subcategories: &["injection.xml"],
    title: "XmlDocument loads input with an external XML resolver configured",
    message: "Use a null XML resolver when the document does not require external resources.",
    reference: "https://learn.microsoft.com/dotnet/api/system.xml.xmldocument.xmlresolver",
};

const READER: Rule = Rule {
    id: "csharp-xml-reader-external-dtd-resolution",
    title: "XmlReader is created with DTD parsing and an external resolver enabled",
    message: "Prohibit DTD processing or use a null resolver unless this reader needs external XML resources.",
    reference: "https://learn.microsoft.com/dotnet/api/system.xml.xmlreadersettings.xmlresolver",
    ..DOCUMENT
};

const TEXT_READER: Rule = Rule {
    id: "csharp-xml-text-reader-external-dtd-resolution",
    title: "XmlTextReader reads with DTD parsing and an external resolver enabled",
    reference: "https://learn.microsoft.com/dotnet/api/system.xml.xmltextreader.dtdprocessing",
    ..READER
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 3] =
    [&DOCUMENT, &READER, &TEXT_READER];

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("XmlUrlResolver") || !source.contains("XmlResolver") {
        return Vec::new();
    }
    let xml = Names::in_directory("System.Xml", workspace, Path::new(path), tree, source);
    let io = source
        .contains("StringReader")
        .then(|| Names::in_directory("System.IO", workspace, Path::new(path), tree, source));
    descendants(tree)
        .filter(|node| node.kind() == "invocation_expression")
        .filter_map(|call| {
            let (rule, method, assignment) = inspect_call(call, source, &xml, io.as_ref())?;
            let mut anchor = location(path, call, source);
            anchor.snippet = method.into();
            let mut related = Vec::new();
            for (name, node) in [
                ("XmlResolver sets XmlUrlResolver", assignment.resolver),
                ("The DTD setting permits parsing", assignment.dtd),
            ] {
                if let Some(node) = node {
                    let mut evidence = location(path, node, source);
                    evidence.snippet = name.into();
                    related.push(evidence);
                }
            }
            Some(rule.finding(anchor, related))
        })
        .collect()
}

fn inspect_call<'tree, 'source>(
    call: Node<'tree>,
    source: &'source str,
    xml: &Names,
    io: Option<&Names>,
) -> Option<(&'static Rule, &'source str, Settings<'tree>)> {
    let function = call.child_by_field_name("function")?;
    let method = text(function.child_by_field_name("name")?, source);
    let owner = strip_parens(member_owner(function, method, source)?);
    let args = arguments(call)?;
    let (rule, receiver, ty, needs_dtd) = match (method, args.as_slice()) {
        ("Load" | "LoadXml", [input]) if string_input(*input, source) => {
            (&DOCUMENT, owner, "XmlDocument", false)
        }
        ("Read", []) => (&TEXT_READER, owner, "XmlTextReader", true),
        ("Create", [input, settings])
            if xml.resolves(owner, source, &["XmlReader"], true)
                && (string_input(*input, source) || string_reader(*input, source, io)) =>
        {
            (&READER, *settings, "XmlReaderSettings", true)
        }
        _ => return None,
    };
    let state = settings_at(call, receiver, source, xml, ty)?;
    (state.resolver.is_some() && (!needs_dtd || state.dtd.is_some()))
        .then_some((rule, method, state))
}

#[derive(Default)]
struct Settings<'tree> {
    resolver: Option<Node<'tree>>,
    dtd: Option<Node<'tree>>,
}

impl<'tree> Settings<'tree> {
    fn apply(
        &mut self,
        property: &str,
        value: Node<'tree>,
        site: Node<'tree>,
        source: &str,
        xml: &Names,
    ) {
        match property {
            "XmlResolver" => {
                self.resolver = xml
                    .new_type(value, source, &["XmlUrlResolver"])
                    .filter(|_| arguments(value).is_some_and(|args| args.is_empty()))
                    .map(|_| site);
            }
            "DtdProcessing" => {
                self.dtd = member_owner(value, "Parse", source)
                    .filter(|owner| xml.resolves(*owner, source, &["DtdProcessing"], true))
                    .map(|_| site);
            }
            "ProhibitDtd" => {
                self.dtd = (value.kind() == "boolean_literal" && text(value, source) == "false")
                    .then_some(site);
            }
            _ => {}
        }
    }
}

fn settings_at<'tree>(
    call: Node<'tree>,
    receiver: Node<'tree>,
    source: &str,
    xml: &Names,
    ty: &str,
) -> Option<Settings<'tree>> {
    let binding = local_receiver(receiver, source)?;
    let declared_type = binding_type(binding)?;
    if declared_type.kind() != "implicit_type" && !xml.resolves(declared_type, source, &[ty], false)
    {
        return None;
    }
    let object = binding_initializer(binding)?;
    xml.new_type(object, source, &[ty])?;
    let method = enclosing_method(call)?;
    let body = method
        .child_by_field_name("body")
        .filter(|node| node.kind() == "block")?;
    let use_statement = body_statement(call, body)?;
    let declare = body_statement(binding, body)?;
    if !direct_use(call, use_statement)
        || declare == use_statement
        || declared_binding(declare) != Some(binding)
    {
        return None;
    }
    let name = identifier(receiver, source);
    if descendants(method)
        .any(|node| node.kind() == "local_function_statement" && mentions(node, name, source))
    {
        return None;
    }
    let mut state = Settings::default();
    if let Some(init) = object.child_by_field_name("initializer") {
        let mut seen = HashSet::new();
        for property in children(init).filter(|item| !is_trivia(item)) {
            let (key, value) = assignment(property)?;
            if key.kind() != "identifier" || !seen.insert(identifier(key, source)) {
                return None;
            }
            state.apply(identifier(key, source), value, property, source, xml);
        }
    }
    for statement in children(body)
        .skip_while(|statement| statement.start_byte() <= declare.start_byte())
        .take_while(|statement| statement.start_byte() < use_statement.start_byte())
    {
        if !is_trivia(&statement)
            && !matches!(
                statement.kind(),
                "local_declaration_statement" | "expression_statement"
            )
        {
            return None;
        }
        if !mentions(statement, name, source) {
            continue;
        }
        if statement.kind() != "expression_statement" {
            return None;
        }
        let write = sole_child(statement)?;
        let (left, value) = assignment(write)?;
        if left.kind() != "member_access_expression" || mentions(value, name, source) {
            return None;
        }
        let target = left.child_by_field_name("expression")?;
        if target.kind() != "identifier" || identifier(target, source) != name {
            return None;
        }
        let property = identifier(left.child_by_field_name("name")?, source);
        state.apply(property, value, write, source, xml);
    }
    Some(state)
}

fn body_statement<'tree>(node: Node<'tree>, body: Node<'tree>) -> Option<Node<'tree>> {
    std::iter::successors(Some(node), Node::parent).find(|item| item.parent() == Some(body))
}

fn direct_use(call: Node<'_>, statement: Node<'_>) -> bool {
    match statement.kind() {
        "expression_statement" | "return_statement" => sole_child(statement) == Some(call),
        "local_declaration_statement" => {
            declared_binding(statement).and_then(binding_initializer) == Some(call)
        }
        "while_statement" | "if_statement" => {
            expression_field(statement, "condition") == Some(call)
        }
        _ => false,
    }
}

fn declared_binding(statement: Node<'_>) -> Option<Node<'_>> {
    let declaration = sole_child(statement).filter(|node| node.kind() == "variable_declaration")?;
    let mut bindings = children(declaration).filter(|node| node.kind() == "variable_declarator");
    let binding = bindings.next()?;
    bindings.next().is_none().then_some(binding)
}

fn mentions(node: Node<'_>, name: &str, source: &str) -> bool {
    descendants(node).any(|item| item.kind() == "identifier" && identifier(item, source) == name)
}

fn assignment(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "assignment_expression" || node.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        expression_field(node, "right")?,
    ))
}

fn arguments(call: Node<'_>) -> Option<Vec<Node<'_>>> {
    children(call.child_by_field_name("arguments")?)
        .filter(|argument| !is_trivia(argument))
        .map(|argument| {
            if argument.kind() != "argument" || argument.child_by_field_name("name").is_some() {
                return None;
            }
            sole_child(argument).map(strip_parens)
        })
        .collect()
}

fn string_input(input: Node<'_>, source: &str) -> bool {
    input.kind() == "string_literal"
        || local_receiver(input, source)
            .and_then(binding_type)
            .is_some_and(|ty| ty.kind() == "predefined_type" && text(ty, source) == "string")
}

fn string_reader(input: Node<'_>, source: &str, io: Option<&Names>) -> bool {
    let creation = if input.kind() == "object_creation_expression" {
        Some(input)
    } else {
        local_receiver(input, source).and_then(binding_initializer)
    };
    creation
        .zip(io)
        .is_some_and(|(node, io)| io.new_type(node, source, &["StringReader"]).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn binds_winning_direct_settings_to_the_consuming_reader() {
        let source = r#"using System.IO;
using System.Xml;
class Example {
    void Parse() {
        var configured = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        configured.Load("sample.xml");
        var settings = new XmlReaderSettings();
        settings.XmlResolver = new XmlUrlResolver();
        settings.DtdProcessing = DtdProcessing.Parse;
        using var text = new StringReader("<sample />");
        using var xml = XmlReader.Create(text, settings);
        var legacy = new XmlTextReader(text);
        legacy.XmlResolver = new XmlUrlResolver();
        legacy.DtdProcessing = DtdProcessing.Parse;
        while (legacy.Read()) {
            Note();
        }
    }
    void LegacySwitchOverridesDtdSetting() {
        var settings = new XmlReaderSettings();
        settings.XmlResolver = new XmlUrlResolver();
        settings.DtdProcessing = DtdProcessing.Prohibit;
        settings.ProhibitDtd = false;
        using var xml = XmlReader.Create(new StringReader("<sample />"), settings);
    }
    void Quiet(bool legacySwitch) {
        var settings = new XmlReaderSettings();
        settings.XmlResolver = new XmlUrlResolver();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.ProhibitDtd = legacySwitch;
        using var xml = XmlReader.Create(new StringReader("<sample />"), settings);
        var document = new XmlDocument();
        document.XmlResolver = new XmlUrlResolver();
        Reset(document);
        document.LoadXml("<sample />");
    }
    void DependsOnTheBuild() {
        var settings = new XmlReaderSettings();
        settings.XmlResolver = new XmlUrlResolver();
#if LEGACY
        settings.DtdProcessing = DtdProcessing.Parse;
#else
        settings.DtdProcessing = DtdProcessing.Prohibit;
#endif
        using var xml = XmlReader.Create(new StringReader("<sample />"), settings);
    }
    void LocalFunctionCanReset() {
        var document = new XmlDocument();
        document.XmlResolver = new XmlUrlResolver();
        SetNull();
        document.LoadXml("<sample />");
        void SetNull() {
            document.XmlResolver = null;
        }
    }
    void AssignmentCanBeSkipped(bool condition) {
        var document = new XmlDocument();
        if (condition) goto After;
        document.XmlResolver = new XmlUrlResolver();
    After:
        Note();
        document.LoadXml("<sample />");
    }
}"#;
        let root = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let results: Vec<_> = inspect(root.path(), "Fixture.cs", source, tree.root_node())
            .into_iter()
            .map(|finding| {
                (
                    finding.source.rule_id.unwrap(),
                    finding.related_locations.unwrap().len(),
                )
            })
            .collect();
        assert_eq!(
            results,
            [
                (DOCUMENT.id.to_owned(), 1),
                (READER.id.to_owned(), 2),
                (TEXT_READER.id.to_owned(), 2),
                (READER.id.to_owned(), 2),
            ]
        );
    }
}
