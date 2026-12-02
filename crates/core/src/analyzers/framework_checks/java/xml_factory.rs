mod flow;
mod static_fields;

use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, containing, descendants, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-xxe-unconfigured-parser",
    category: "security",
    subcategories: &["injection.xml"],
    title: "JAXP factory creates an XML processor without external access restrictions",
    message: "Establish the factory's DTD and external resource restrictions before creating a processor for untrusted XML. Use the settings supported by this factory and fail closed if they cannot be applied.",
    reference: "https://docs.oracle.com/en/java/javase/25/security/java-api-xml-processing-jaxp-security-guide.html",
};

const DOM: &str = "javax.xml.parsers.DocumentBuilderFactory";
const SAX: &str = "javax.xml.parsers.SAXParserFactory";
const STAX: &str = "javax.xml.stream.XMLInputFactory";
const TRANSFORMER: &str = "javax.xml.transform.TransformerFactory";
const CONSTANTS: &str = "javax.xml.XMLConstants";

#[derive(Clone, Copy)]
enum Family {
    Document,
    Sax,
    Stream,
    Transformer,
}

impl Family {
    fn classify(java: &Java<'_>, class: Node<'_>, method: &str) -> Option<Self> {
        let name = java.text(class);
        [
            (DOM, Self::Document),
            (SAX, Self::Sax),
            (STAX, Self::Stream),
            (TRANSFORMER, Self::Transformer),
        ]
        .into_iter()
        .find_map(|(owner, family)| {
            let factory = matches!(method, "newInstance" | "newDefaultInstance")
                || matches!(family, Self::Stream)
                    && matches!(method, "newFactory" | "newDefaultFactory");
            (factory && java.resolves(name, owner)).then_some(family)
        })
    }

    fn creates(self, method: &str) -> bool {
        match self {
            Self::Document => method == "newDocumentBuilder",
            Self::Sax => method == "newSAXParser",
            Self::Stream => matches!(method, "createXMLStreamReader" | "createXMLEventReader"),
            Self::Transformer => matches!(method, "newTransformer" | "newTemplates"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Document => "DocumentBuilderFactory",
            Self::Sax => "SAXParserFactory",
            Self::Stream => "XMLInputFactory",
            Self::Transformer => "TransformerFactory",
        }
    }

    fn qualified(self) -> &'static str {
        match self {
            Self::Document => DOM,
            Self::Sax => SAX,
            Self::Stream => STAX,
            Self::Transformer => TRANSFORMER,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Setting {
    DisallowDoctype,
    ExternalDtd,
    ExternalStylesheet,
    GeneralEntities,
    ParameterEntities,
    LoadExternalDtd,
    SupportDtd,
    StreamEntities,
    SecureProcessing,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Value {
    Restricted,
    Allowed,
    Unresolved,
}

#[derive(Clone)]
struct Factory<'t> {
    family: Family,
    source: Node<'t>,
    settings: BTreeMap<Setting, (Value, Node<'t>)>,
    processor_created: bool,
}

impl<'t> Factory<'t> {
    fn protects(&self) -> bool {
        let get = |key| self.settings.get(&key).map(|(value, _)| *value);
        let restricted = |key| get(key) == Some(Value::Restricted);
        let secure_processing = restricted(Setting::SecureProcessing);
        let no_external = |key| match get(key) {
            Some(value) => value == Value::Restricted,
            None => secure_processing,
        };
        match self.family {
            Family::Document | Family::Sax => {
                restricted(Setting::DisallowDoctype)
                    || no_external(Setting::ExternalDtd)
                    || restricted(Setting::GeneralEntities)
                        && restricted(Setting::ParameterEntities)
                        && restricted(Setting::LoadExternalDtd)
            }
            Family::Stream => restricted(Setting::SupportDtd) || no_external(Setting::ExternalDtd),
            Family::Transformer => {
                no_external(Setting::ExternalDtd) && no_external(Setting::ExternalStylesheet)
            }
        }
    }

    fn explicit_setting(&self) -> Option<Node<'t>> {
        if self.processor_created || self.protects() {
            return None;
        }
        self.settings
            .values()
            .filter_map(|(value, site)| (*value == Value::Allowed).then_some(*site))
            .max_by_key(|site| site.start_byte())
    }
}

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if ![
        "DocumentBuilderFactory",
        "SAXParserFactory",
        "XMLInputFactory",
        "TransformerFactory",
    ]
    .iter()
    .any(|class| java.source.contains(class))
    {
        return Vec::new();
    }
    let mut findings = BTreeMap::new();
    let field_states = static_fields::summaries(java, types, &mut findings);
    for node in descendants(java.root).filter(|node| {
        matches!(
            node.kind(),
            "method_declaration" | "constructor_declaration" | "static_initializer"
        )
    }) {
        if let Some(body) = node
            .child_by_field_name("body")
            .or_else(|| children(node).find(|child| child.kind() == "block"))
        {
            let mut analyzer = flow::Analyzer {
                java,
                findings: &mut findings,
            };
            let mut state = (node.kind() != "static_initializer")
                .then(|| containing(node, "class_declaration"))
                .flatten()
                .and_then(|class| field_states.get(&class.start_byte()))
                .cloned()
                .unwrap_or_default();
            if analyzer.statement(body, &mut state) {
                analyzer.finish(&state);
            }
        }
    }
    findings.into_values().collect()
}

fn setting(
    java: &Java<'_>,
    family: Family,
    method: &str,
    key: Node<'_>,
    value: Node<'_>,
) -> Option<(Setting, Value)> {
    let literal = literal(java, key);
    let bool_value = boolean(java, value);
    let restriction = |when| match bool_value {
        Some(value) if value == when => Value::Restricted,
        Some(_) => Value::Allowed,
        None => Value::Unresolved,
    };
    if method == "setFeature" && !matches!(family, Family::Stream) {
        if literal == Some("http://javax.xml.XMLConstants/feature/secure-processing")
            || constant(java, key, CONSTANTS, "FEATURE_SECURE_PROCESSING")
        {
            return Some((Setting::SecureProcessing, restriction(true)));
        }
        if matches!(family, Family::Document | Family::Sax) {
            let (key, when) = match literal? {
                "http://apache.org/xml/features/disallow-doctype-decl" => {
                    (Setting::DisallowDoctype, true)
                }
                "http://xml.org/sax/features/external-general-entities" => {
                    (Setting::GeneralEntities, false)
                }
                "http://xml.org/sax/features/external-parameter-entities" => {
                    (Setting::ParameterEntities, false)
                }
                "http://apache.org/xml/features/nonvalidating/load-external-dtd" => {
                    (Setting::LoadExternalDtd, false)
                }
                _ => return None,
            };
            return Some((key, restriction(when)));
        }
    }
    if method == "setProperty" && matches!(family, Family::Stream) {
        if literal == Some("javax.xml.stream.supportDTD")
            || constant(java, key, STAX, "SUPPORT_DTD")
        {
            return Some((Setting::SupportDtd, restriction(false)));
        }
        if literal == Some("javax.xml.stream.isSupportingExternalEntities")
            || constant(java, key, STAX, "IS_SUPPORTING_EXTERNAL_ENTITIES")
        {
            return Some((Setting::StreamEntities, restriction(false)));
        }
    }
    if matches!(
        (family, method),
        (Family::Document | Family::Transformer, "setAttribute") | (Family::Stream, "setProperty")
    ) {
        let setting = if literal == Some("http://javax.xml.XMLConstants/property/accessExternalDTD")
            || constant(java, key, CONSTANTS, "ACCESS_EXTERNAL_DTD")
        {
            Setting::ExternalDtd
        } else if matches!(family, Family::Transformer)
            && (literal == Some("http://javax.xml.XMLConstants/property/accessExternalStylesheet")
                || constant(java, key, CONSTANTS, "ACCESS_EXTERNAL_STYLESHEET"))
        {
            Setting::ExternalStylesheet
        } else {
            return None;
        };
        let access = match self::literal(java, value) {
            Some(value) if value.trim().is_empty() => Value::Restricted,
            Some(_) => Value::Allowed,
            None => Value::Unresolved,
        };
        return Some((setting, access));
    }
    None
}

fn literal<'a>(java: &Java<'a>, node: Node<'_>) -> Option<&'a str> {
    let node = unwrapped(node)?;
    if node.kind() != "string_literal" {
        return None;
    }
    let value = java.text(node).strip_prefix('"')?.strip_suffix('"')?;
    (!value.contains('\\')).then_some(value)
}

fn boolean(java: &Java<'_>, node: Node<'_>) -> Option<bool> {
    let node = unwrapped(node)?;
    match node.kind() {
        "true" => Some(true),
        "false" => Some(false),
        _ if constant(java, node, "java.lang.Boolean", "TRUE") => Some(true),
        _ if constant(java, node, "java.lang.Boolean", "FALSE") => Some(false),
        _ => None,
    }
}

fn constant(java: &Java<'_>, node: Node<'_>, owner: &str, member: &str) -> bool {
    let Some(node) = unwrapped(node) else {
        return false;
    };
    if node.kind() == "field_access" && java.field(node, "field") == Some(member) {
        return java.field(node, "object").is_some_and(|object| {
            java.resolves(object, owner)
                || owner == "java.lang.Boolean"
                    && object == "Boolean"
                    && !java.imports.contains_key(object)
        });
    }
    if node.kind() != "identifier" || java.text(node) != member {
        return false;
    }
    children(java.root)
        .filter(|node| node.kind() == "import_declaration")
        .filter_map(|node| java.import_name(node).strip_prefix("static "))
        .any(|import| {
            import
                .rsplit_once('.')
                .is_some_and(|(class, name)| class == owner && (name == "*" || name == member))
        })
}

fn unwrapped(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).find(|child| !child.is_extra())?;
    }
    Some(node)
}
