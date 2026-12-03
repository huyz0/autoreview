use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    super::{children, class_members, containing, descendants, jdk, modifiers, Hierarchy, Java},
    constant,
    flow::{Analyzer, State},
    literal, setting, Family, CONSTANTS,
};

pub(super) fn summaries<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    findings: &mut BTreeMap<usize, AgentFinding>,
) -> BTreeMap<usize, State<'t>> {
    descendants(java.root)
        .filter(|class| class.kind() == "class_declaration")
        .filter_map(|class| {
            let state = summarize(java, types, class, findings)?;
            Some((class.start_byte(), state))
        })
        .collect()
}

fn summarize<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    class: Node<'t>,
    findings: &mut BTreeMap<usize, AgentFinding>,
) -> Option<State<'t>> {
    if class.child_by_field_name("superclass").is_some()
        || class.child_by_field_name("interfaces").is_some()
    {
        return None;
    }
    let declared = class_members(class)
        .filter(|field| is_static_field(*field))
        .flat_map(|field| {
            let private = modifiers(field).any(|token| token.kind() == "private");
            children(field)
                .filter(|item| item.kind() == "variable_declarator")
                .map(move |binding| (field, binding, private))
        })
        .collect::<Vec<_>>();
    let mut fields = BTreeMap::new();
    for &(field, binding, private) in &declared {
        if !private {
            continue;
        }
        if let Some((name, family)) = familiar_factory(java, types, field, binding) {
            if stays_local(java, class, name, family) {
                fields.insert(java.text(name), (binding, family));
            }
        }
    }
    if fields.is_empty() {
        return None;
    }

    // An arbitrary initializer can reenter a method before all static fields are configured.
    if declared.iter().any(|(_, binding, _)| {
        binding
            .child_by_field_name("value")
            .is_some_and(|initializer| {
                !fields.values().any(|(known, _)| known == binding)
                    && std::iter::once(initializer)
                        .chain(descendants(initializer))
                        .any(|node| {
                            matches!(
                                node.kind(),
                                "method_invocation" | "object_creation_expression" | "field_access"
                            )
                        })
            })
    }) {
        return None;
    }

    let mut provisional = BTreeMap::new();
    let mut analyzer = Analyzer {
        java,
        findings: &mut provisional,
    };
    let mut state = State::default();
    for member in class_members(class) {
        if is_static_field(member) {
            for (binding, _) in fields
                .values()
                .filter(|(binding, _)| binding.parent() == Some(member))
            {
                analyzer.seed_field(*binding, &mut state);
            }
        } else if member.kind() == "static_initializer" {
            let body = children(member).find(|node| node.kind() == "block")?;
            if !initializer_is_closed(java, types, body, &fields)
                || !analyzer.statement(body, &mut state)
            {
                return None;
            }
        }
    }
    state.retain_seed_fields(fields.values().map(|(binding, _)| binding.start_byte()));
    for (site, finding) in provisional {
        findings.entry(site).or_insert(finding);
    }
    Some(state)
}

fn is_static_field(field: Node<'_>) -> bool {
    field.kind() == "field_declaration" && modifiers(field).any(|token| token.kind() == "static")
}

fn familiar_factory<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    field: Node<'t>,
    binding: Node<'t>,
) -> Option<(Node<'t>, Family)> {
    let value = binding.child_by_field_name("value")?;
    if value.kind() != "method_invocation" || value.has_error() {
        return None;
    }
    let receiver = value.child_by_field_name("object")?;
    let family = Family::classify(java, receiver, java.field(value, "name")?)?;
    if !matches!(family, Family::Document | Family::Sax)
        || children(value.child_by_field_name("arguments")?).any(|argument| !argument.is_extra())
        || !jdk::standard_receiver(java, types, receiver, family.qualified())
        || !jdk::type_name_is(
            java,
            types,
            field.child_by_field_name("type")?,
            family.qualified(),
        )
    {
        return None;
    }
    Some((binding.child_by_field_name("name")?, family))
}

fn stays_local<'t>(java: &Java<'t>, class: Node<'t>, name: Node<'t>, family: Family) -> bool {
    descendants(class)
        .filter(|node| node.kind() == "identifier" && java.text(*node) == java.text(name))
        .all(|reference| {
            if reference == name {
                return true;
            }
            if reference.start_byte() < name.start_byte()
                || containing(reference, "class_declaration") != Some(class)
            {
                return false;
            }
            let Some(call) = reference.parent() else {
                return false;
            };
            let in_initializer = containing(reference, "static_initializer").is_some();
            call.kind() == "method_invocation"
                && call.child_by_field_name("object") == Some(reference)
                && is_initializer_call(java, family, call)
                && (in_initializer
                    || java
                        .field(call, "name")
                        .is_some_and(|method| family.creates(method)))
        })
}

fn initializer_is_closed<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    body: Node<'t>,
    fields: &BTreeMap<&str, (Node<'t>, Family)>,
) -> bool {
    descendants(body).all(|node| match node.kind() {
        "method_invocation" => node
            .child_by_field_name("object")
            .filter(|receiver| receiver.kind() == "identifier")
            .and_then(|receiver| fields.get(java.text(receiver)))
            .is_some_and(|(_, family)| is_initializer_call(java, *family, node)),
        "field_access" => {
            node.parent().is_some_and(|parent| {
                parent.kind() == "field_access"
                    && parent.child_by_field_name("object") == Some(node)
            }) || ["ACCESS_EXTERNAL_DTD", "FEATURE_SECURE_PROCESSING"]
                .into_iter()
                .any(|member| constant(java, node, CONSTANTS, member))
        }
        "object_creation_expression" => {
            node.parent()
                .is_some_and(|parent| parent.kind() == "throw_statement")
                && node.child_by_field_name("type").is_some_and(|ty| {
                    jdk::type_name_is(java, types, ty, "java.lang.ExceptionInInitializerError")
                })
        }
        _ => true,
    })
}

fn is_initializer_call(java: &Java<'_>, family: Family, call: Node<'_>) -> bool {
    let Some(method) = java.field(call, "name") else {
        return false;
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let args = children(args)
        .filter(|arg| !arg.is_extra())
        .collect::<Vec<_>>();
    match args.as_slice() {
        [] => family.creates(method),
        [key, value] => {
            setting(java, family, method, *key, *value).is_some()
                || method == "setFeature"
                    && literal(java, *key).is_some()
                    && matches!(value.kind(), "true" | "false")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::RULE;

    #[test]
    fn jaxp_private_static_factories_are_checked_after_ordered_initialization() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;

class DomDefault {
    private static final DocumentBuilderFactory FACTORY = DocumentBuilderFactory.newDefaultInstance();
    static DocumentBuilder parser() throws ParserConfigurationException {
        return FACTORY.newDocumentBuilder(); // report
    }
}
class SaxSafe {
    private static SAXParserFactory FACTORY = SAXParserFactory.newInstance();
    static {
        try {
            FACTORY.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        } catch (Exception failure) {
            throw new ExceptionInInitializerError(failure);
        }
    }
    static SAXParser parser() throws Exception { return FACTORY.newSAXParser(); }
}
class DomOverride {
    private static DocumentBuilderFactory FACTORY = DocumentBuilderFactory.newInstance();
    static { FACTORY.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, ""); }
    static { FACTORY.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "file"); }
    static DocumentBuilder parser() throws Exception {
        return FACTORY.newDocumentBuilder(); // report
    }
}
class DomEscaped {
    private static DocumentBuilderFactory FACTORY = DocumentBuilderFactory.newInstance();
    static DocumentBuilderFactory raw() { return FACTORY; }
    static DocumentBuilder parser() throws Exception { return FACTORY.newDocumentBuilder(); }
}
class DomReplaced {
    private static DocumentBuilderFactory FACTORY = DocumentBuilderFactory.newInstance();
    static void change(DocumentBuilderFactory replacement) { FACTORY = replacement; }
    static DocumentBuilder parser() throws Exception { return FACTORY.newDocumentBuilder(); }
}
class DomReentrant {
    private static DocumentBuilderFactory FACTORY = DocumentBuilderFactory.newInstance();
    static { configure(); }
    static void configure() throws Exception {
        FACTORY.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    }
    static DocumentBuilder parser() throws Exception { return FACTORY.newDocumentBuilder(); }
}
class SaxUnclosed {
    private static final SAXParserFactory FACTORY = SAXParserFactory.newDefaultInstance();
    static SAXParser parser() throws Exception {
        return FACTORY.newSAXParser(); // report
    }
}
"#;
        std::fs::write(directory.path().join("FactoryFixture.java"), source).unwrap();
        let findings =
            crate::run_framework_checks(directory.path(), &["FactoryFixture.java".into()]);
        let actual: Vec<_> = findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.related_locations.as_ref().unwrap().len(),
                )
            })
            .collect();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("// report"))
            .zip([1, 2, 1])
            .map(|((offset, _), evidence)| (offset as u32 + 1, evidence))
            .collect();
        assert_eq!(actual, expected);
    }
}
