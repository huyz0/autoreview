use autoreview_schema::AgentFinding;
use roxmltree::Document;

use super::{mask_spans, source_lines, Rule, TOOL};

pub(super) const OUTPUT_ESCAPE_DISABLED: Rule = Rule {
    id: "jsf-output-text-escape-disabled",
    category: "security",
    subcategory: "output.html",
    tool: TOOL,
    title: "JSF outputText disables escaping for an expression value",
    reference: "https://jakarta.ee/specifications/faces/4.0/vdldoc/h/outputText.html",
    enabled_by: "JSF Facelets templates",
};

const HTML_NAMESPACES: [&str; 3] = [
    "jakarta.faces.html",
    "http://xmlns.jcp.org/jsf/html",
    "http://java.sun.com/jsf/html",
];

pub(super) fn inspect(path: &str, source: &str) -> Vec<AgentFinding> {
    if !source.contains("outputText") {
        return Vec::new();
    }
    let cleaned = mask_standard_doctype(source);
    let Ok(document) = Document::parse(cleaned.as_deref().unwrap_or(source)) else {
        return Vec::new();
    };

    document
        .descendants()
        .filter(|node| node.is_element())
        .filter_map(|node| {
            let name = node.tag_name();
            if name.name() != "outputText" || !HTML_NAMESPACES.contains(&name.namespace()?) {
                return None;
            }
            let unqualified = |name| {
                node.attributes()
                    .find(|attribute| attribute.namespace().is_none() && attribute.name() == name)
            };
            let escape = unqualified("escape")?;
            let value = unqualified("value")?;
            if !escape.value().eq_ignore_ascii_case("false") || !has_dynamic_expression(value.value()) {
                return None;
            }
            let span = node.range().start..escape.range().end.max(value.range().end);
            Some(OUTPUT_ESCAPE_DISABLED.finding(
                path,
                source_lines(source, &span),
                "JSF outputText escape=false",
                "Keep escaping enabled for expression values. Disable it only for content that has already been safely encoded or sanitized for the output context.".into(),
            ))
        })
        .collect()
}

fn mask_standard_doctype(source: &str) -> Option<String> {
    const DOCTYPE: &str = "<!DOCTYPE html>";
    let mut prefix = source.trim_start();
    if prefix.starts_with("<?xml ") {
        prefix = prefix.split_once("?>")?.1.trim_start();
    }
    if !prefix.starts_with(DOCTYPE) {
        return None;
    }
    let start = source.len() - prefix.len();
    // Keep the XML parser's DTD and entity-resolution defaults for all inputs.
    let range = start..start + DOCTYPE.len();
    String::from_utf8(mask_spans(source, std::slice::from_ref(&range))).ok()
}

fn has_dynamic_expression(value: &str) -> bool {
    let mut chars = value.char_indices().peekable();
    let mut dynamic = false;
    while let Some((_, character)) = chars.next() {
        if character == '\\' {
            chars.next_if(|(_, next)| matches!(*next, '\\' | '#' | '$'));
            continue;
        }
        if !matches!(character, '#' | '$') {
            continue;
        }
        let Some((opening, _)) = chars.next_if(|(_, next)| *next == '{') else {
            continue;
        };

        let mut level = 1;
        let mut quote = None;
        let mut end = None;
        while let Some((position, next)) = chars.next() {
            if let Some(delimiter) = quote {
                if next == '\\' {
                    chars.next();
                } else if next == delimiter {
                    quote = None;
                }
            } else {
                match next {
                    '\'' | '"' => quote = Some(next),
                    '{' => level += 1,
                    '}' => {
                        level -= 1;
                        if level == 0 {
                            end = Some(position);
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        let Some(end) = end else { return false };
        let expression = value[opening + 1..end].trim();
        if expression.is_empty() {
            return false;
        }
        dynamic |= !is_literal_expression(expression);
    }
    dynamic
}

fn is_literal_expression(expression: &str) -> bool {
    if matches!(expression, "true" | "false" | "null") {
        return true;
    }
    let mut chars = expression.chars();
    let Some(delimiter @ ('\'' | '"')) = chars.next() else {
        return expression
            .trim_start_matches(['+', '-'])
            .starts_with(|character: char| character.is_ascii_digit() || character == '.')
            && expression.parse::<f64>().is_ok();
    };
    while let Some(character) = chars.next() {
        if character == '\\' {
            chars.next();
        } else if character == delimiter {
            return chars.next().is_none();
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_faces_namespace_and_dynamic_output() {
        let source = r##"<view xmlns:faces="jakarta.faces.html"
      xmlns:legacy="http://xmlns.jcp.org/jsf/html"
      xmlns:sun="http://java.sun.com/jsf/html">
  <faces:outputText value="#{account.nickname}" escape="false"/>
  <legacy:outputText value="Prefix ${account.nickname}" escape="false"/>
  <sun:outputText value="#{account['a}b']}" escape="FALSE"/>
  <wrapper xmlns:faces="urn:other">
    <faces:outputText value="#{account.nickname}" escape="false"/>
  </wrapper>
  <faces:outputText value="#{account.nickname}" escape="true"/>
  <faces:outputText value="#{account.nickname}"/>
  <faces:outputText value="literal text" escape="false"/>
  <faces:outputText value="#{'literal text'}" escape="false"/>
  <faces:outputText value="\#{account.nickname}" escape="false"/>
  <faces:outputText value="#{account.nickname" escape="false"/>
  <faces:outputText value="#{account.nickname}" legacy:escape="false"/>
  <!-- <faces:outputText value="#{account.nickname}" escape="false"/> -->
</view>"##;
        let hits = inspect("view.xhtml", source);
        assert_eq!(
            hits.iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            [4, 5, 6]
        );
        assert!(hits.iter().all(|finding| {
            finding.source.rule_id.as_deref() == Some(OUTPUT_ESCAPE_DISABLED.id)
                && finding.location.snippet == "JSF outputText escape=false"
        }));

        for invalid in [
            r##"<h:outputText value="#{name}" escape="false"/>"##,
            r##"<h:outputText xmlns:h="jakarta.faces.html" value="#{name}" escape="false"/><another/>"##,
        ] {
            assert!(inspect("invalid.xhtml", invalid).is_empty());
        }

        let standard_doctype = r##"<?xml version="1.0"?>
<!DOCTYPE html>
<html xmlns:h="jakarta.faces.html"><h:outputText value="#{name}" escape="false"/></html>"##;
        assert_eq!(
            inspect("standard.xhtml", standard_doctype)[0]
                .location
                .range
                .start_line,
            3
        );
    }
}
