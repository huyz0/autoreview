use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::sensitive_excerpts::SensitiveExcerpts;
use super::{children, descendants, location, text, Rule};

pub(super) const PYTHON: Rule = Rule {
    id: "python-provider-sdk-literal-credential",
    category: "security",
    subcategories: &["auth.credentials"],
    title: "An AI SDK receives a hardcoded credential",
    message: "Load this credential at runtime through the approved secret source. Rotate credentials committed to source.",
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
};

pub(super) const NODE: Rule = Rule {
    id: "node-provider-sdk-literal-credential",
    ..PYTHON
};

pub(super) const JAVA: Rule = Rule {
    id: "java-provider-sdk-literal-credential",
    ..PYTHON
};

pub(super) const RUBY: Rule = Rule {
    id: "ruby-provider-sdk-literal-credential",
    ..PYTHON
};

pub(super) const ASSIGNMENT: Rule = Rule {
    id: "provider-literal-credential-assignment",
    title: "An assignment contains a hardcoded AI provider credential",
    ..PYTHON
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceKey {
    Anthropic,
    Google,
    OpenAi,
    HuggingFace,
}

impl SourceKey {
    pub(super) fn literal(value: &str, in_sdk: bool) -> Option<Self> {
        let (provider, body, minimum, punctuation) =
            if let Some(body) = value.strip_prefix("sk-ant-api03-") {
                (Self::Anthropic, body, if in_sdk { 16 } else { 20 }, true)
            } else if let Some(body) = value.strip_prefix("sk-ant-") {
                (Self::Anthropic, body, 20, true)
            } else if let Some(body) = value.strip_prefix("sk-proj-") {
                (Self::OpenAi, body, 20, true)
            } else if let Some(body) = value.strip_prefix("sk-") {
                (Self::OpenAi, body, if in_sdk { 16 } else { 20 }, false)
            } else if let Some(body) = value.strip_prefix("AIza") {
                (Self::Google, body, 30, true)
            } else {
                (Self::HuggingFace, value.strip_prefix("hf_")?, 20, false)
            };
        (body.len() >= minimum && key_body(body, punctuation)).then_some(provider)
    }
}

pub(super) enum Provider {
    Anthropic,
    HuggingFace,
    Gemini,
    OpenAi,
    Cohere,
    Mistral,
}

impl Provider {
    pub(super) fn matches_key(&self, value: &str) -> bool {
        let suffix = match self {
            Self::Anthropic => value
                .strip_prefix("sk-ant-api03-")
                .filter(|suffix| (80..=120).contains(&suffix.len())),
            Self::HuggingFace => value
                .strip_prefix("hf_")
                .filter(|suffix| suffix.len() == 34),
            Self::Gemini => value
                .strip_prefix("AIza")
                .filter(|suffix| suffix.len() == 35),
            // The caller proves the provider and its credential argument before checking the literal.
            Self::Cohere | Self::Mistral => (value.len() >= 12).then_some(value),
            Self::OpenAi => return SourceKey::literal(value, true) == Some(SourceKey::OpenAi),
        };
        let Some(suffix) = suffix else {
            return false;
        };
        key_body(suffix, !matches!(self, Self::HuggingFace))
    }
}

fn key_body(suffix: &str, allow_punctuation: bool) -> bool {
    let mut symbols = [false; 128];
    for byte in suffix.bytes() {
        if !(byte.is_ascii_alphanumeric() || allow_punctuation && matches!(byte, b'-' | b'_')) {
            return false;
        }
        symbols[usize::from(byte)] = true;
    }
    symbols.into_iter().filter(|seen| *seen).count() >= 8
}

pub(super) fn finding(
    rule: &Rule,
    path: &str,
    source: &str,
    call: Node<'_>,
    origin: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> AgentFinding {
    literal_finding(
        rule,
        path,
        source,
        call,
        origin,
        "Provider SDK credential argument",
        sensitive,
    )
}

pub(super) fn assignment_finding(
    path: &str,
    source: &str,
    assignment: Node<'_>,
    origin: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> AgentFinding {
    literal_finding(
        &ASSIGNMENT,
        path,
        source,
        assignment,
        origin,
        "Provider credential assignment",
        sensitive,
    )
}

pub(super) fn assignment_findings(
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    if !["sk-", "AIza", "hf_"]
        .iter()
        .any(|prefix| source.contains(prefix))
    {
        return Vec::new();
    }
    descendants(root)
        .filter_map(|assignment| {
            let (target, value) = match assignment.kind() {
                "assignment" => ("left", "right"),
                "variable_declarator" => ("name", "value"),
                _ => return None,
            };
            if assignment.child_by_field_name(target)?.kind() != "identifier" {
                return None;
            }
            let mut origin = assignment.child_by_field_name(value)?;
            while origin.kind() == "parenthesized_expression" {
                let mut operands = children(origin).filter(|node| !node.is_extra());
                origin = operands.next()?;
                if operands.next().is_some() {
                    return None;
                }
            }
            if origin.kind() != "string" {
                return None;
            }
            let raw = text(origin, source);
            let quote = raw
                .chars()
                .next()
                .filter(|quote| matches!(quote, '\'' | '"'))?;
            let literal = raw.strip_prefix(quote)?.strip_suffix(quote)?;
            SourceKey::literal(literal, false)?;
            Some(assignment_finding(
                path, source, assignment, origin, sensitive,
            ))
        })
        .collect()
}

fn literal_finding(
    rule: &Rule,
    path: &str,
    source: &str,
    site: Node<'_>,
    origin: Node<'_>,
    site_label: &str,
    sensitive: &mut SensitiveExcerpts,
) -> AgentFinding {
    let mut literal = location(path, origin, source);
    sensitive.add(path, literal.range);
    literal.snippet = "Credential literal [redacted]".into();
    let mut anchor = location(path, site, source);
    anchor.snippet = site_label.into();
    let mut finding = rule.finding(anchor, vec![literal]);
    finding
        .meta
        .get_or_insert_with(Default::default)
        .insert("cwe".into(), serde_json::json!(["CWE-798"]));
    finding
}
