use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::sensitive_excerpts::SensitiveExcerpts;
use super::{location, Rule};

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

pub(super) enum Provider {
    Anthropic,
    HuggingFace,
    Gemini,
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
        };
        let Some(suffix) = suffix else {
            return false;
        };
        key_body(suffix, !matches!(self, Self::HuggingFace))
    }
}

pub(super) fn key_body(suffix: &str, allow_punctuation: bool) -> bool {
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

pub(super) fn literal_finding(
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
    literal.snippet = "SDK credential literal [redacted]".into();
    let mut anchor = location(path, site, source);
    anchor.snippet = site_label.into();
    let mut finding = rule.finding(anchor, vec![literal]);
    finding
        .meta
        .get_or_insert_with(Default::default)
        .insert("cwe".into(), serde_json::json!(["CWE-798"]));
    finding
}
