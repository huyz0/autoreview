use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::ruby_syntax::{
    constant_path, import_applies, imports_library, literal_string, modifies_namespace,
    stable_value,
};
use super::sdk_credentials::{finding, SourceKey, RUBY};
use super::{children, descendants, text};
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    if !source.contains("sk-") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (namespace, library, provider, keys) in [
        (
            "Anthropic",
            "anthropic",
            SourceKey::Anthropic,
            &["api_key"][..],
        ),
        (
            "OpenAI",
            "openai",
            SourceKey::OpenAi,
            &["api_key", "access_token"][..],
        ),
    ] {
        if !source.contains(library) || modifies_namespace(root, source, namespace) {
            continue;
        }
        let imports: Vec<_> = descendants(root)
            .filter(|node| imports_library(*node, source, library))
            .collect();
        if imports.is_empty() {
            continue;
        }
        findings.extend(descendants(root).filter_map(|site| {
            if site.kind() != "call"
                || site.child_by_field_name("block").is_some()
                || text(site.child_by_field_name("method")?, source) != "new"
                || !constant_path(
                    site.child_by_field_name("receiver")?,
                    &[namespace, "Client"],
                    source,
                )
                || !imports.iter().any(|import| import_applies(*import, site))
            {
                return None;
            }
            let key = credential_argument(site, source, keys)?;
            let origin = stable_value(key, site, source);
            let literal = literal_string(origin, source)?;
            (SourceKey::literal(literal, true) == Some(provider))
                .then(|| finding(&RUBY, path, source, site, origin, sensitive))
        }));
    }
    findings
}

fn credential_argument<'tree>(
    site: Node<'tree>,
    source: &str,
    keys: &[&str],
) -> Option<Node<'tree>> {
    let arguments = site.child_by_field_name("arguments")?;
    let mut credential = None;
    for pair in children(arguments).filter(|child| !child.is_extra()) {
        if pair.kind() != "pair" {
            return None;
        }
        let key = pair.child_by_field_name("key")?;
        if key.kind() != "hash_key_symbol" {
            return None;
        }
        if keys.contains(&text(key, source).trim_end_matches(':'))
            && credential
                .replace(pair.child_by_field_name("value")?)
                .is_some()
        {
            return None;
        }
    }
    credential
}
