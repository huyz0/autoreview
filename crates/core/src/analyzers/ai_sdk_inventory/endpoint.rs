use serde::Serialize;
use tree_sitter::Node;

use super::{children, descendants, exact_string, text};

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Endpoint {
    pub path: String,
    pub line: usize,
    pub detector_id: &'static str,
    pub openai_host: bool,
    pub chat_completions_path: bool,
}

pub(super) fn inspect(path: &str, root: Node<'_>, source: &str) -> Vec<Endpoint> {
    if !source.contains("/chat/completions")
        && !source.to_ascii_lowercase().contains("api.openai.com")
    {
        return Vec::new();
    }
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| {
            let arguments = call.child_by_field_name("arguments")?;
            let argument = children(arguments).find(|arg| !arg.is_extra())?;
            let (openai_host, chat_completions_path) = if argument.kind() == "template_string" {
                template_endpoint(argument, source)?
            } else {
                literal_endpoint(exact_string(argument, source)?)
            };
            (openai_host || chat_completions_path).then(|| Endpoint {
                path: path.to_owned(),
                line: argument.start_position().row + 1,
                detector_id: "ai-endpoint-inventory",
                openai_host,
                chat_completions_path,
            })
        })
        .collect()
}

fn literal_endpoint(value: &str) -> (bool, bool) {
    if value.contains(|c: char| c.is_whitespace() || c.is_control()) || value.starts_with("//") {
        return (false, false);
    }
    if value.eq_ignore_ascii_case("api.openai.com") {
        return (true, false);
    }
    let (host, path) = match value.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http") =>
        {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (authority, path) = rest.split_at(end);
            if authority.is_empty() || authority.contains('@') {
                return (false, false);
            }
            let host = if let Some((host, port)) = authority.split_once(':') {
                if host.is_empty() || port.parse::<u16>().is_err() {
                    return (false, false);
                }
                host
            } else {
                authority
            };
            (host, path)
        }
        None => ("", value),
        _ => return (false, false),
    };
    (
        host.eq_ignore_ascii_case("api.openai.com"),
        completions_path(path),
    )
}

fn template_endpoint(node: Node<'_>, source: &str) -> Option<(bool, bool)> {
    let value = text(node, source).strip_prefix('`')?.strip_suffix('`')?;
    let mut substitutions = children(node).filter(|child| child.kind() == "template_substitution");
    let Some(host) = substitutions.next() else {
        return (!value.contains('\\')).then(|| literal_endpoint(value));
    };
    if substitutions.next().is_some() {
        return None;
    }
    let origin = &source[node.start_byte() + 1..host.start_byte()];
    let suffix = &source[host.end_byte()..node.end_byte() - 1];
    if !matches!(origin, "http://" | "https://") || suffix.contains(['\\', '\n', '\r']) {
        return None;
    }
    Some((false, completions_path(suffix)))
}

fn completions_path(path: &str) -> bool {
    matches!(
        path.split(['?', '#']).next(),
        Some("/chat/completions" | "/v1/chat/completions")
    )
}
