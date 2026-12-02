use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::node_http::{optional_call, reflective_export_write, standard_authority};
use super::{constant_url, string_literal, BindingWrites, NodeCalls};
use crate::analyzers::framework_checks::{children, descendants, location, text, Rule};

const MODULE: &str = "got";
const MODULES: &[&str] = &[MODULE];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "node-got-cleartext-request",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Got sends a request to a remote cleartext HTTP destination",
    message: "Use HTTPS for remote requests that require confidentiality or integrity.",
    reference: "https://github.com/sindresorhus/got/blob/main/documentation/1-promise.md",
};

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if root.has_error() || !source.contains(MODULE) || !source.contains("://") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    if writes.namespace_member_changed(MODULES, |name| name == "defaults")
        || descendants(root)
            .any(|call| reflective_export_write(call, &calls, &writes, source, MODULES))
    {
        return Vec::new();
    }
    descendants(root)
        .filter(|call| call.kind() == "call_expression")
        .filter_map(|call| request(path, source, call, &calls, &writes))
        .collect()
}

fn request<'tree>(
    path: &str,
    source: &str,
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    if optional_call(call) {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    let (owner, method) = calls.member(callee).unwrap_or((callee, "default"));
    if !matches!(
        method,
        "default" | "get" | "head" | "post" | "put" | "patch" | "delete" | "stream"
    ) || writes.namespace_member_changed(MODULES, |name| name == method)
    {
        return None;
    }
    let mut related = Vec::new();
    let mut origin = owner;
    let import = loop {
        if let Some(import) = calls.esm_default_import(origin, MODULE) {
            let binding = calls.unique_reference_binding(origin)?;
            if writes.reassigned(binding) {
                return None;
            }
            break import;
        }
        origin = calls.stable_initializer(origin, writes)?;
        related.push((origin, "Stable Got client is selected here"));
    };
    let mut arguments =
        children(call.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
    let url = constant_url(arguments.next()?, calls, writes, source, "http")?;
    if !standard_authority(string_literal(url, source)?) {
        return None;
    }
    if let Some(argument) = arguments.next() {
        let options = calls.options_object(argument, call)?;
        if !response_only_options(options, source) || arguments.next().is_some() {
            return None;
        }
        related.push((options, "Response-only request options"));
    }
    related.push((import, "Default Got client is imported here"));
    related.push((url, "Remote HTTP destination [redacted]"));
    let evidence = related
        .into_iter()
        .map(|(node, label)| {
            let mut evidence = location(path, node, source);
            evidence.snippet = label.into();
            evidence
        })
        .collect();
    let mut site = location(path, call, source);
    site.snippet = "Got uses a remote HTTP destination".into();
    let mut hit = RULE.finding(site, evidence);
    hit.severity = Severity::Low;
    Some(hit)
}

fn response_only_options(options: Node<'_>, source: &str) -> bool {
    children(options)
        .filter(|node| !node.is_extra())
        .all(|pair| {
            if pair.kind() != "pair" {
                return false;
            }
            let (Some(key), Some(value)) = (
                pair.child_by_field_name("key"),
                pair.child_by_field_name("value"),
            ) else {
                return false;
            };
            let name = if key.kind() == "property_identifier" {
                Some(text(key, source))
            } else {
                string_literal(key, source)
            };
            match name {
                Some("responseType") => matches!(
                    string_literal(value, source),
                    Some("text" | "json" | "buffer")
                ),
                Some("throwHttpErrors" | "resolveBodyOnly") => {
                    matches!(value.kind(), "true" | "false")
                }
                _ => false,
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn checks_the_default_esm_import_and_rejects_transport_overrides() {
        let source = r#"import got from 'got';
const get = got;
get('http://catalog.example.invalid');
got.stream('http://catalog.example.invalid');
got.get('http://catalog.example.invalid', {responseType: 'json'});
got.get('http://catalog.example.invalid', {request: custom});
got.get('http://localhost');
const legacy = require('got');
legacy('http://catalog.example.invalid');
function shadow(got) {
    got.get('http://catalog.example.invalid');
}
"#;
        let tree = parser_for(Language::JavaScript)
            .unwrap()
            .parse(source, None)
            .unwrap();
        let hits = inspect("got.js", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [3, 4, 5],
        );
    }
}
