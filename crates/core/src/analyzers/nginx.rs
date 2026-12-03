use std::{collections::BTreeSet, path::Path};

use autoreview_schema::AgentFinding;

use super::artifact_policy::{read_snapshot_file, source_lines, Rule};

mod parser;

const LEGACY_TLS: Rule = Rule {
    id: "nginx-legacy-ssl-protocols",
    category: "security",
    subcategory: "transport.tls",
    tool: "autoreview-nginx",
    title: "nginx config explicitly enables a legacy TLS protocol",
    reference: "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols",
    enabled_by: "nginx *.conf",
};

const LOST_HEADERS: Rule = Rule {
    id: "nginx-security-header-inheritance",
    subcategory: "web.security-headers",
    title: "nginx config drops inherited security headers",
    reference: "https://nginx.org/en/docs/http/ngx_http_headers_module.html#add_header_inherit",
    ..LEGACY_TLS
};

pub(super) const RULES: [&Rule; 2] = [&LEGACY_TLS, &LOST_HEADERS];

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let mut candidates = paths
        .iter()
        .filter(|path| path.ends_with(".conf"))
        .peekable();
    if candidates.peek().is_none() {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for path in candidates {
        if let Some(source) = read_snapshot_file(&root, Path::new(path)) {
            findings.extend(inspect(path, &source));
        }
    }
    findings
}

fn inspect(path: &str, source: &str) -> Vec<AgentFinding> {
    if !source.contains("ssl_protocols") && !source.contains("add_header") {
        return Vec::new();
    }
    let Some(blocks) = parser::parse(source) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let mut inherited = Vec::new();
    for block in &blocks {
        let previous: Option<&HeaderState> = block.parent.and_then(|index| inherited.get(index));
        inherited.push(header_state(path, source, block, previous, &mut findings));
        if matches!(block.name, "http" | "stream" | "mail" | "server") {
            for directive in &block.directives {
                if directive.name == "ssl_protocols"
                    && directive
                        .arguments
                        .iter()
                        .any(|value| matches!(*value, "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1"))
                {
                    findings.push(LEGACY_TLS.finding(
                        path,
                        source_lines(source, &directive.span),
                        "ssl_protocols includes a legacy protocol",
                        "Use TLSv1.2 and TLSv1.3 where your client requirements permit.".into(),
                    ));
                }
            }
        }
    }
    findings
}

#[derive(Clone, Copy)]
enum Inheritance {
    Replace,
    Merge,
    Off,
}

struct HeaderState {
    mode: Inheritance,
    headers: BTreeSet<String>,
    known: bool,
}

fn header_state(
    path: &str,
    source: &str,
    block: &parser::Block<'_>,
    parent: Option<&HeaderState>,
    findings: &mut Vec<AgentFinding>,
) -> HeaderState {
    let mut state = HeaderState {
        mode: parent.map_or(Inheritance::Replace, |state| state.mode),
        headers: BTreeSet::new(),
        known: parent.is_none_or(|state| state.known),
    };
    let valid_context = matches!(block.name, "http" | "server" | "location" | "if");
    let headers: Vec<_> = block
        .directives
        .iter()
        .filter(|item| item.name == "add_header")
        .collect();
    let mut mode_set = None;
    for directive in &block.directives {
        match directive.name {
            "include" if valid_context => state.known = false,
            "add_header_inherit" => {
                if mode_set.replace(directive).is_some() {
                    state.known = false;
                }
                state.mode = match directive.arguments.as_slice() {
                    ["on"] => Inheritance::Replace,
                    ["merge"] => Inheritance::Merge,
                    ["off"] => Inheritance::Off,
                    _ => {
                        state.known = false;
                        continue;
                    }
                };
            }
            _ => {}
        }
    }
    if !valid_context || !state.known {
        return state;
    }
    state.headers.extend(
        headers
            .iter()
            .filter_map(|item| match item.arguments.as_slice() {
                [name, value] | [name, value, "always"] if !value.is_empty() => {
                    Some(name.to_ascii_lowercase())
                }
                _ => None,
            }),
    );
    if let Some(parent) = parent {
        let copies_parent = match state.mode {
            Inheritance::Replace => headers.is_empty(),
            Inheritance::Merge => true,
            Inheritance::Off => false,
        };
        if copies_parent {
            state.headers.extend(parent.headers.iter().cloned());
        } else {
            let lost: Vec<_> = parent
                .headers
                .difference(&state.headers)
                .filter(|name| {
                    matches!(
                        name.as_str(),
                        "content-security-policy"
                            | "strict-transport-security"
                            | "x-frame-options"
                            | "x-content-type-options"
                            | "referrer-policy"
                            | "permissions-policy"
                    )
                })
                .map(String::as_str)
                .collect();
            if !lost.is_empty() {
                let causes: Vec<_> = if headers.is_empty() && mode_set.is_none() {
                    vec![&block.opening]
                } else {
                    headers
                        .into_iter()
                        .chain(mode_set)
                        .map(|cause| &cause.span)
                        .collect()
                };
                for cause in causes {
                    findings.push(LOST_HEADERS.finding(
                        path,
                        source_lines(source, cause),
                        "nginx header inheritance changes here",
                        format!("Preserve these inherited response headers: {}. Redeclare them here or use add_header_inherit merge on supported nginx versions.", lost.join(", ")),
                    ));
                }
            }
        }
    }
    state
}
