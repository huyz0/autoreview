use std::{collections::{BTreeSet, HashMap}, path::Path};

use autoreview_schema::{AgentFinding, Location, Side};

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

const HTTP_RELATIVE_REDIRECT: Rule = Rule {
    id: "nginx-http-relative-redirect",
    subcategory: "web.redirect",
    title: "nginx relative redirect does not enforce HTTPS",
    reference: "https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#rewrite",
    ..LEGACY_TLS
};

const ALIAS_PREFIX_BOUNDARY: Rule = Rule {
    id: "nginx-alias-path-boundary",
    subcategory: "filesystem.path-traversal",
    title: "nginx alias path does not preserve a location prefix boundary",
    reference: "https://nginx.org/en/docs/http/ngx_http_core_module.html#alias",
    ..LEGACY_TLS
};

const DUPLICATE_LOCATION: Rule = Rule {
    id: "nginx-duplicate-literal-location",
    category: "design",
    subcategory: "maintainability.configuration",
    title: "nginx repeats a literal location in the same scope",
    reference: "https://nginx.org/en/docs/http/ngx_http_core_module.html#location",
    ..LEGACY_TLS
};

pub(super) const RULES: [&Rule; 5] = [
    &LEGACY_TLS,
    &LOST_HEADERS,
    &HTTP_RELATIVE_REDIRECT,
    &ALIAS_PREFIX_BOUNDARY,
    &DUPLICATE_LOCATION,
];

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
    if !source.contains("ssl_protocols")
        && !source.contains("add_header")
        && !source.contains("rewrite")
        && !source.contains("alias")
        && !source.contains("location")
    {
        return Vec::new();
    }
    let Some(blocks) = parser::parse(source) else {
        return Vec::new();
    };
    let mut findings = duplicate_locations(path, source, &blocks);
    let mut inherited = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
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
        if block_is_http_server_on_port_80(&blocks, index) {
            for directive in &block.directives {
                if is_relative_redirect_rewrite(directive) {
                    findings.push(HTTP_RELATIVE_REDIRECT.finding(
                        path,
                        source_lines(source, &directive.span),
                        "relative rewrite redirect in an HTTP server",
                        "This rewrite can redirect requests served over HTTP to another relative URL without upgrading the connection to HTTPS. Use an explicit HTTPS target or handle HTTP-to-HTTPS redirection at the server boundary.".into(),
                    ));
                }
            }
        }
        if block.name == "location" && has_alias_prefix_boundary_mismatch(block) {
            for directive in &block.directives {
                if directive.name == "alias" {
                    findings.push(ALIAS_PREFIX_BOUNDARY.finding(
                        path,
                        source_lines(source, &directive.span),
                        "literal prefix location and alias path have mismatched slash boundaries",
                        "Keep the prefix location and alias path boundaries aligned. This check is limited to a static prefix location and static alias path; regex locations, variables, and included directives need separate analysis.".into(),
                    ));
                }
            }
        }
    }
    findings
}

fn duplicate_locations(path: &str, source: &str, blocks: &[parser::Block<'_>]) -> Vec<AgentFinding> {
    let mut first = HashMap::new();
    let mut findings = Vec::new();
    for block in blocks.iter().filter(|block| block.name == "location") {
        let Some(parent) = block.parent.filter(|parent| matches!(blocks[*parent].name, "server" | "location")) else {
            continue;
        };
        let (exact, prefix) = match block.header_arguments.as_slice() {
            [prefix] | ["^~", prefix] => (false, *prefix),
            ["=", prefix] => (true, *prefix),
            _ => continue,
        };
        if !prefix.starts_with('/') || prefix.contains(['$', '\\']) {
            continue;
        }
        let previous = first.entry((parent, exact, prefix)).or_insert(&block.opening);
        if **previous == block.opening {
            continue;
        }
        let mut finding = DUPLICATE_LOCATION.finding(
            path,
            source_lines(source, &block.opening),
            "Repeated literal location",
            "Combine these location declarations or choose distinct match paths. Keep exact and prefix routes separate when both are intentional.".into(),
        );
        finding.related_locations = Some(vec![Location {
            path: path.into(),
            range: source_lines(source, previous),
            snippet: "First declaration of the location".into(),
            side: Side::New,
        }]);
        findings.push(finding);
    }
    findings
}

fn has_alias_prefix_boundary_mismatch(block: &parser::Block<'_>) -> bool {
    if block.header_arguments.len() != 1 || block.directives.iter().any(|d| d.name == "include") {
        return false;
    }
    let [prefix] = block.header_arguments.as_slice() else {
        return false;
    };
    if !is_static_path(prefix) || prefix.ends_with('/') {
        return false;
    }
    let aliases: Vec<_> = block
        .directives
        .iter()
        .filter(|directive| directive.name == "alias")
        .collect();
    if aliases.len() != 1 {
        return false;
    }
    let [target] = aliases[0].arguments.as_slice() else {
        return false;
    };
    is_static_path(target) && target.len() > 1 && target.ends_with('/')
}

fn is_static_path(value: &str) -> bool {
    value.starts_with('/')
        && !value.bytes().any(|byte| {
            matches!(
                byte,
                b'$' | b'*' | b'?' | b'[' | b']' | b'(' | b')' | b'|' | b'\\'
            )
        })
}

fn block_is_http_server_on_port_80(blocks: &[parser::Block<'_>], index: usize) -> bool {
    let mut current = Some(index);
    let mut in_http = false;
    let mut listens_on_plain_http = false;
    while let Some(block_index) = current {
        let block = &blocks[block_index];
        match block.name {
            "http" | "location" => in_http = true,
            "server" => {
                listens_on_plain_http = block.directives.iter().any(|directive| {
                    directive.name == "listen" && listen_is_plain_http(&directive.arguments)
                });
            }
            _ => {}
        }
        current = block.parent;
    }
    in_http && listens_on_plain_http
}

fn listen_is_plain_http(arguments: &[&str]) -> bool {
    let Some(address) = arguments.first() else {
        return false;
    };
    if address.starts_with("unix:") {
        return false;
    }
    let port_is_80 = *address == "80"
        || address
            .rsplit_once(':')
            .is_some_and(|(_, port)| port == "80");
    port_is_80
        && !arguments
            .iter()
            .any(|option| matches!(*option, "ssl" | "quic"))
}

fn is_relative_redirect_rewrite(directive: &parser::Directive<'_>) -> bool {
    if directive.name != "rewrite" {
        return false;
    }
    let [_, target, flag] = directive.arguments.as_slice() else {
        return false;
    };
    target.starts_with('/')
        && !target.starts_with("//")
        && matches!(*flag, "redirect" | "permanent")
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


#[cfg(test)]
mod duplication_tests {
    use super::*;

    #[test]
    fn detects_duplicate_prefixes_only_under_the_same_parent() {
        let source = r#"http {
    server {
        location /api/ { return 200; }
        location = /api/ { return 204; }
        location ^~ /api/ { return 404; }
        location ~ /api/ { return 401; }
    }
    server {
        location /api/ { return 200; }
    }
}"#;
        let findings = inspect("nginx.conf", source);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert_eq!(findings[0].source.rule_id.as_deref(), Some(DUPLICATE_LOCATION.id));
        assert_eq!(findings[0].location.range.start_line, 5);
        assert_eq!(findings[0].related_locations.as_ref().unwrap()[0].range.start_line, 3);
    }
}
