mod archive;
mod channel_mutex;
mod conditions;
mod cookie;
mod crypto;
mod decompression;
mod filesystem_path;
mod flow;
mod grpc;
mod http;
mod jwt;
pub(super) mod listeners;
mod loop_closure;
mod narrowing;
mod package;
mod package_calls;
mod permissions;
mod range_assert;
mod repeated_queries;
mod reverse_proxy;
mod sdk_credentials;
mod server_exposure;
mod shared_url;
mod span;
pub(super) mod stream_contracts;
mod sql_format;
mod template;
mod tls;
mod transactions;
mod unused;
mod values;

use std::collections::BTreeSet;
use std::path::Path;

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::Node;

use super::super::sensitive_excerpts::SensitiveExcerpts;
use super::{location, Rule};
pub(super) use archive::RULE as ARCHIVE_RULE;
pub(super) use channel_mutex::RULE as CHANNEL_MUTEX_RULE;
pub(super) use channel_mutex::unowned_receive::RULE as GOROUTINE_LOCAL_CHANNEL_RULE;
pub(super) use conditions::{IDENTICAL_BRANCHES, LITERAL_CONDITION, REPEATED_ELSE_IF};
pub(super) use cookie::GORILLA_RULE;
pub(super) use cookie::RULE as COOKIE_RULE;
pub(super) use crypto::{DES_RULE, HASH_RULE, RC4_RULE, RSA_RULE};
pub(super) use crypto::digest_224_sites;
pub(super) use decompression::RULE as HTTP_REQUEST_DECOMPRESSION_RULE;
pub(super) use filesystem_path::RULE as FILESYSTEM_PATH_RULE;
pub(super) use grpc::RULE as GRPC_TRANSPORT_RULE;
pub(super) use http::RULE as HTTP_RULE;
pub(super) use http::{CLEARTEXT_CONSTRUCTOR, CLEARTEXT_SEND, THIRD_PARTY_SEND};
pub(super) use jwt::RULE as JWT_RULE;
pub(super) use jwt::SIGNING_RULES as JWT_SIGNING_RULES;
pub(super) use jwt::UNVERIFIED as JWT_PARSE_UNVERIFIED_RULE;
pub(super) use loop_closure::RULE as LOOP_CLOSURE_RULE;
pub(super) use narrowing::RULE as NARROWING_RULE;
pub(super) use package_calls::{
    FTP_CLEARTEXT, LIBXML2_ENTITY_SUBSTITUTION, PPROF_RULE, SSH_RULE, TELNET_CLEARTEXT, TEMP_RULE,
};
pub(super) use permissions::{run as run_private_path_permissions, POLICY as PERMISSIONS_POLICY};
pub(super) use permissions::RULE as PRIVATE_PATH_PERMISSIONS;
pub(super) use range_assert::RULE as RANGE_ASSERT_RULE;
pub(super) use reverse_proxy::RULE as REVERSE_PROXY_DIRECTOR_RULE;
pub(super) use sdk_credentials::GO_SDK;
pub(super) use shared_url::RULE as SHARED_HTTP_URL;
pub(super) use span::RULE as SPAN_RULE;
pub(super) use span::TRACE_PARENT_RULE;
pub(super) use sql_format::RULE as SQL_FORMAT_RULE;
pub(super) use template::{HTML_RESPONSE_RULE, RULE as TEMPLATE_RULE};
pub use tls::run_minimum_policy as run_go_tls_minimum_policy;
pub(in crate::analyzers) use tls::MINIMUM_POLICY as GO_TLS_MINIMUM_POLICY;
pub(super) use tls::RULE as TLS_RULE;
pub(super) use tls::{CIPHER_RULE, PROTOCOL_RULE};
pub(super) use transactions::RULE as TRANSACTION_RULE;

pub(super) const RULE: Rule = Rule {
    id: "go-context-cancel-on-all-paths",
    category: "correctness",
    subcategories: &["reliability.cancellation"],
    title: "Context cancellation is missing on a return path",
    message: "At least one path returns without calling, deferring, or returning the cancellation function. Arrange cleanup after the context is created, or return the cancel function to transfer ownership.",
    reference: "https://go.dev/doc/database/cancel-operations",
};

#[cfg(test)]
fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let mut sensitive = SensitiveExcerpts::default();
    let mut findings = run_with_sensitive_excerpts(root, paths, &mut sensitive, None);
    sensitive.redact(&mut findings);
    findings
}

pub(super) fn run_with_sensitive_excerpts(
    root: &Path,
    paths: &[String],
    sensitive: &mut SensitiveExcerpts,
    mut coverage: Option<&mut Vec<AnalysisCoverageIssue>>,
) -> Vec<AgentFinding> {
    let directories: BTreeSet<_> = paths
        .iter()
        .filter(|path| path.ends_with(".go"))
        .filter_map(|path| Path::new(path).parent())
        .collect();
    directories
        .into_iter()
        .flat_map(|directory| {
            let loaded = package::load(root, directory);
            let files = &loaded.files;
            let go_version = directory
                .ancestors()
                .map(|ancestor| root.join(ancestor))
                .find(|ancestor| ancestor.join("go.mod").is_file())
                .and_then(|module| {
                    crate::analyzers::practices::go_module_language_version(&module)
                });
            let names: BTreeSet<_> = files.iter().map(|file| &file.package).collect();
            let mut findings = Vec::new();
            for name in names {
                let peers: Vec<_> = files.iter().filter(|file| &file.package == name).collect();
                findings.extend(package_findings(&peers, paths, go_version, loaded.incomplete, sensitive));
                if let Some(coverage) = coverage.as_deref_mut() {
                    findings.extend(repeated_queries::findings(&peers, paths, loaded.incomplete, coverage));
                    findings.extend(unused::findings(&peers, paths, loaded.incomplete || loaded.assembly, coverage));
                }
            }
            findings
        })
        .collect()
}

pub(super) use server_exposure::{DIRECTORY_LISTING, WEBSOCKET_ORIGIN};

fn package_findings(
    peers: &[&package::File],
    paths: &[String],
    go_version: Option<(u32, u32)>,
    incomplete: bool,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    let pre_1_22 = go_version.is_some_and(|version| version < (1, 22));
    let supports_rewrite = go_version.is_none_or(|version| version >= (1, 20));
    let helpers = package::summaries(peers);
    let mut findings = Vec::new();
    for &file in peers {
        if paths.contains(&file.path) {
            findings.extend(span::findings(file));
            findings.extend(http::findings(file));
            findings.extend(server_exposure::findings(file, peers));
            findings.extend(http::transport_findings(file, peers));
            findings.extend(http::third_party_transport_findings(file, peers));
            findings.extend(decompression::findings(file, peers));
            findings.extend(filesystem_path::findings(file));
            if supports_rewrite {
                findings.extend(reverse_proxy::findings(file, peers));
            }
            findings.extend(grpc::findings(file, peers));
            findings.extend(stream_contracts::findings(file, peers, incomplete));
            findings.extend(template::findings(file));
            findings.extend(conditions::findings(file, peers));
            if !incomplete {
                findings.extend(channel_mutex::findings(file, peers));
                findings.extend(channel_mutex::unowned_receive::findings(file, peers));
                findings.extend(shared_url::findings(file, peers));
            }
            findings.extend(narrowing::findings(file, peers));
            findings.extend(loop_closure::findings(file, peers, pre_1_22));
            findings.extend(archive::findings(file));
            findings.extend(cookie::findings(file, peers));
            findings.extend(cookie::gorilla_findings(file, peers));
            findings.extend(crypto::findings(file));
            findings.extend(jwt::findings(file));
            findings.extend(jwt::unverified_findings(file, peers));
            findings.extend(jwt::signing_findings(file, peers, sensitive));
            findings.extend(sdk_credentials::findings(file, sensitive));
            findings.extend(package_calls::findings(file));
            findings.extend(sql_format::findings(file));
            findings.extend(tls::findings(file, peers));
            findings.extend(tls::hardening_findings(file));
            findings.extend(transactions::findings(file));
            findings.extend(range_assert::findings(file, peers));
        }
        for (binding, exit, used) in package::leaks(file, &helpers) {
            let sources: Vec<_> = helpers.evidence(used).collect();
            if !paths.contains(&file.path)
                && !sources.iter().any(|(peer, _)| paths.contains(&peer.path))
            {
                continue;
            }
            let mut related = vec![location(&file.path, exit, &file.source)];
            related.extend(
                sources
                    .into_iter()
                    .map(|(peer, site)| location(&peer.path, site, &peer.source)),
            );
            findings.push(RULE.finding(location(&file.path, binding, &file.source), related));
        }
    }
    findings
}

fn two_result_call(assignment: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let left = assignment.child_by_field_name("left")?;
    let right = assignment.child_by_field_name("right")?;
    if left.named_child_count() != 2 || right.named_child_count() != 1 {
        return None;
    }
    let binding = left
        .named_child(1)
        .filter(|node| node.kind() == "identifier" || node.kind() == "blank_identifier")?;
    let call = right
        .named_child(0)
        .filter(|node| node.kind() == "call_expression")?;
    Some((binding, call))
}
