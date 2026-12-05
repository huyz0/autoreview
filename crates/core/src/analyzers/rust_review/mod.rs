mod async_shutdown;
mod basics;
mod blocking_chunks;
mod buffered_input;
mod cache_recompute;
mod child_pipe;
mod collection_lookup;
mod collections;
mod compression;
mod credential_flow;
mod design;
mod directory_checks;
mod executable_origin;
mod file_offsets;
mod io_order;
mod loop_copies;
mod loop_work;
mod manifest;
mod mocking;
mod panics;
mod partial_io;
mod path_provenance;
mod private_file;
mod process_credential;
mod read_eof;
mod reqwest_headers;
mod select_io;
mod socket_half_close;
mod sparse_ids;
mod sql;
mod string_allocations;
pub(super) mod syntax;
mod tasks;
mod tcp_read;
mod temp_file;
mod test_state;
#[cfg(test)]
mod test_support;
mod tls;
mod tokio_lifecycle;
mod tower_ready;
mod truncate_before_validation;
mod vectored_output;
mod verification_result;
mod weak_prehash;
mod weak_rsa;

use std::collections::HashMap;
use std::path::Path;

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{
    AgentFinding, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
};
use tree_sitter::Node;

use self::syntax::{descendants, Source};

pub struct RustReviewRule {
    pub id: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub semantic: bool,
    pub title: &'static str,
    pub message: &'static str,
    pub reference: &'static str,
    pub cwe: Option<&'static str>,
}

impl RustReviewRule {
    pub(super) fn subcategories(&self) -> &'static [&'static str] {
        match self.id {
            "rust-map-scans-for-exact-key"
            | "rust-loop-sorts-for-one-extremum"
            | "rust-loop-rebuilds-unchanged-membership-set"
            | "rust-cache-hit-recounts-string-characters"
            | "rust-sparse-ids-size-dense-byte-vector" => &["performance.collections"],
            "rust-loop-copies-byte-buffer-for-index"
            | "rust-loop-reallocates-write-scratch-buffer"
            | "rust-cache-hit-clones-string-for-read"
            | "rust-format-allocates-before-string-write"
            | "rust-loop-flattens-byte-slices-before-tcp-write" => &["performance.allocations"],
            "rust-tokio-spawns-blocking-for-each-stdout-chunk" => {
                &["performance.concurrency", "performance.allocations"]
            }
            "rust-vec-set-len-before-initialization" => &["memory.initialization"],
            "rust-timeout-consumes-join-handle" => {
                &["reliability.cancellation", "concurrency.task-lifecycle"]
            }
            "rust-sqlx-pool-write-during-transaction" | "rust-sqlx-savepoint-commit-drops-parent-transaction" => &[
                "persistence.transaction-boundaries",
                "persistence.data-integrity",
            ],
            "rust-bufreader-discards-buffered-input"
            | "rust-bufreader-raw-read-bypasses-buffer"
            | "rust-bufwriter-raw-write-overtakes-buffer"
            | "rust-bufread-consumes-beyond-buffer" => &["io.buffer-lifecycle"],
            "rust-file-clone-seek-overwrites-cursor"
            | "rust-append-write-ignores-checked-position"
            | "rust-seek-start-offset-wraps" => &["io.cursor-position"],
            "rust-decompression-limit-applies-to-compressed-input" => {
                &["resource-limits.decompression"]
            }
            "rust-gzip-drop-hides-finalization-error"
            | "rust-tokio-buffered-writer-drops-pending-output"
            | "rust-tokio-buffered-shutdown-error-becomes-success" => &["io.finalization"],
            "rust-tokio-task-tracker-waits-before-close" => &["concurrency.task-lifecycle"],
            "rust-tokio-mpsc-drain-waits-on-local-permit"
            | "rust-tokio-watch-send-holds-own-borrow" => &["concurrency.channel-lifecycle"],
            "rust-tokio-interval-restarts-before-delayed-tick"
            | "rust-tokio-private-semaphore-acquisition-exceeds-capacity"
            | "rust-tokio-runtime-block-on-reenters-active-runtime" => &["concurrency.scheduling"],
            "rust-file-create-truncates-before-utf8-validation" => &["filesystem.data-integrity"],
            "rust-signature-verification-error-becomes-success" => &["cryptography.verification"],
            "rust-read-converts-retryable-error-to-eof"
            | "rust-short-write-retries-written-prefix" => &["io.retry"],
            "rust-full-input-buffer-retries-empty-read" => &["io.buffer-lifecycle"],
            "rust-partial-input-frame-reports-clean-eof"
            | "rust-tcp-read-assumes-complete-fixed-width-field" => &["io.framing"],
            "rust-connect-timeout-leaves-blocking-read-unbounded" => &["io.deadline"],
            "rust-response-read-waits-before-request-eof" => &["io.protocol-lifecycle"],
            "rust-tokio-select-restarts-read-exact" | "rust-tokio-select-restarts-write-all" => {
                &["concurrency.cancellation-safety"]
            }
            "rust-tokio-select-disabled-branch-spawns-task" => &["concurrency.task-lifecycle"],
            "rust-tower-calls-clone-after-ready-on-original" => &["reliability.backpressure"],
            "rust-tls-invalid-certificates" | "rust-tls-invalid-hostnames" => &["transport.tls"],
            "rust-reqwest-authorization-header-not-sensitive" => &["secrets.redaction"],
            "rust-rsa-signing-weak-digest" | "rust-weak-digest-for-prehash-signature" => {
                &["cryptography.weak-algorithm"]
            }
            "rust-process-launch-uses-unverified-executable-origin" => &["execution.origin"],
            "rust-predictable-shared-temp-file" => &["filesystem.temporary-files"],
            "rust-shared-temp-symlink-check-reopens-path"
            | "rust-path-prefix-checked-before-canonical-open"
            | "rust-recursive-delete-uses-unchecked-temp-path-join" => {
                &["filesystem.path-resolution"]
            }
            "rust-bare-command-uses-argument-search-path" => &["execution.origin"],
            "rust-child-wait-retains-piped-stdin" => &["process.lifecycle"],
            "rust-command-argument-exposes-credential" => &["secrets.process-arguments"],
            "rust-panic-discloses-service-account-token" => &["secrets.redaction"],
            "rust-credential-verdict-uses-byte-equality" => &["cryptography.verification"],
            "rust-command-reintroduces-removed-credential-env" => &["secrets.process-environment"],
            "rust-directory-verdict-discards-entry-errors" => &["filesystem.enumeration"],
            "rust-credential-written-before-private-file-mode"
            | "rust-credential-open-private-mode-applies-only-on-create" => {
                &["filesystem.permissions"]
            }
            _ => &[],
        }
    }
}

pub fn rust_review_rule(id: &str) -> Option<&'static RustReviewRule> {
    rules().find(|rule| rule.id == id)
}

pub fn rust_review_semantic_ids() -> impl Iterator<Item = &'static str> {
    rules().filter(|rule| rule.semantic).map(|rule| rule.id)
}

pub(super) fn rules() -> impl Iterator<Item = &'static RustReviewRule> {
    basics::RULES
        .iter()
        .chain(collections::RULES)
        .chain(sql::RULES)
        .chain(mocking::RULES)
        .chain(panics::RULES)
        .chain(design::RULES)
        .chain(tasks::RULES)
        .chain(test_state::RULES)
        .chain(tls::RULES)
        .copied()
        .chain([
            &select_io::RULE,
            &select_io::WRITE,
            &select_io::EAGER_SPAWN,
            &tokio_lifecycle::INTERVAL,
            &tokio_lifecycle::TRACKER,
            &tokio_lifecycle::DRAIN,
            &tokio_lifecycle::BUFFER,
            &tokio_lifecycle::WATCH,
            &tokio_lifecycle::SEMAPHORE,
            &tokio_lifecycle::NESTED_RUNTIME,
            &tower_ready::RULE,
            &buffered_input::DISCARD,
            &buffered_input::BYPASS,
            &loop_copies::RULE,
            &loop_work::SORT_EXTREMUM,
            &loop_work::SCRATCH,
            &string_allocations::CACHE_CLONE,
            &string_allocations::FORMAT_WRITE,
            &collection_lookup::MAP_SCAN,
            &collection_lookup::REBUILT_SET,
            &buffered_input::OVERCONSUME,
            &io_order::RAW_WRITE,
            &io_order::SHARED_CURSOR,
            &read_eof::RULE,
            &partial_io::REPEATED_PREFIX,
            &partial_io::FULL_BUFFER,
            &partial_io::PARTIAL_FRAME,
            &tcp_read::CONNECT_ONLY,
            &tcp_read::FIXED_FIELD,
            &socket_half_close::RULE,
            &compression::COMPRESSED_LIMIT,
            &compression::UNOBSERVED_FINISH,
            &async_shutdown::RULE,
            &blocking_chunks::RULE,
            &cache_recompute::RULE,
            &sparse_ids::RULE,
            &vectored_output::RULE,
            &truncate_before_validation::RULE,
            &verification_result::RULE,
            &file_offsets::APPEND_UPDATE,
            &file_offsets::WRAPPED_OFFSET,
            &reqwest_headers::RULE,
            &temp_file::RULE,
            &temp_file::CHECKED_OPEN,
            &child_pipe::RULE,
            &process_credential::RULE,
            &credential_flow::PANIC_CONTENTS,
            &credential_flow::COMPARE,
            &credential_flow::REINTRODUCED_ENV,
            &path_provenance::SEARCH_PATH,
            &path_provenance::UNCONSTRAINED_DELETE,
            &path_provenance::CHECKED_BEFORE_CANONICALIZATION,
            &directory_checks::RULE,
            &private_file::LATE_MODE,
            &private_file::CREATION_MODE,
            &executable_origin::RULE,
            &weak_rsa::RULE,
            &weak_prehash::RULE,
        ])
}

struct Review<'tree, 'text> {
    source: Source<'tree, 'text>,
    path: &'text str,
    findings: Vec<AgentFinding>,
}

impl Review<'_, '_> {
    fn location(&self, anchor: Node<'_>) -> Location {
        let start = anchor.start_position();
        let end = anchor.end_position();
        Location {
            path: self.path.to_owned(),
            range: LocationRange {
                start_line: (start.row + 1) as u32,
                start_col: Some((start.column + 1) as u32),
                end_line: Some((end.row + 1) as u32),
                end_col: Some((end.column + 1) as u32),
            },
            snippet: self
                .source
                .text(anchor)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned(),
            side: Side::New,
        }
    }

    fn report(&mut self, rule: &'static RustReviewRule, anchor: Node<'_>) {
        self.report_related(rule, anchor, &[]);
    }

    fn report_related(
        &mut self,
        rule: &'static RustReviewRule,
        anchor: Node<'_>,
        related: &[Node<'_>],
    ) {
        let locations = related.iter().map(|part| self.location(*part)).collect();
        self.report_locations(rule, anchor, locations);
    }

    fn report_locations(
        &mut self,
        rule: &'static RustReviewRule,
        anchor: Node<'_>,
        related: Vec<Location>,
    ) {
        let mut meta =
            HashMap::from([("references".to_owned(), serde_json::json!([rule.reference]))]);
        if let Some(cwe) = rule.cwe {
            meta.insert("cwe".to_owned(), serde_json::json!([cwe]));
        }
        if !rule.subcategories().is_empty() {
            meta.insert(
                "subcategory".to_owned(),
                serde_json::json!(rule.subcategories()),
            );
        }
        self.findings.push(AgentFinding {
            source: FindingSource {
                kind: FindingSourceKind::Analyzer,
                tool: "autoreview-rust".to_owned(),
                rule_id: Some(rule.id.to_owned()),
                aspect: None,
                backend: None,
            },
            category: rule.category.to_owned(),
            severity: rule.severity,
            confidence: if rule.semantic { 0.75 } else { 1.0 },
            title: rule.title.to_owned(),
            message: rule.message.to_owned(),
            location: self.location(anchor),
            related_locations: (!related.is_empty()).then_some(related),
            suggestion: None,
            tags: None,
            meta: Some(meta),
            suggested_patch: None,
        });
    }
}

#[cfg(test)]
fn analyze_file(path: &str, text: &str) -> Vec<AgentFinding> {
    analyze_with_manifest(path, text, None, true)
}

fn analyze_with_manifest(
    path: &str,
    text: &str,
    manifest: Option<&manifest::Manifest>,
    include_existing: bool,
) -> Vec<AgentFinding> {
    let Some(tree) = parser_for(Language::Rust).and_then(|mut parser| parser.parse(text, None))
    else {
        return Vec::new();
    };
    let root = tree.root_node();
    // Error recovery can hide a shadowing binding or attach an attribute to
    // the wrong item. Only make scope-based findings on a complete tree.
    if root.has_error() {
        return Vec::new();
    }
    let manifest = manifest.filter(|_| !weak_rsa::has_unresolved_item_expansion(root));
    let mut review = Review {
        source: Source::new(root, text),
        path,
        findings: Vec::new(),
    };
    for node in descendants(root) {
        if include_existing {
            basics::check(&mut review, node);
            collections::check(&mut review, node);
            sql::check(&mut review, node);
            mocking::check(&mut review, node);
            panics::check(&mut review, node);
            design::check(&mut review, node);
            tasks::check(&mut review, node);
            select_io::check(&mut review, node);
            tokio_lifecycle::check(&mut review, node);
            tower_ready::check(&mut review, node);
            buffered_input::check(&mut review, node);
            io_order::check(&mut review, node);
            read_eof::check(&mut review, node);
            partial_io::check(&mut review, node);
            tcp_read::check(&mut review, node);
            socket_half_close::check(&mut review, node);
            file_offsets::check(&mut review, node);
            truncate_before_validation::check(&mut review, node);
            loop_copies::check(&mut review, node);
            vectored_output::check(&mut review, node);
            loop_work::check(&mut review, node);
            string_allocations::check(&mut review, node);
            collection_lookup::check(&mut review, node);
            cache_recompute::check(&mut review, node);
            sparse_ids::check(&mut review, node);
            test_state::check(&mut review, node);
            tls::check(&mut review, node);
            reqwest_headers::check(&mut review, node);
            temp_file::check(&mut review, node);
            child_pipe::check(&mut review, node);
            process_credential::check(&mut review, node);
            credential_flow::check(&mut review, node);
            path_provenance::check(&mut review, node);
            directory_checks::check(&mut review, node);
            private_file::check(&mut review, node);
            executable_origin::check(&mut review, node);
        }
        if let Some(manifest) = manifest {
            weak_rsa::check(&mut review, node, manifest);
            weak_prehash::check(&mut review, node, manifest);
            compression::check(&mut review, node, manifest);
            async_shutdown::check(&mut review, node, manifest);
            blocking_chunks::check(&mut review, node, manifest);
            verification_result::check(&mut review, node, manifest);
        }
    }
    review.findings
}

pub fn run_rust_review(repo_root: &Path, changed_files: &[String]) -> Vec<AgentFinding> {
    let Ok(root) = repo_root.canonicalize() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let mut manifests = HashMap::new();
    for (path, include_existing) in rust_review_paths(changed_files) {
        let requested = repo_root.join(&path);
        let Ok(source) = requested.canonicalize() else {
            continue;
        };
        if source.starts_with(&root)
            && requested
                .symlink_metadata()
                .is_ok_and(|meta| meta.is_file())
        {
            let Ok(text) = std::fs::read_to_string(&source) else {
                continue;
            };
            let package = if source == root.join(&path) && may_use_manifest_rule(&text) {
                manifest::conventional_package(&source)
            } else {
                None
            };
            let manifest = match package {
                Some(package) => manifests
                    .entry(package.to_path_buf())
                    .or_insert_with(|| manifest::Manifest::load(&root, package))
                    .as_ref(),
                None => None,
            };
            if include_existing || manifest.is_some() {
                findings.extend(analyze_with_manifest(
                    &path,
                    &text,
                    manifest,
                    include_existing,
                ));
            }
        }
    }
    findings
}

fn rust_review_paths(changed_files: &[String]) -> Vec<(String, bool)> {
    let mut paths: Vec<_> = changed_files
        .iter()
        .filter(|path| path.ends_with(".rs"))
        .map(|path| (path.clone(), true))
        .collect();
    for manifest in changed_files.iter().map(Path::new) {
        if !manifest
            .file_name()
            .is_some_and(|name| name == "Cargo.toml")
        {
            continue;
        }
        let Some(package) = manifest.parent() else {
            continue;
        };
        for entry in ["src/lib.rs", "src/main.rs"] {
            let source = package.join(entry).to_string_lossy().replace('\\', "/");
            if !paths.iter().any(|(path, _)| *path == source) {
                paths.push((source, false));
            }
        }
    }
    paths
}

fn may_use_manifest_rule(text: &str) -> bool {
    text.contains("SigningKey")
        || text.contains("sign_prehash")
        || text.contains("UnparsedPublicKey")
        || (text.contains("BufWriter") && text.contains("shutdown"))
        || (text.contains("spawn_blocking") && text.contains("chunks"))
        || compression::may_use_compression(text)
}

pub(super) fn contains_inline_tests(text: &str) -> bool {
    let Some(tree) = parser_for(Language::Rust).and_then(|mut parser| parser.parse(text, None))
    else {
        return false;
    };
    let found = descendants(tree.root_node())
        .filter(|node| node.kind() == "attribute_item")
        .any(|node| {
            let attr: String = text[node.byte_range()]
                .chars()
                .filter(|ch| !ch.is_whitespace())
                .collect();
            matches!(
                attr.as_str(),
                "#[test]" | "#[cfg(test)]" | "#[tokio::test]" | "#[async_std::test]"
            ) || attr.starts_with("#[tokio::test(")
                || attr.starts_with("#[async_std::test(")
        });
    found
}
