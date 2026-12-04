mod basics;
mod collections;
mod design;
mod executable_origin;
mod manifest;
mod mocking;
mod panics;
mod reqwest_headers;
mod select_io;
mod sql;
pub(super) mod syntax;
mod tasks;
mod temp_file;
mod test_state;
mod tls;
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
            "rust-vec-set-len-before-initialization" => &["memory.initialization"],
            "rust-timeout-consumes-join-handle" => {
                &["reliability.cancellation", "concurrency.task-lifecycle"]
            }
            "rust-sqlx-pool-write-during-transaction" => &[
                "persistence.transaction-boundaries",
                "persistence.data-integrity",
            ],
            "rust-tokio-select-restarts-read-exact" => &["concurrency.cancellation-safety"],
            "rust-tls-invalid-certificates" | "rust-tls-invalid-hostnames" => &["transport.tls"],
            "rust-reqwest-authorization-header-not-sensitive" => &["secrets.redaction"],
            "rust-rsa-signing-weak-digest" | "rust-weak-digest-for-prehash-signature" => {
                &["cryptography.weak-algorithm"]
            }
            "rust-process-launch-uses-unverified-executable-origin" => &["execution.origin"],
            "rust-predictable-shared-temp-file" => &["filesystem.temporary-files"],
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
            &reqwest_headers::RULE,
            &temp_file::RULE,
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
            test_state::check(&mut review, node);
            tls::check(&mut review, node);
            reqwest_headers::check(&mut review, node);
            temp_file::check(&mut review, node);
            executable_origin::check(&mut review, node);
        }
        if let Some(manifest) = manifest {
            weak_rsa::check(&mut review, node, manifest);
            weak_prehash::check(&mut review, node, manifest);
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
    for (path, include_existing) in paths {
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
            let package = if (text.contains("SigningKey") || text.contains("sign_prehash"))
                && source == root.join(&path)
            {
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
