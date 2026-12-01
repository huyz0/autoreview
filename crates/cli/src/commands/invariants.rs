use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::json;

use self::catalog::{load_catalog, render_catalog, Binding, Candidate, Conditions};
use self::saved::load_saved;
use super::output::{counts, write_json, PageArgs};

mod acceptance;
pub(super) mod catalog;
pub(super) mod saved;
mod web;

pub(super) use web::{export_web, serve_web};

#[derive(Args)]
pub(crate) struct InvariantsArgs {
    /// Discovery catalog JSON. Omit to browse this repository's saved candidates.
    #[arg(long, global = true)]
    file: Option<PathBuf>,
    #[command(subcommand)]
    action: InvariantsAction,
}

#[derive(Subcommand)]
enum InvariantsAction {
    /// Show counts by category, lifecycle status, and verifier
    Summary,
    /// List compact candidate rows without reasoning or provenance
    List {
        #[arg(long)]
        category: Option<String>,
        /// Concrete repository-relative path to test against the candidate's conditions
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        language: Option<String>,
        #[arg(long)]
        status: Option<String>,
        /// Applicability qualifier recorded during discovery, such as planned
        #[arg(long)]
        applicability: Option<String>,
        #[arg(long)]
        verifier: Option<String>,
        #[command(flatten)]
        page: PageArgs,
    },
    /// Show a candidate's rule, conditions, rationale, sources, and check binding
    Show { id: String },
    /// Render the full discovery catalog as a human-readable Markdown report
    Render,
    /// Export a searchable HTML view of a discovery catalog or the saved inventory
    Web {
        /// HTML file to create
        #[arg(long)]
        output: PathBuf,
    },
    /// Open a local browser session for viewing and accepting saved invariants
    Serve,
    /// Record acceptance of the current version of a saved invariant
    Accept { id: String },
}

enum Entry {
    Candidate {
        item: Candidate,
        revision: String,
        status: &'static str,
    },
    Legacy(Legacy),
}

struct Legacy {
    id: String,
    title: String,
    category: String,
    verifier: &'static str,
    status: &'static str,
    file: PathBuf,
    evidence: Option<PathBuf>,
    binding: Option<Binding>,
    conditions: Option<Conditions>,
}

impl Entry {
    fn row(&self) -> Row<'_> {
        match self {
            Self::Candidate { item, status, .. } => Row {
                id: &item.id,
                title: &item.title,
                category: &item.category,
                verifier: &item.verification.kind,
                status,
                applicability: item.applicability.as_deref(),
                conditions: Some(&item.conditions),
            },
            Self::Legacy(item) => Row {
                id: &item.id,
                title: &item.title,
                category: &item.category,
                verifier: item.verifier,
                status: item.status,
                applicability: None,
                conditions: item.conditions.as_ref(),
            },
        }
    }
}

#[derive(Serialize)]
struct Row<'a> {
    id: &'a str,
    title: &'a str,
    category: &'a str,
    status: &'a str,
    verifier: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conditions: Option<&'a Conditions>,
}

pub(crate) fn run(repo: &Path, args: InvariantsArgs) -> anyhow::Result<()> {
    match &args.action {
        InvariantsAction::Web { output } => return export_web(output, None, args.file.is_none().then_some(repo), args.file.as_deref()),
        InvariantsAction::Serve => {
            anyhow::ensure!(args.file.is_none(), "serve uses the repository's saved invariants");
            return serve_web(repo, None, None);
        }
        InvariantsAction::Accept { id } => {
            anyhow::ensure!(args.file.is_none(), "accept requires an invariant saved in this repository");
            acceptance::accept(repo, id, None)?;
            println!("Accepted invariant '{id}'.");
            return Ok(());
        }
        _ => {}
    }
    let preview = args.file.is_some();
    let (entries, revision, coverage) = if let Some(path) = args.file {
        let catalog = load_catalog(&path)?;
        let entries = catalog
            .candidates
            .into_iter()
            .map(|item| {
                (
                    item.id.clone(),
                    Entry::Candidate {
                        item,
                        revision: catalog.revision.clone(),
                        status: "preview",
                    },
                )
            })
            .collect();
        (entries, Some(catalog.revision), catalog.source_coverage)
    } else {
        (load_saved(repo)?, None, Vec::new())
    };
    match args.action {
        InvariantsAction::Web { .. } | InvariantsAction::Serve | InvariantsAction::Accept { .. } => unreachable!("handled before loading the inventory"),
        InvariantsAction::Render => {
            let revision = revision
                .as_deref()
                .context("invariants render requires --file <PATH>")?;
            let candidates = entries.values().filter_map(|entry| match entry {
                Entry::Candidate { item, .. } => Some(item),
                Entry::Legacy(_) => None,
            });
            render_catalog(candidates, revision, &coverage)
        }
        InvariantsAction::Summary => {
            let rows: Vec<_> = entries.values().map(Entry::row).collect();
            write_json(
                &json!({"revision": revision, "sourceCoverage": coverage, "total": rows.len(),
                "byCategory": counts(rows.iter().map(|row| row.category)), "byStatus": counts(rows.iter().map(|row| row.status)),
                "byVerifier": counts(rows.iter().map(|row| row.verifier)),
                "byApplicability": counts(rows.iter().filter_map(|row| row.applicability))}),
            )
        }
        InvariantsAction::List {
            category,
            path,
            language,
            status,
            applicability,
            verifier,
            page,
        } => {
            let path = path.map(|path| path.replace('\\', "/"));
            let mut rows = Vec::new();
            for row in entries.values().map(Entry::row) {
                if category
                    .as_ref()
                    .is_some_and(|value| !row.category.eq_ignore_ascii_case(value))
                    || status
                        .as_ref()
                        .is_some_and(|value| !row.status.eq_ignore_ascii_case(value))
                    || applicability.as_ref().is_some_and(|value| {
                        row.applicability
                            .is_none_or(|qualifier| !qualifier.eq_ignore_ascii_case(value))
                    })
                    || verifier
                        .as_ref()
                        .is_some_and(|value| !row.verifier.eq_ignore_ascii_case(value))
                    || language.as_ref().is_some_and(|value| {
                        row.conditions.is_none_or(|scope| {
                            !scope.languages.is_empty()
                                && !scope
                                    .languages
                                    .iter()
                                    .any(|language| language.eq_ignore_ascii_case(value))
                        })
                    })
                {
                    continue;
                }
                if let Some(path) = &path {
                    let Some(conditions) = row.conditions else {
                        continue;
                    };
                    if !conditions.matches_path(path)? {
                        continue;
                    }
                }
                rows.push(row);
            }
            page.render(rows)
        }
        InvariantsAction::Show { id } => match entries
            .get(&id)
            .with_context(|| format!("invariant '{id}' was not found"))?
        {
            Entry::Candidate {
                item,
                revision,
                status,
            } => {
                let mut result = json!({"revision": revision, "status": status, "candidate": item});
                if !preview {
                    result["acceptance"] = acceptance::status(&repo.canonicalize()?, item, revision)?;
                    let drafts: Vec<_> = saved::generated_drafts(repo)?.into_iter().filter(|draft| draft.evidence["invariantId"].as_str() == Some(&id)).collect();
                    if !drafts.is_empty() { result["drafts"] = serde_json::to_value(drafts)?; }
                }
                write_json(&result)
            }
            Entry::Legacy(item) => {
                let root = repo.canonicalize()?;
                let evidence = item
                    .evidence
                    .as_ref()
                    .map(std::fs::read_to_string)
                    .transpose()?;
                write_json(
                    &json!({"candidate": entries[&id].row(), "binding": item.binding,
                    "artifact": item.file.strip_prefix(root)?, "detail": std::fs::read_to_string(&item.file)?, "evidence": evidence}),
                )
            }
        },
    }
}
