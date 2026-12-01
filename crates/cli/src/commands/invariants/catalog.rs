use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use anyhow::Context;
use autoreview_core::rule_factory::validate_rule_path_id;
use serde::{Deserialize, Serialize};

use crate::commands::output::path_glob;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Catalog {
    schema_version: u32,
    pub(super) revision: String,
    #[serde(default)]
    pub(super) source_coverage: Vec<String>,
    pub(super) candidates: Vec<Candidate>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::commands) struct Candidate {
    pub(in crate::commands) id: String,
    pub(super) title: String,
    pub(super) category: String,
    pub(in crate::commands) rule: String,
    pub(in crate::commands) conditions: Conditions,
    reason: String,
    sources: Vec<Source>,
    pub(super) verification: Verification,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands) applicability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::commands) binding: Option<Binding>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::commands) struct Conditions {
    #[serde(default)]
    pub(in crate::commands) paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::commands) exclude_paths: Vec<String>,
    #[serde(default)]
    pub(in crate::commands) languages: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) inferred: bool,
}

impl Conditions {
    pub(in crate::commands) fn matches_path(&self, path: &str) -> anyhow::Result<bool> {
        let includes = self
            .paths
            .iter()
            .map(|glob| path_glob(glob))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let excludes = self
            .exclude_paths
            .iter()
            .map(|glob| path_glob(glob))
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(
            (includes.is_empty() || includes.iter().any(|glob| glob.is_match(path)))
                && !excludes.iter().any(|glob| glob.is_match(path)),
        )
    }

    pub(in crate::commands) fn applies_to(&self, path: &str) -> anyhow::Result<bool> {
        let language = autoreview_langsupport::language_for_path(Path::new(path))
            .map(|language| format!("{language:?}"));
        let extension = Path::new(path).extension().and_then(|ext| ext.to_str());
        Ok(self.matches_path(&path.replace('\\', "/"))?
            && (self.languages.is_empty()
                || self.languages.iter().any(|expected| {
                    language
                        .as_ref()
                        .is_some_and(|actual| expected.eq_ignore_ascii_case(actual))
                        || extension.is_some_and(|ext| {
                            expected.eq_ignore_ascii_case(ext)
                                || expected.eq_ignore_ascii_case(match ext {
                                    "md" | "mdx" => "Markdown",
                                    "yml" => "YAML",
                                    "tsx" => "TypeScript",
                                    "jsx" => "JavaScript",
                                    "py" => "Python",
                                    "rb" => "Ruby",
                                    "sh" | "bash" => "Shell",
                                    "ps1" => "PowerShell",
                                    "cc" | "cpp" | "cxx" | "hpp" => "C++",
                                    "cs" => "C#",
                                    "tf" | "tfvars" => "HCL",
                                    _ => ext,
                                })
                        })
                })))
    }
}

fn format_conditions(values: &[String]) -> String {
    if values.is_empty() {
        "Any".to_owned()
    } else {
        values
            .iter()
            .map(|value| format!("`{value}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Deserialize, Serialize)]
struct Source {
    label: String,
    url: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Verification {
    pub(super) kind: String,
    detail: String,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub(in crate::commands) enum Binding {
    Pattern {
        candidate_id: String,
        rule_id: String,
    },
    RulePack {
        pack_id: String,
        rule_id: String,
    },
    Skill {
        aspect: String,
        proposal_id: String,
    },
    Check {
        check_id: String,
        reference: String,
    },
}

impl Binding {
    fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::Pattern {
                candidate_id,
                rule_id,
            } => {
                validate_rule_path_id(candidate_id)?;
                validate_rule_path_id(rule_id)
            }
            Self::Skill {
                aspect,
                proposal_id,
            } => {
                validate_rule_path_id(aspect)?;
                validate_rule_path_id(proposal_id)
            }
            Self::RulePack { pack_id, rule_id } => {
                validate_rule_path_id(pack_id)?;
                validate_rule_path_id(rule_id)
            }
            Self::Check {
                check_id,
                reference,
            } => {
                anyhow::ensure!(
                    !check_id.trim().is_empty() && !reference.trim().is_empty(),
                    "a check binding needs an ID and reference"
                );
                Ok(())
            }
        }
    }

    pub(super) fn target_key(&self) -> Option<String> {
        match self {
            Self::Pattern { candidate_id, .. } => Some(format!("rule:{candidate_id}")),
            Self::Skill {
                aspect,
                proposal_id,
            } => Some(format!("skill:{aspect}:{proposal_id}")),
            Self::RulePack { pack_id, .. } => Some(format!("draft:{pack_id}")),
            Self::Check { .. } => None,
        }
    }
}

pub(super) fn load_catalog(path: &Path) -> anyhow::Result<Catalog> {
    let bytes =
        std::fs::read(path).with_context(|| format!("could not read {}", path.display()))?;
    let catalog: Catalog = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid invariant catalog {}", path.display()))?;
    anyhow::ensure!(
        catalog.schema_version == 1,
        "unsupported invariant catalog schema version {}",
        catalog.schema_version
    );
    anyhow::ensure!(
        matches!(catalog.revision.len(), 40 | 64)
            && catalog
                .revision
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()),
        "catalog revision must be a full Git commit ID"
    );
    let mut ids = std::collections::BTreeSet::new();
    for item in &catalog.candidates {
        validate_rule_path_id(&item.id)?;
        anyhow::ensure!(ids.insert(&item.id), "duplicate invariant ID '{}'", item.id);
        anyhow::ensure!(
            !item.sources.is_empty()
                && item
                    .sources
                    .iter()
                    .all(|source| !source.label.trim().is_empty() && !source.url.trim().is_empty()),
            "invariant '{}' needs a source label and link",
            item.id
        );
        for field in [
            &item.title,
            &item.category,
            &item.rule,
            &item.reason,
            &item.verification.kind,
            &item.verification.detail,
        ] {
            anyhow::ensure!(
                !field.trim().is_empty(),
                "invariant '{}' has an empty required field",
                item.id
            );
        }
        if let Some(binding) = &item.binding {
            binding.validate()?;
        }
        for glob in item
            .conditions
            .paths
            .iter()
            .chain(&item.conditions.exclude_paths)
        {
            path_glob(glob)
                .with_context(|| format!("invalid path condition on invariant '{}'", item.id))?;
        }
    }
    Ok(catalog)
}

pub(super) fn render_catalog<'a>(
    candidates: impl Iterator<Item = &'a Candidate>,
    revision: &str,
    coverage: &[String],
) -> anyhow::Result<()> {
    let mut categories = BTreeMap::<&str, Vec<&Candidate>>::new();
    for item in candidates {
        categories.entry(&item.category).or_default().push(item);
    }
    let total: usize = categories.values().map(Vec::len).sum();
    let mut markdown =
        format!("# Repository invariants\n\nRevision `{revision}` · {total} candidates\n");
    for (category, items) in &categories {
        writeln!(markdown, "\n- {category} ({})", items.len())?;
    }
    if !coverage.is_empty() {
        write!(markdown, "\n## Source coverage\n\n")?;
        for note in coverage {
            writeln!(markdown, "- {note}")?;
        }
    }
    for (category, items) in categories {
        writeln!(markdown, "\n## {category}")?;
        for item in items {
            writeln!(
                markdown,
                "\n### {} (`{}`)\n\n**Rule** {}",
                item.title, item.id, item.rule
            )?;
            write!(
                markdown,
                "\n**Conditions** Path {} · Language {}",
                format_conditions(&item.conditions.paths),
                format_conditions(&item.conditions.languages)
            )?;
            if !item.conditions.exclude_paths.is_empty() {
                write!(
                    markdown,
                    " · Excluded path {}",
                    format_conditions(&item.conditions.exclude_paths)
                )?;
            }
            if item.conditions.inferred {
                write!(markdown, " (inferred)")?;
            }
            if let Some(applicability) = &item.applicability {
                write!(markdown, "\n\n**Status** {applicability}")?;
            }
            write!(
                markdown,
                "\n\n**Reason** {}\n\n**Sources**\n\n",
                item.reason
            )?;
            for source in &item.sources {
                writeln!(markdown, "- [{}](<{}>)", source.label, source.url)?;
            }
            writeln!(markdown, "\n**Verification** {}", item.verification.detail)?;
        }
    }
    std::io::stdout().lock().write_all(markdown.as_bytes())?;
    Ok(())
}
