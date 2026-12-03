use std::{collections::BTreeSet, path::Path};

use anyhow::Result;
use autoreview_schema::AnalysisCoverageIssue;
use tree_sitter::{Parser, Tree};

use super::syntax::{Format, Resource, Source};
use super::{incomplete, read_snapshot_file};

pub(super) fn is_primary_name(name: &str) -> bool {
    !name.starts_with('.')
        && !matches!(name, "override.tf" | "override.tf.json")
        && !name.ends_with("_override.tf")
        && !name.ends_with("_override.tf.json")
}

pub(super) struct Siblings<'a> {
    pub root: &'a Path,
    pub selected: &'a BTreeSet<&'a str>,
    pub hcl: &'a mut Option<Parser>,
    pub json: &'a mut Option<Parser>,
}

impl Siblings<'_> {
    pub(super) fn visit(
        &mut self,
        directory: &Path,
        coverage: &mut Vec<AnalysisCoverageIssue>,
        mut inspect: impl FnMut(&str, &Source<'_>, &str, &Resource<'_>),
    ) -> Result<bool> {
        if coverage.iter().any(|issue| {
            issue
                .path
                .as_deref()
                .and_then(|path| Path::new(path).parent())
                == Some(directory)
        }) {
            return Ok(false);
        }
        let mut entries =
            std::fs::read_dir(self.root.join(directory))?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let basename = entry.file_name();
            let Some(name) = basename.to_str() else {
                continue;
            };
            let Some(format) = Format::for_path(name) else {
                continue;
            };
            if name.starts_with('.') || entry.file_type()?.is_dir() {
                continue;
            }
            if !is_primary_name(name) {
                // Overriding declarations can replace fields or entire blocks.
                return Ok(false);
            }
            let relative = directory.join(name).to_string_lossy().replace('\\', "/");
            if self.selected.contains(relative.as_str()) {
                continue;
            }
            let Some(text) = read_snapshot_file(self.root, Path::new(&relative)) else {
                coverage.push(incomplete(
                    &relative,
                    "read_failed",
                    None,
                    "Could not read related",
                ));
                return Ok(false);
            };
            let parser = match format {
                Format::Hcl => &mut *self.hcl,
                Format::Json => &mut *self.json,
            };
            if parser.is_none() {
                *parser = Some(format.parser()?);
            }
            let source = Source {
                format,
                text: &text,
            };
            let tree = parser.as_mut().and_then(|parser| parser.parse(&text, None));
            let Some(document) = tree
                .as_ref()
                .map(Tree::root_node)
                .filter(|root| source.valid_document(*root))
            else {
                coverage.push(incomplete(
                    &relative,
                    "parse_failed",
                    None,
                    "Could not parse related",
                ));
                return Ok(false);
            };
            for resource in source.resources(document) {
                if let Some(kind) = source.key_name(resource.kind) {
                    inspect(&relative, &source, &kind, &resource);
                }
            }
        }
        Ok(true)
    }
}

pub(super) fn direct_reference(reference: &str) -> Option<(&str, &str, &str)> {
    let mut parts = reference.split('.').map(str::trim);
    let (kind, name, field) = (parts.next()?, parts.next()?, parts.next()?);
    let mut chars = name.chars();
    if parts.next().is_some()
        || !chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        || !chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
    {
        return None;
    }
    Some((kind, name, field))
}
