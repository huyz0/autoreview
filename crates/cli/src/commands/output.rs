use std::collections::BTreeMap;
use std::io::{self, Write};

use globset::{GlobBuilder, GlobMatcher};
use serde::Serialize;

#[derive(clap::Args)]
pub(super) struct PageArgs {
    /// Maximum matching rows to return
    #[arg(long, default_value_t = 20)]
    limit: usize,
    /// Number of matching rows to skip
    #[arg(long, default_value_t = 0)]
    offset: usize,
}

impl PageArgs {
    pub(super) fn render<T: Serialize>(&self, rows: Vec<T>) -> anyhow::Result<()> {
        write_json(&self.select(rows)?)
    }

    pub(super) fn select<T>(&self, rows: Vec<T>) -> anyhow::Result<Page<T>> {
        anyhow::ensure!(self.limit > 0, "--limit must be greater than zero");
        let total = rows.len();
        let items: Vec<_> = rows
            .into_iter()
            .skip(self.offset)
            .take(self.limit)
            .collect();
        let end = self.offset.saturating_add(items.len());
        Ok(Page {
            total,
            next_offset: (end < total).then_some(end),
            items,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Page<T> {
    total: usize,
    next_offset: Option<usize>,
    items: Vec<T>,
}

pub(super) fn counts<K: Ord>(values: impl IntoIterator<Item = K>) -> BTreeMap<K, usize> {
    let mut counts = BTreeMap::new();
    for value in values {
        *counts.entry(value).or_default() += 1;
    }
    counts
}

pub(super) fn write_json(value: &impl Serialize) -> anyhow::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value)?;
    writeln!(output)?;
    Ok(())
}

pub(super) fn path_glob(pattern: &str) -> anyhow::Result<GlobMatcher> {
    let pattern = pattern.replace('\\', "/");
    Ok(GlobBuilder::new(&pattern)
        .literal_separator(true)
        .build()?
        .compile_matcher())
}
