use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};

use anyhow::ensure;
use serde::{de::DeserializeOwned, Deserialize};

const FILTER_ENV: &str = "AUTOREVIEW_FIXTURE_RULE_IDS";

fn default_kind() -> String {
    "pattern".to_string()
}

#[derive(Debug, Deserialize)]
pub struct PatternRuleMeta {
    pub id: String,
    pub language: String,
    #[serde(default = "default_kind")]
    kind: String,
}

#[derive(Debug, Deserialize)]
pub struct TaintRuleMeta {
    pub id: String,
    pub language: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    pub category: String,
}

pub fn compiled_rules_dir() -> PathBuf {
    Path::new(env!("OUT_DIR")).join("compiled-rules")
}

pub fn source_rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("rules-builtin")
}

pub fn discover_pattern_rules() -> Vec<PatternRuleMeta> {
    let mut rules = discover_rules::<PatternRuleMeta>(&compiled_rules_dir(), false);
    rules.retain(|rule| rule.kind == "pattern");
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules
}

pub fn discover_taint_rules() -> Vec<TaintRuleMeta> {
    let mut rules = discover_rules::<TaintRuleMeta>(&source_rules_dir(), true);
    rules.retain(|rule| rule.kind == "taint");
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules
}

fn discover_rules<T: DeserializeOwned>(dir: &Path, skip_unrecognized: bool) -> Vec<T> {
    fn walk<T: DeserializeOwned>(dir: &Path, skip_unrecognized: bool, rules: &mut Vec<T>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, skip_unrecognized, rules);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("yml") {
                let contents = std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
                match serde_yaml::from_str(&contents) {
                    Ok(rule) => rules.push(rule),
                    Err(_) if skip_unrecognized => continue,
                    Err(error) => panic!(
                        "failed to parse {} as rule metadata: {error}",
                        path.display()
                    ),
                }
            }
        }
    }

    let mut rules = Vec::new();
    walk(dir, skip_unrecognized, &mut rules);
    rules
}

pub struct SelectedRules {
    pub pattern: Vec<PatternRuleMeta>,
    pub taint: Vec<TaintRuleMeta>,
}

pub fn selected_rules() -> Option<SelectedRules> {
    let value = match env::var(FILTER_ENV) {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => return None,
        Err(error) => panic!("could not read {FILTER_ENV}: {error}"),
    };
    let mut pattern = discover_pattern_rules();
    let mut taint = discover_taint_rules();
    let runnable: BTreeSet<_> = pattern
        .iter()
        .map(|rule| rule.id.as_str())
        .chain(taint.iter().map(|rule| rule.id.as_str()))
        .collect();
    let ids = parse_rule_ids(&value, &runnable).unwrap_or_else(|error| panic!("{error}"));
    pattern.retain(|rule| ids.contains(rule.id.as_str()));
    taint.retain(|rule| ids.contains(rule.id.as_str()));
    Some(SelectedRules { pattern, taint })
}

fn parse_rule_ids<'a>(
    value: &'a str,
    runnable: &BTreeSet<&str>,
) -> anyhow::Result<BTreeSet<&'a str>> {
    let ids: BTreeSet<_> = value.split(',').map(str::trim).collect();
    ensure!(
        !ids.contains(""),
        "{FILTER_ENV} requires one or more nonempty, comma-separated rule IDs"
    );
    let unknown: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| !runnable.contains(id))
        .collect();
    ensure!(
        unknown.is_empty(),
        "unknown pattern or taint fixture rule IDs in {FILTER_ENV}: {}",
        unknown.join(", ")
    );
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_rule_filter_accepts_one_or_more_exact_ids() {
        let runnable = BTreeSet::from(["pattern-id", "taint-id"]);
        let selected = parse_rule_ids("taint-id", &runnable).unwrap();
        assert_eq!(selected, BTreeSet::from(["taint-id"]));

        let selected = parse_rule_ids("taint-id, pattern-id, taint-id", &runnable).unwrap();
        assert_eq!(selected, BTreeSet::from(["pattern-id", "taint-id"]));
    }

    #[test]
    fn fixture_rule_filter_rejects_empty_and_unknown_ids() {
        let runnable = BTreeSet::from(["pattern-id", "taint-id"]);
        for empty in ["", " ", "pattern-id,"] {
            let error = parse_rule_ids(empty, &runnable).unwrap_err();
            assert!(error.to_string().contains("nonempty"));
        }
        for unknown in ["pattern", "Pattern-id", "different-id"] {
            let requested = format!("taint-id,{unknown}");
            let error = parse_rule_ids(&requested, &runnable).unwrap_err();
            assert!(error.to_string().contains(&format!(": {unknown}")));
        }
    }
}
