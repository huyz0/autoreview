use std::{
    borrow::Cow,
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

use autoreview_schema::{AgentFinding, LocationRange};

use super::{manifest_pin, read_snapshot_file, Rule};

const CONFIG: &str = ".npmrc";
const MANIFEST: &str = "package.json";
const KEY: &str = "min-release-age";
const MINIMUM_DAYS: f64 = 7.0;

pub(super) const RULE: Rule = Rule {
    id: "npm-project-minimum-release-age-policy",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-npm",
    title: "npm project configuration lacks a seven-day minimum release age",
    reference: "https://docs.npmjs.com/cli/v11/using-npm/config#min-release-age",
    enabled_by: "Project .npmrc with a sibling package.json pinning npm 11.10 or newer within major version 11",
};

pub(super) fn changed_configs(changed: &[String]) -> BTreeSet<PathBuf> {
    changed
        .iter()
        .map(Path::new)
        .filter(|path| {
            path.components().all(
                |component| matches!(component, Component::Normal(name) if name != "node_modules"),
            ) && matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some(CONFIG | MANIFEST)
            )
        })
        .filter_map(|path| Some(path.parent()?.join(CONFIG)))
        .collect()
}

pub(super) fn inspect(root: &Path, config: &Path) -> Option<AgentFinding> {
    let source = read_snapshot_file(root, config)?;
    let (version, pin) = manifest_pin(root, &config.with_file_name(MANIFEST), "npm")?;
    if version.major != 11 || version.minor < 10 {
        return None;
    }

    let (line, evidence) = match release_age(&source) {
        None => (1, "min-release-age is missing"),
        Some((line, Setting::Invalid)) => (line, "min-release-age is not a valid day count"),
        Some((line, Setting::Days(days))) if days < MINIMUM_DAYS => {
            (line, "min-release-age is below seven days")
        }
        Some(_) => return None,
    };
    let mut finding = RULE.finding(
        &config.to_string_lossy().replace('\\', "/"),
        LocationRange {
            start_line: line,
            end_line: Some(line),
            ..Default::default()
        },
        evidence,
        "Set min-release-age = 7 or higher in this project .npmrc to delay newly published npm package versions.".into(),
    );
    finding.related_locations = Some(pin);
    Some(finding)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Setting {
    Days(f64),
    Invalid,
    Environment,
}

fn release_age(source: &str) -> Option<(u32, Setting)> {
    let mut age = None;
    let mut array = false;
    let lines = source
        .lines()
        .enumerate()
        .flat_map(|(index, line)| line.split('\r').map(move |part| (index, part)));
    for (index, line) in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
            continue;
        }
        // npm/ini places subsequent assignments in the named section.
        if line.starts_with('[')
            && trimmed
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
                .is_some_and(|section| !section.contains(']'))
        {
            break;
        }
        let (key, value) = trimmed.split_once('=').unwrap_or((trimmed, "true"));
        let key = ini_field(key);
        if key == "min-release-age[]" {
            array = true;
        } else if key != KEY {
            continue;
        }
        let value = ini_field(value);
        let setting = if array {
            Setting::Invalid
        } else if value.contains("${") {
            Setting::Environment
        } else {
            parse_days(value.trim()).map_or(Setting::Invalid, Setting::Days)
        };
        age = Some((index as u32 + 1, setting));
    }
    age
}

fn ini_field(field: &str) -> Cow<'_, str> {
    let field = field.trim();
    if field.len() >= 2 {
        if field.starts_with('"') && field.ends_with('"') {
            return serde_json::from_str::<String>(field)
                .map(Cow::Owned)
                .unwrap_or(Cow::Borrowed(field));
        }
        if let Some(inner) = field
            .strip_prefix('\'')
            .and_then(|field| field.strip_suffix('\''))
        {
            return serde_json::from_str::<String>(inner)
                .map(Cow::Owned)
                .unwrap_or(Cow::Borrowed(inner));
        }
    }
    if !field.contains('\\') {
        return Cow::Borrowed(
            field
                .split([';', '#'])
                .next()
                .unwrap_or_default()
                .trim_end(),
        );
    }
    let mut value = String::new();
    let mut chars = field.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ';' | '#' => break,
            '\\' => match chars.next() {
                Some(next @ ('\\' | ';' | '#')) => value.push(next),
                next => {
                    value.push('\\');
                    value.extend(next);
                }
            },
            _ => value.push(ch),
        }
    }
    Cow::Owned(value.trim_end().into())
}

fn parse_days(value: &str) -> Option<f64> {
    if let Some((prefix, digits)) = value.split_at_checked(2) {
        let radix = match prefix {
            "0x" | "0X" => Some(16),
            "0o" | "0O" => Some(8),
            "0b" | "0B" => Some(2),
            _ => None,
        };
        if let Some(radix) = radix {
            return u64::from_str_radix(digits, radix)
                .ok()
                .map(|days| days as f64);
        }
    }
    value.parse::<f64>().ok().filter(|days| days.is_finite())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_configured_npm_release_age() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path().canonicalize().unwrap();
        let config = Path::new("apps/web/.npmrc");
        let manifest = config.with_file_name(MANIFEST);
        std::fs::create_dir_all(root.join(config.parent().unwrap())).unwrap();
        std::fs::write(root.join(&manifest), r#"{"packageManager":"npm@11.10.0"}"#).unwrap();
        for (text, expected_line) in [
            ("registry=https://packages.example.test/\n", Some(1)),
            (
                "# min-release-age=9\nmin-release-age-exclude[]=internal\n",
                Some(1),
            ),
            ("min-release-age=3\nmin-release-age=9\n", None),
            ("min-release-age=9\r\nmin-release-age=3\r\n", Some(2)),
            ("min-release-age=9 ; days\n", None),
            ("min-release-age=\"9.5\"\n", None),
            ("min-release-age=8e0\n", None),
            ("\"min-release-age\" = '0xa'\n", None),
            ("min-release-age=${NPM_RELEASE_AGE}\n", None),
            ("min-release-age=8days\n", Some(1)),
            ("min-release-age[]=8\nmin-release-age=9\n", Some(2)),
            ("[registry]\nmin-release-age=8\n", Some(1)),
        ] {
            std::fs::write(root.join(config), text).unwrap();
            let hit = inspect(&root, config);
            assert_eq!(
                hit.as_ref().map(|hit| hit.location.range.start_line),
                expected_line,
                "{text}"
            );
            if let Some(hit) = hit {
                assert_eq!(hit.source.rule_id.as_deref(), Some(RULE.id));
                assert_eq!(
                    hit.related_locations.unwrap()[0].path,
                    "apps/web/package.json"
                );
            }
        }
        std::fs::write(root.join(&manifest), r#"{"packageManager":"npm@11.9.0"}"#).unwrap();
        assert!(inspect(&root, config).is_none());
        assert_eq!(
            changed_configs(&[
                "apps/web/.npmrc".into(),
                "apps/web/package.json".into(),
                "other/package.json".into(),
                "node_modules/internal/.npmrc".into(),
                "../outside/.npmrc".into(),
                "apps/web/.npmrc.backup".into(),
            ]),
            BTreeSet::from([config.to_path_buf(), PathBuf::from("other/.npmrc")])
        );
    }
}
