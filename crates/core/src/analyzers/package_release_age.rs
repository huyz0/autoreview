use std::path::Path;

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use toml_edit::Document;

use super::{
    artifact_policy::{read_snapshot_file, source_lines, Rule},
    package_manager_pin::manifest_pin,
};

mod bundler;
mod npm;
mod uv;

const BUN_CONFIG: &str = "bunfig.toml";
const BUN_MANIFEST: &str = "package.json";
const POETRY_CONFIG: &str = "poetry.toml";
const POETRY_MANIFEST: &str = "pyproject.toml";

const BUN: Rule = Rule {
    id: "bun-explicit-minimum-release-age-zero",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-bun",
    title: "Bun project configuration declares a zero minimum release age",
    reference: "https://bun.com/docs/runtime/bunfig#install-minimumreleaseage",
    enabled_by: "Project manifest pins Bun 1.3 or newer within major version 1",
};
const POETRY: Rule = Rule {
    id: "poetry-explicit-minimum-release-age-zero",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-poetry",
    title: "Poetry project configuration declares a zero minimum release age",
    reference: "https://python-poetry.org/docs/configuration/#solvermin-release-age",
    enabled_by: "Project requires Poetry 2.4 or newer within major version 2",
};
pub(super) const RULES: [&Rule; 5] = [&BUN, &POETRY, &bundler::RULE, &npm::RULE, &uv::RULE];

pub fn run(root: &Path, changed: &[String]) -> Vec<AgentFinding> {
    let bun_touched = changed
        .iter()
        .any(|path| matches!(path.as_str(), BUN_CONFIG | BUN_MANIFEST));
    let poetry_touched = changed
        .iter()
        .any(|path| matches!(path.as_str(), POETRY_CONFIG | POETRY_MANIFEST));
    let bundler_targets = bundler::changed_manifests(changed);
    let npm_targets = npm::changed_configs(changed);
    let uv_targets = uv::changed_projects(changed);
    if !bun_touched
        && !poetry_touched
        && bundler_targets.is_empty()
        && npm_targets.is_empty()
        && uv_targets.is_empty()
    {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if bun_touched {
        findings.extend(bun(&root));
    }
    if poetry_touched {
        findings.extend(poetry(&root));
    }
    findings.extend(
        bundler_targets
            .iter()
            .filter_map(|path| bundler::inspect(&root, path)),
    );
    findings.extend(
        npm_targets
            .iter()
            .filter_map(|path| npm::inspect(&root, path)),
    );
    findings.extend(
        uv_targets
            .into_iter()
            .filter_map(|path| uv::inspect(&root, path)),
    );
    findings
}

fn bun(root: &Path) -> Option<AgentFinding> {
    let range = zero_setting(root, BUN_CONFIG, "install", "minimumReleaseAge")?;
    let (version, pin) = manifest_pin(root, Path::new(BUN_MANIFEST), "bun")?;
    if version.major != 1 || version.minor < 3 {
        return None;
    }
    let mut finding = BUN.finding(
        BUN_CONFIG,
        range,
        "install.minimumReleaseAge = 0",
        "Choose a positive minimum release age in seconds if newly published dependencies should wait before resolution.".into(),
    );
    finding.related_locations = Some(pin);
    Some(finding)
}

fn poetry(root: &Path) -> Option<AgentFinding> {
    let range = zero_setting(root, POETRY_CONFIG, "solver", "min-release-age")?;
    let source = read_snapshot_file(root, Path::new(POETRY_MANIFEST))?;
    let project = Document::parse(source.as_str()).ok()?;
    let poetry = project
        .get("tool")?
        .as_table_like()?
        .get("poetry")?
        .as_table_like()?;
    let requirement = poetry.get("requires-poetry")?;
    if !supported_poetry(requirement.as_str()?) {
        return None;
    }
    let start = poetry.key("requires-poetry")?.span()?.start;
    let end = requirement.span()?.end;
    let pin = Location {
        path: POETRY_MANIFEST.into(),
        range: source_lines(&source, &(start..end)),
        snippet: "Project requires a supported Poetry release".into(),
        side: Side::New,
    };
    let mut finding = POETRY.finding(
        POETRY_CONFIG,
        range,
        "solver.min-release-age = 0",
        "Choose a positive minimum release age in days if newly published dependencies should wait before resolution.".into(),
    );
    finding.related_locations = Some(vec![pin]);
    Some(finding)
}

fn zero_setting(root: &Path, path: &str, section: &str, key: &str) -> Option<LocationRange> {
    let source = read_snapshot_file(root, Path::new(path))?;
    let config = Document::parse(source.as_str()).ok()?;
    let table = config.get(section)?.as_table_like()?;
    let value = table.get(key)?;
    if value.as_integer()? != 0 {
        return None;
    }
    let start = table.key(key)?.span()?.start;
    let end = value.span()?.end;
    Some(source_lines(&source, &(start..end)))
}

fn supported_poetry(requirement: &str) -> bool {
    let requirement = requirement.trim_matches(' ');
    let version = if let Some((lower, upper)) = requirement.split_once(',') {
        let Some(lower) = lower.trim_matches(' ').strip_prefix(">=") else {
            return false;
        };
        let Some(upper) = upper.trim_matches(' ').strip_prefix('<') else {
            return false;
        };
        if poetry_version(upper.trim_matches(' ')) != Some((3, 0, 0)) {
            return false;
        }
        lower.trim_matches(' ')
    } else {
        requirement
            .strip_prefix("==")
            .unwrap_or(requirement)
            .trim_matches(' ')
    };
    poetry_version(version).is_some_and(|(major, minor, _)| major == 2 && minor >= 4)
}

fn poetry_version(value: &str) -> Option<(u64, u64, u64)> {
    let mut parts = value.split('.');
    let number = |part: &str| {
        (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse::<u64>().ok())
            .flatten()
    };
    let major = number(parts.next()?)?;
    let minor = parts.next().map(number).unwrap_or(Some(0))?;
    let patch = parts.next().map(number).unwrap_or(Some(0))?;
    parts.next().is_none().then_some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_typed_zero_in_supported_root_project_configurations() {
        let root = tempfile::tempdir().unwrap();
        let write = |path, source| std::fs::write(root.path().join(path), source).unwrap();
        write(BUN_MANIFEST, r#"{ "packageManager": "bun@1.3.0" }"#);
        write(
            POETRY_MANIFEST,
            "[tool.poetry]\nrequires-poetry = \">=2.4,<3.0\"\n",
        );
        for (bun_config, poetry_config, count) in [
            (
                "[install]\nminimumReleaseAge = 0",
                "[solver]\nmin-release-age = 0",
                2,
            ),
            (
                "install.minimumReleaseAge = 0",
                "solver = { min-release-age = 0 }",
                2,
            ),
            (
                "[install]\nminimumReleaseAge = \"0\"",
                "[solver]\nmin-release-age = 0.0",
                0,
            ),
            (
                "\"install.minimumReleaseAge\" = 0",
                "[solver.sources]\nmin-release-age = 0",
                0,
            ),
        ] {
            write(BUN_CONFIG, bun_config);
            write(POETRY_CONFIG, poetry_config);
            let findings = run(root.path(), &[BUN_MANIFEST.into(), POETRY_MANIFEST.into()]);
            assert_eq!(findings.len(), count, "{bun_config} | {poetry_config}");
            for (finding, manifest) in findings.iter().zip([BUN_MANIFEST, POETRY_MANIFEST]) {
                assert_eq!(
                    finding.related_locations.as_ref().unwrap()[0].path,
                    manifest
                );
            }
        }
        write(BUN_CONFIG, "[install]\nminimumReleaseAge = 0");
        write(POETRY_CONFIG, "[solver]\nmin-release-age = 0");
        write(
            BUN_MANIFEST,
            r#"{
  "packageManager": "bun@1.3.0",
  "devEngines": {
    "packageManager": {
      "name": "bun",
      "version": "1.3.0"
    }
  }
}"#,
        );
        let bun_hits = run(root.path(), &[BUN_MANIFEST.into()]);
        assert_eq!(bun_hits.len(), 1);
        let pins = bun_hits[0].related_locations.as_ref().unwrap();
        assert_eq!(pins.len(), 2);
        assert!(pins[1].range.start_line <= 6 && pins[1].range.end_line.unwrap() >= 6);
        assert!(!supported_poetry(">=2.4,\n<3.0"));
        write(BUN_MANIFEST, r#"{ "packageManager": "bun@1.2.9" }"#);
        write(
            POETRY_MANIFEST,
            "[tool.poetry]\nrequires-poetry = \">=2.3,<3\"\n",
        );
        assert!(run(root.path(), &[BUN_CONFIG.into(), POETRY_CONFIG.into()]).is_empty());
    }
}
