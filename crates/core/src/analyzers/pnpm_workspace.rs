use std::{
    collections::BTreeSet,
    num::NonZeroU32,
    path::{Path, PathBuf},
};

use autoreview_schema::{AgentFinding, LocationRange};

use super::artifact_policy::{read_snapshot_file, Rule};
use super::marked_yaml::{document, Node};
use super::package_manager_pin::manifest_pin;

const WORKSPACE: &str = "pnpm-workspace.yaml";
const MANIFEST: &str = "package.json";
const REFERENCE: &str = "https://pnpm.io/settings/dependency-resolution";

const EXOTIC_SUBDEPS: Rule = Rule {
    id: "pnpm-exotic-subdependencies-allowed",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-pnpm-workspace",
    title: "pnpm workspace explicitly permits exotic transitive dependencies",
    reference: REFERENCE,
    enabled_by: "Pinned pnpm workspace configuration",
};

const RELEASE_AGE: Rule = Rule {
    id: "pnpm-release-age-gate-disabled",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-pnpm-workspace",
    title: "pnpm workspace explicitly disables the minimum release age",
    reference: REFERENCE,
    enabled_by: "Pinned pnpm workspace configuration",
};

const TRUST_POLICY: Rule = Rule {
    id: "pnpm-trust-policy-disabled",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-pnpm-workspace",
    title: "pnpm workspace explicitly disables the dependency trust policy",
    reference: REFERENCE,
    enabled_by: "Pinned pnpm workspace configuration",
};

const RELEASE_AGE_POLICY: Rule = Rule {
    id: "pnpm-workspace-minimum-release-age-policy",
    title: "pnpm workspace must declare the required minimum release age",
    enabled_by: "artifactChecks.dependencyReleaseAge pnpmMinimumDays",
    ..RELEASE_AGE
};

pub(super) const RULES: [&Rule; 4] = [
    &EXOTIC_SUBDEPS,
    &RELEASE_AGE,
    &TRUST_POLICY,
    &RELEASE_AGE_POLICY,
];

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    run_with_minimum_age(root, paths, None)
}

pub fn run_with_minimum_age(
    root: &Path,
    paths: &[String],
    minimum_days: Option<NonZeroU32>,
) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let workspaces: BTreeSet<PathBuf> = paths
        .iter()
        .filter_map(|path| {
            let path = Path::new(path);
            match path.file_name()?.to_str()? {
                WORKSPACE | MANIFEST => Some(path.with_file_name(WORKSPACE)),
                _ => None,
            }
        })
        .collect();
    workspaces
        .iter()
        .flat_map(|path| inspect(&root, path, minimum_days))
        .collect()
}

fn inspect(root: &Path, workspace: &Path, minimum_days: Option<NonZeroU32>) -> Vec<AgentFinding> {
    let Some(source) = read_snapshot_file(root, workspace) else {
        return Vec::new();
    };
    let Some(config) = document(&source) else {
        return Vec::new();
    };
    if !config.has_unique_direct_fields() || config.field("include").is_some() {
        return Vec::new();
    }
    let Some((version, pin)) = manifest_pin(root, &workspace.with_file_name(MANIFEST), "pnpm")
    else {
        return Vec::new();
    };
    if !(10..=12).contains(&version.major) {
        return Vec::new();
    }
    let path = git_path(workspace);
    let mut findings: Vec<_> = [
        ("blockExoticSubdeps", 26, &EXOTIC_SUBDEPS, "blockExoticSubdeps: false",
         "Set blockExoticSubdeps to true to restrict exotic dependency sources in transitive packages."),
        ("minimumReleaseAge", 16, &RELEASE_AGE, "minimumReleaseAge: 0",
         "Choose a positive minimum release age in minutes to delay newly published packages."),
        ("trustPolicy", 21, &TRUST_POLICY, "trustPolicy: off",
         "Use no-downgrade to require compatible publishing trust for dependency versions."),
    ]
    .into_iter()
    .filter_map(|(setting, introduced, rule, snippet, message)| {
        if version.major == 10 && version.minor < introduced {
            return None;
        }
        let (key, value) = config.field(setting)?;
        if value.is_tagged() {
            return None;
        }
        let disabled = match setting {
            "blockExoticSubdeps" => {
                value.is_plain_scalar() && matches!(value.text(), Some("false" | "False" | "FALSE"))
            }
            "minimumReleaseAge" => {
                value.is_plain_scalar() && value.text().is_some_and(|age| {
                    age.parse::<f64>().is_ok_and(|number| number == 0.0)
                })
            }
            "trustPolicy" => value.text() == Some("off"),
            _ => false,
        };
        if !disabled {
            return None;
        }
        let mut finding = rule.finding(
            &path,
            LocationRange {
                start_line: key.line,
                end_line: Some(key.line),
                ..LocationRange::default()
            },
            snippet,
            message.into(),
        );
        finding.related_locations = Some(pin.clone());
        Some(finding)
    })
    .collect();
    if let Some(days) = minimum_days {
        let supported = version.major > 10 || version.minor >= 16;
        let already_reported = findings
            .iter()
            .any(|finding| finding.source.rule_id.as_deref() == Some(RELEASE_AGE.id));
        if supported && !already_reported {
            if let Some(mut finding) = minimum_age_finding(&path, &config, days) {
                finding.related_locations = Some(pin);
                findings.push(finding);
            }
        }
    }
    findings
}

fn minimum_age_finding(path: &str, config: &Node, days: NonZeroU32) -> Option<AgentFinding> {
    let minimum = f64::from(days.get()) * 1440.0;
    let (line, sufficient) = if let Some((key, value)) = config.field("minimumReleaseAge") {
        if value.is_tagged() {
            return None;
        }
        let sufficient = value.is_plain_scalar()
            && value
                .text()
                .and_then(|number| number.parse::<f64>().ok())
                .is_some_and(|number| number.is_finite() && number >= minimum);
        (key.line, sufficient)
    } else {
        let anchor = config.fields().first().map_or(config, |(key, _)| key);
        (anchor.line, false)
    };
    (!sufficient).then(|| RELEASE_AGE_POLICY.finding(
        path,
        LocationRange { start_line: line, end_line: Some(line), ..Default::default() },
        "minimumReleaseAge",
        format!("Declare minimumReleaseAge of at least {minimum} minutes to meet the repository's {days}-day minimum."),
    ))
}

fn git_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::{run, EXOTIC_SUBDEPS, MANIFEST, RELEASE_AGE, TRUST_POLICY, WORKSPACE};

    #[test]
    fn pnpm_workspace_requires_a_supported_local_pin_and_literal_opt_outs() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let workspace = root.join("packages/demo");
        std::fs::create_dir_all(&workspace).unwrap();
        let paths = [
            "packages/demo/package.json".into(),
            "packages/demo/pnpm-workspace.yaml".into(),
        ];
        let settings = "packages: ['modules/*']\nblockExoticSubdeps: false\nminimumReleaseAge: 0\ntrustPolicy: off\n";
        std::fs::write(workspace.join(WORKSPACE), settings).unwrap();

        let exotic = (EXOTIC_SUBDEPS.id, 2);
        let age = (RELEASE_AGE.id, 3);
        let trust = (TRUST_POLICY.id, 4);
        for (version, expected) in [
            ("9.99.0", &[][..]),
            ("10.15.0", &[][..]),
            ("10.16.0", &[age][..]),
            ("10.21.0", &[age, trust][..]),
            ("10.26.0", &[exotic, age, trust][..]),
            ("11.3.0", &[exotic, age, trust][..]),
            ("12.15.0", &[exotic, age, trust][..]),
            ("13.0.0", &[][..]),
            ("10.26.0-rc.0", &[][..]),
            ("^10.26.0", &[][..]),
        ] {
            let manifest =
                format!("{{\n  \"private\": true,\n  \"packageManager\": \"pnpm@{version}\"\n}}\n");
            std::fs::write(workspace.join(MANIFEST), manifest).unwrap();
            let findings = run(root, &paths);
            let actual: Vec<_> = findings
                .iter()
                .map(|finding| {
                    assert_eq!(finding.location.path, paths[1]);
                    let evidence = finding.related_locations.as_deref().unwrap();
                    assert_eq!(evidence.len(), 1);
                    assert_eq!(evidence[0].path, paths[0]);
                    assert_eq!(evidence[0].range.start_line, 3);
                    (
                        finding.source.rule_id.as_deref().unwrap(),
                        finding.location.range.start_line,
                    )
                })
                .collect();
            assert_eq!(actual, expected, "{version}");
        }

        let valid = "{\"packageManager\":\"pnpm@12.15.0\"}";
        let conflicting = r#"{"packageManager":"pnpm@12.15.0","devEngines":{"packageManager":{"name":"pnpm","version":"11.3.0"}}}"#;
        let duplicate = r#"{"packageManager":"pnpm@12.15.0","packageManager":"pnpm@10.16.0"}"#;
        for manifest in [conflicting, duplicate, "{}"] {
            std::fs::write(workspace.join(MANIFEST), manifest).unwrap();
            assert!(run(root, &paths).is_empty(), "{manifest}");
        }
        std::fs::write(workspace.join(MANIFEST), valid).unwrap();
        let manifest_only = run(root, &paths[..1]);
        assert_eq!(manifest_only.len(), 3);
        std::fs::write(workspace.join(WORKSPACE), "minimumReleaseAge: -0.0\n").unwrap();
        assert_eq!(run(root, &paths).len(), 1);
        for source in [
            "packages: []\n",
            "blockExoticSubdeps: 'false'\nminimumReleaseAge: '0'\ntrustPolicy: false\n",
            "blockExoticSubdeps: true\nminimumReleaseAge: 1\ntrustPolicy: no-downgrade\n",
            "include: {'./policy.yaml': '*'}\nblockExoticSubdeps: false\n",
            "trustPolicy: off\ntrustPolicy: no-downgrade\n",
            "---\ntrustPolicy: off\n---\nminimumReleaseAge: 0\n",
        ] {
            std::fs::write(workspace.join(WORKSPACE), source).unwrap();
            assert!(run(root, &paths).is_empty(), "{source}");
        }
    }
}
