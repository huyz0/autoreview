use std::path::Path;

use autoreview_schema::{AgentFinding, LocationRange};

use super::{
    artifact_policy::{read_snapshot_file, Rule},
    marked_yaml::{document, Node},
    package_manager_pin::manifest_pin,
};

const CONFIG: &str = ".yarnrc.yml";
const MANIFEST: &str = "package.json";

pub(super) const RELEASE_AGE: Rule = Rule {
    id: "yarn-explicit-minimal-release-age-disabled",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-yarn",
    title: "Yarn configuration explicitly disables the default npm release-age gate",
    reference: "https://yarnpkg.com/configuration/yarnrc#npmMinimalAgeGate",
    enabled_by: "Pinned Yarn 4.15 or newer within major version 4",
};

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    if !paths
        .iter()
        .any(|path| matches!(path.as_str(), CONFIG | MANIFEST))
    {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    inspect(&root).into_iter().collect()
}

fn inspect(root: &Path) -> Option<AgentFinding> {
    let source = read_snapshot_file(root, Path::new(CONFIG))?;
    let config = document(&source)?;
    if !config.has_unique_direct_fields() || config.field("yarnPath").is_some() {
        return None;
    }
    let (key, value) = config.field("npmMinimalAgeGate")?;
    if !is_zero_duration(value) {
        return None;
    }
    let (version, pin) = manifest_pin(root, Path::new(MANIFEST), "yarn")?;
    // Yarn 4.15 changed the default from zero minutes to one day.
    if version.major != 4 || version.minor < 15 {
        return None;
    }
    let mut finding = RELEASE_AGE.finding(
        CONFIG,
        LocationRange {
            start_line: key.line,
            end_line: Some(value.end_line),
            ..Default::default()
        },
        "npmMinimalAgeGate",
        "This repository config sets a zero delay for the npm release-age gate. Remove the setting to use the pinned Yarn default, or choose a positive duration.".into(),
    );
    finding.related_locations = Some(vec![pin]);
    Some(finding)
}

fn is_zero_duration(value: &Node) -> bool {
    if value.is_tagged() || !(value.is_plain_scalar() || value.is_quoted_scalar()) {
        return false;
    }
    let Some(text) = value.text() else {
        return false;
    };
    let suffix =
        text.trim_start_matches(|character: char| character.is_ascii_digit() || character == '.');
    if !matches!(suffix, "" | "ms" | "s" | "m" | "h" | "d" | "w") {
        return false;
    }
    let number = &text[..text.len() - suffix.len()];
    if let Some((whole, fraction)) = number.split_once('.') {
        return !fraction.is_empty()
            && whole.bytes().all(|byte| byte == b'0')
            && fraction.bytes().all(|byte| byte == b'0');
    }
    !number.is_empty() && number.bytes().all(|byte| byte == b'0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_an_explicit_zero_gate_and_version_with_a_positive_default() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let paths = vec![MANIFEST.into()];
        for (pin, config, expected) in [
            ("yarn@4.15.0", "npmMinimalAgeGate: 0", true),
            ("yarn@4.17.0", "npmMinimalAgeGate: '0d'", true),
            ("yarn@4.15.1", "npmMinimalAgeGate: 0.0m", true),
            ("yarn@4.14.1", "npmMinimalAgeGate: 0", false),
            ("yarn@4.15.0", "npmMinimalAgeGate: '1d'", false),
            ("yarn@4.15.0", "npmMinimalAgeGate: .", false),
            ("yarn@4.15.0", "npmMinimalAgeGate: null", false),
            (
                "yarn@4.15.0",
                "npmMinimalAgeGate: 0\nyarnPath: .yarn/releases/yarn.cjs",
                false,
            ),
        ] {
            std::fs::write(
                root.join(MANIFEST),
                format!(r#"{{"packageManager":"{pin}"}}"#),
            )
            .unwrap();
            std::fs::write(root.join(CONFIG), config).unwrap();
            let hits = run(root, &paths);
            assert_eq!(hits.len(), usize::from(expected), "{pin} {config}");
            if let Some(hit) = hits.first() {
                assert_eq!(hit.location.path, CONFIG);
                assert_eq!(hit.related_locations.as_ref().unwrap()[0].path, MANIFEST);
            }
        }
    }
}
