use std::borrow::Cow;

use autoreview_schema::{artifact_config::DockerfilePackageUpgradePolicy, AnalysisCoverageIssue};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use super::{cache, Rule, DUPLICATE_STAGE_INSTRUCTION};

pub(in crate::analyzers) const PACKAGE_UPGRADE: Rule = Rule {
    id: "dockerfile-package-upgrade-policy",
    title: "Dockerfile RUN upgrades packages against repository policy",
    reference: "https://docs.docker.com/build/building/best-practices/#apt-get",
    enabled_by: "artifactChecks.dockerfilePackageUpgrades",
    ..DUPLICATE_STAGE_INSTRUCTION
};

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzers::dockerfile) enum Mode {
    #[default]
    Off,
    GlobalOnly,
    All,
}

pub(in crate::analyzers::dockerfile) fn compile(
    policies: &[DockerfilePackageUpgradePolicy],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<(GlobSet, Mode)> {
    policies
        .iter()
        .filter_map(|scope| {
            let build = || {
                let mut globs = GlobSetBuilder::new();
                for pattern in &scope.paths {
                    globs.add(GlobBuilder::new(pattern).literal_separator(true).build()?);
                }
                globs.build()
            };
            let mode = if scope.include_targeted {
                Mode::All
            } else {
                Mode::GlobalOnly
            };
            match build() {
                Ok(globs) => Some((globs, mode)),
                Err(error) => {
                    coverage.push(AnalysisCoverageIssue {
                        analyzer: PACKAGE_UPGRADE.tool.into(),
                        reason: "invalid_policy_glob".into(),
                        scope: "rule".into(),
                        path: Some(".autoreview/config.yaml".into()),
                        line: None,
                        rule: Some(PACKAGE_UPGRADE.id.into()),
                        detail: format!("Could not apply {}: {error}", PACKAGE_UPGRADE.enabled_by),
                    });
                    None
                }
            }
        })
        .collect()
}

pub(super) fn violates(mode: Mode, command: &str, args: &[Cow<'_, str>]) -> bool {
    if mode == Mode::Off {
        return false;
    }
    let Some((verb, flags, packages)) = cache::package_operation(args) else {
        return false;
    };
    let upgrade = match command {
        "apt-get" => matches!(verb, "upgrade" | "dist-upgrade"),
        "yum" | "dnf" => matches!(verb, "update" | "upgrade"),
        "zypper" => matches!(verb, "update" | "up"),
        "apk" => verb == "upgrade",
        _ => false,
    };
    let flag_family = if command == "yum" { "dnf" } else { command };
    upgrade
        && flags.iter().all(|flag| {
            cache::known_flag(flag_family, flag) || (command == "apk" && *flag == "--no-cache")
        })
        && (mode == Mode::All || packages.is_empty())
}
