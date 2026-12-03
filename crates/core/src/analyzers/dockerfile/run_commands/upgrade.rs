use std::borrow::Cow;

use autoreview_schema::{artifact_config::DockerfilePackageUpgradePolicy, AnalysisCoverageIssue};
use globset::GlobSet;

use crate::analyzers::artifact_policy::match_policy_paths;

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
        .map(|scope| {
            let paths = match_policy_paths(&scope.paths, &PACKAGE_UPGRADE, coverage);
            let mode = if scope.include_targeted {
                Mode::All
            } else {
                Mode::GlobalOnly
            };
            (paths, mode)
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
