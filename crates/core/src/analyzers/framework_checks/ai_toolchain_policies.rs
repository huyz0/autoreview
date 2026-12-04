use std::path::Path;

use autoreview_schema::{
    artifact_config::ArtifactChecksConfig, AgentFinding, AnalysisCoverageIssue, Location, Side,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::{claude_settings, json_config, Rule};
use crate::analyzers::artifact_policy::{compile_policy_paths, source_lines};

pub(super) const CLAUDE_SETTING: &str = "artifactChecks.claudeProviderEndpoints";
pub(super) const IDE_SETTING: &str = "artifactChecks.ideRelativeExecutables";

pub(super) const CLAUDE_ENDPOINT: Rule = Rule {
    id: "claude-code-unapproved-provider-endpoint",
    category: "security",
    subcategories: &["ai.agent-configuration"],
    title: "Claude project settings override a provider endpoint outside the approved list",
    message: "Remove the override or configure a provider endpoint approved for this workspace.",
    reference: "https://code.claude.com/docs/en/settings",
};

pub(super) const IDE_EXECUTABLE: Rule = Rule {
    id: "vscode-unapproved-relative-executable",
    category: "security",
    subcategories: &["ai.agent-configuration"],
    title: "VS Code settings select a relative executable outside the approved toolchain",
    message: "Select the approved toolchain for this workspace.",
    reference: "https://code.visualstudio.com/docs/editing/workspaces/workspace-trust",
};

const ENDPOINT_KEYS: &[&str] = &["ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"];
const EXECUTABLE_KEYS: &[&str] = &[
    "php.validate.executablePath",
    "python.defaultInterpreterPath",
    "python.pythonPath",
    "terminal.integrated.shell.linux",
    "terminal.integrated.shell.osx",
    "terminal.integrated.shell.windows",
    "eslint.runtime",
];

pub(super) fn run(
    root: &Path,
    paths: &[String],
    config: &ArtifactChecksConfig,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let endpoints: Vec<_> = config
        .claude_provider_endpoints
        .iter()
        .map(|scope| (scope.paths.as_slice(), scope.allowed_endpoints.as_slice()))
        .collect();
    let executables: Vec<_> = config
        .ide_relative_executables
        .iter()
        .map(|scope| (scope.paths.as_slice(), scope.approved_paths.as_slice()))
        .collect();
    let mut findings = inspect_policy(
        root,
        paths,
        &endpoints,
        coverage,
        &CLAUDE,
        inspect_claude_endpoints,
    );
    findings.extend(inspect_policy(
        root,
        paths,
        &executables,
        coverage,
        &IDE,
        inspect_ide_executables,
    ));
    findings
}

struct Policy {
    rule: &'static Rule,
    setting: &'static str,
    accepts: fn(&str) -> bool,
    syntax: json_config::Syntax,
}

const CLAUDE: Policy = Policy {
    rule: &CLAUDE_ENDPOINT,
    setting: CLAUDE_SETTING,
    accepts: claude_settings::is_target,
    syntax: json_config::Syntax::Strict,
};
const IDE: Policy = Policy {
    rule: &IDE_EXECUTABLE,
    setting: IDE_SETTING,
    accepts: is_vscode_settings,
    syntax: json_config::Syntax::WithComments,
};

type Scopes<'a> = Vec<(GlobSet, &'a [String])>;

fn inspect_policy(
    root: &Path,
    paths: &[String],
    scopes: &[(&[String], &[String])],
    coverage: &mut Vec<AnalysisCoverageIssue>,
    policy: &Policy,
    inspect: fn(&str, &str, Node<'_>, &Scopes<'_>, &mut Vec<AgentFinding>),
) -> Vec<AgentFinding> {
    if scopes.is_empty() {
        return Vec::new();
    }
    let compiled: Scopes<'_> = scopes
        .iter()
        .filter_map(|(paths, allowed)| match compile_policy_paths(paths) {
            Ok(matcher) => Some((matcher, *allowed)),
            Err(error) => {
                coverage.push(AnalysisCoverageIssue {
                    analyzer: "autoreview-frameworks".into(),
                    reason: "invalid_policy_glob".into(),
                    scope: "rule".into(),
                    path: Some(".autoreview/config.yaml".into()),
                    line: None,
                    rule: Some(policy.rule.id.into()),
                    detail: format!(
                        "{} contains an invalid path glob ({error}).",
                        policy.setting
                    ),
                });
                None
            }
        })
        .collect();
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| compiled.iter().any(|(matcher, _)| matcher.is_match(path)))
        .cloned()
        .collect();
    json_config::inspect_files(
        root,
        &selected,
        policy.accepts,
        policy.syntax,
        |path, source, object, findings| inspect(path, source, object, &compiled, findings),
    )
}

fn inspect_claude_endpoints(
    path: &str,
    source: &str,
    object: Node<'_>,
    scopes: &Scopes<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((_, environment)) = json_config::member(object, source, "env") else {
        return;
    };
    let declared = |value: &str| value.starts_with("https://") || value.starts_with("http://");
    findings.extend(unapproved(
        path,
        source,
        environment,
        ENDPOINT_KEYS,
        scopes,
        &CLAUDE_ENDPOINT,
        declared,
    ));
}

fn inspect_ide_executables(
    path: &str,
    source: &str,
    object: Node<'_>,
    scopes: &Scopes<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let relative = |value: &str| {
        [
            "./",
            "../",
            ".\\",
            "..\\",
            "${workspaceFolder}/",
            "${workspaceFolder}\\",
        ]
        .iter()
        .any(|prefix| value.starts_with(prefix))
    };
    findings.extend(unapproved(
        path,
        source,
        object,
        EXECUTABLE_KEYS,
        scopes,
        &IDE_EXECUTABLE,
        relative,
    ));
}

fn is_vscode_settings(path: &str) -> bool {
    let path = Path::new(path);
    path.file_name().is_some_and(|name| name == "settings.json")
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|parent| parent == ".vscode")
}

fn unapproved(
    path: &str,
    source: &str,
    object: Node<'_>,
    keys: &[&str],
    scopes: &Scopes<'_>,
    rule: &Rule,
    applicable: impl Fn(&str) -> bool,
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    for &key in keys {
        let Some((name, value)) = json_config::member(object, source, key) else {
            continue;
        };
        let Some(value_text) = json_config::string(value, source) else {
            continue;
        };
        if !applicable(&value_text)
            || scopes
                .iter()
                .any(|(matcher, allowed)| matcher.is_match(path) && allowed.contains(&value_text))
        {
            continue;
        }
        let site = Location {
            path: path.into(),
            range: source_lines(source, &(name.start_byte()..value.end_byte())),
            snippet: key.into(),
            side: Side::New,
        };
        findings.push(rule.finding(site, Vec::new()));
    }
    findings
}
