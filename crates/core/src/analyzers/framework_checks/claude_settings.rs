use std::path::Path;

use autoreview_schema::{AgentFinding, Location, Side};
use tree_sitter::Node;

use super::{json_config, Rule};
use crate::analyzers::artifact_policy::source_lines;

const AUTO_APPROVAL_KEY: &str = "enableAllProjectMcpServers";
const NESTED_SANDBOX_KEY: &str = "enableWeakerNestedSandbox";

pub(super) const AUTO_APPROVAL: Rule = Rule {
    id: "claude-code-project-mcp-auto-approval",
    category: "security",
    subcategories: &["ai.agent-configuration"],
    title: "Claude Code project settings approve all project MCP servers",
    message: "Require approval per server in trusted workspaces. Disable blanket MCP approval in the project settings.",
    reference: "https://code.claude.com/docs/en/settings-reference#enableallprojectmcpservers",
};

pub(super) const WEAKER_SANDBOX: Rule = Rule {
    id: "claude-code-project-sandbox-weakened",
    category: "security",
    subcategories: &["ai.agent-configuration"],
    title: "Claude Code project settings request weaker nested sandboxing",
    message: "Keep the standard sandbox isolation unless an outer container provides the required isolation.",
    reference: "https://code.claude.com/docs/en/settings-reference#sandboxenableweakernestedsandbox",
};

pub(super) fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    json_config::inspect_files(root, paths, is_target, json_config::Syntax::Strict, inspect)
}

pub(super) fn is_target(path: &str) -> bool {
    let path = Path::new(path);
    path.parent()
        .and_then(Path::file_name)
        .is_some_and(|directory| directory == ".claude")
        && matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("settings.json" | "settings.local.json")
        )
}

fn inspect(path: &str, source: &str, config: Node<'_>, findings: &mut Vec<AgentFinding>) {
    if let Some(field) = enabled(config, source, AUTO_APPROVAL_KEY) {
        findings.push(
            AUTO_APPROVAL.finding(location(path, source, field, AUTO_APPROVAL_KEY), Vec::new()),
        );
    }
    if let Some((_, sandbox)) = json_config::member(config, source, "sandbox") {
        if let (Some(enabled_field), Some(weaker_field)) = (
            enabled(sandbox, source, "enabled"),
            enabled(sandbox, source, NESTED_SANDBOX_KEY),
        ) {
            findings.push(WEAKER_SANDBOX.finding(
                location(path, source, weaker_field, NESTED_SANDBOX_KEY),
                vec![location(path, source, enabled_field, "sandbox.enabled")],
            ));
        }
    }
}

fn enabled<'tree>(
    object: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let (key, value) = json_config::member(object, source, name)?;
    (value.kind() == "true").then_some((key, value))
}

fn location(path: &str, source: &str, (key, value): (Node<'_>, Node<'_>), name: &str) -> Location {
    Location {
        path: path.into(),
        range: source_lines(source, &(key.start_byte()..value.end_byte())),
        snippet: format!("{name}: true"),
        side: Side::New,
    }
}
