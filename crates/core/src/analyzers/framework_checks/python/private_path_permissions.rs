use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{artifact_config::PrivatePathScope, AgentFinding, AnalysisCoverageIssue};

use super::super::{private_paths::Scopes, run_sources};
use super::{descendants, file_permission_facts, PythonBindings, Rule};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "python-private-path-permissions",
    category: "security",
    subcategories: &["filesystem.permissions"],
    title: "Python chmod requests group or other permissions on a configured private path",
    message: "Use an owner-only mode for this private path. Keep owner search permission for directories.",
    reference: "https://docs.python.org/3/library/os.html#os.chmod",
};

pub(in crate::analyzers::framework_checks) const SETTING: &str =
    "artifactChecks.pythonPrivatePathPermissions";

pub(in crate::analyzers::framework_checks) fn run(
    root: &Path,
    paths: &[String],
    configured: &[PrivatePathScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let scopes = Scopes::compile(configured, &RULE, SETTING, coverage);
    let selected = scopes.selected(paths);
    run_sources(
        root,
        &selected,
        |language| language == Language::Python,
        |path, source, syntax, _| {
            if path.ends_with(".pyi") || !source.contains("chmod") {
                return Vec::new();
            }
            let destinations: Vec<_> = scopes.destinations(path).collect();
            let file = PythonBindings::new(syntax, source, root, path);
            descendants(syntax)
                .filter(|node| node.kind() == "call")
                .filter_map(|call| file_permission_facts::chmod(&file, call))
                .filter(|facts| {
                    facts.mode & 0o077 != 0
                        && destinations
                            .iter()
                            .any(|glob| glob.is_match(&facts.destination))
                })
                .map(|facts| RULE.finding(facts.site, facts.related))
                .collect()
        },
    )
}
