use autoreview_schema::{artifact_config::PrivatePathScope, AnalysisCoverageIssue};
use globset::GlobSet;

use crate::analyzers::artifact_policy::compile_policy_paths;

use super::Rule;

pub(super) struct Scopes(Vec<(GlobSet, GlobSet)>);

impl Scopes {
    pub(super) fn compile(
        configured: &[PrivatePathScope],
        rule: &Rule,
        setting: &str,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self(
            configured
                .iter()
                .filter_map(|scope| {
                    let paths = compile_policy_paths(&scope.paths);
                    let result = paths.and_then(|paths| {
                        compile_policy_paths(&scope.destinations)
                            .map(|destinations| (paths, destinations))
                    });
                    match result {
                        Ok((paths, destinations))
                            if !paths.is_empty() && !destinations.is_empty() =>
                        {
                            Some((paths, destinations))
                        }
                        Ok(_) => None,
                        Err(error) => {
                            coverage.push(AnalysisCoverageIssue {
                                analyzer: "autoreview-frameworks".into(),
                                reason: "invalid_policy_glob".into(),
                                scope: "rule".into(),
                                path: Some(".autoreview/config.yaml".into()),
                                line: None,
                                rule: Some(rule.id.into()),
                                detail: format!("{setting} contains an invalid glob ({error})."),
                            });
                            None
                        }
                    }
                })
                .collect(),
        )
    }

    pub(super) fn selected(&self, paths: &[String]) -> Vec<String> {
        paths
            .iter()
            .filter(|path| self.destinations(path).next().is_some())
            .cloned()
            .collect()
    }

    pub(super) fn destinations<'scope>(
        &'scope self,
        path: &'scope str,
    ) -> impl Iterator<Item = &'scope GlobSet> {
        self.0
            .iter()
            .filter(move |(source, _)| source.is_match(path))
            .map(|(_, destinations)| destinations)
    }
}
