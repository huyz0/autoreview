use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use super::super::marked_yaml::Node;
use super::expression::{first_input, Input};

#[derive(Clone, Default)]
pub(super) struct Sources {
    non_text_inputs: BTreeSet<String>,
    environment: BTreeMap<String, Input>,
}

impl Sources {
    pub(super) fn workflow(workflow: &Node) -> Self {
        let mut types = BTreeMap::new();
        if let Some((_, triggers)) = workflow.field("on") {
            for event in ["workflow_dispatch", "workflow_call"] {
                let Some((_, inputs)) = triggers
                    .field(event)
                    .and_then(|(_, event)| event.field("inputs"))
                else {
                    continue;
                };
                for (key, declaration) in inputs.fields() {
                    let Some(name) = key.text() else { continue };
                    let non_text = declaration
                        .field("type")
                        .and_then(|(_, tag)| tag.text())
                        .is_some_and(|tag| matches!(tag, "boolean" | "number"));
                    types
                        .entry(name.to_ascii_lowercase())
                        .and_modify(|previous| *previous &= non_text)
                        .or_insert(non_text);
                }
            }
        }
        let sources = Self {
            non_text_inputs: types
                .into_iter()
                .filter_map(|(name, non_text)| non_text.then_some(name))
                .collect(),
            environment: BTreeMap::new(),
        };
        sources.with_environment(workflow).into_owned()
    }

    pub(super) fn with_environment(&self, owner: &Node) -> Cow<'_, Self> {
        let Some((_, environment)) = owner.field("env") else {
            return Cow::Borrowed(self);
        };
        let mut sources = self.clone();
        let mut seen = BTreeSet::new();
        for (key, value) in environment.fields() {
            let Some(name) = key.text().map(str::to_ascii_lowercase) else {
                continue;
            };
            sources.environment.remove(&name);
            if seen.insert(name.clone()) {
                if let Some(mut input) = value.text().and_then(|value| self.in_script(value)) {
                    input.declarations.push((key.line, value.end_line));
                    sources.environment.insert(name, input);
                }
            }
        }
        Cow::Owned(sources)
    }

    pub(super) fn in_script(&self, script: &str) -> Option<Input> {
        first_input(script, |path| self.resolve(path))
    }

    fn resolve(&self, path: &str) -> Option<Input> {
        if let Some(name) = path.strip_prefix("env.") {
            return self.environment.get(name).cloned();
        }
        let workflow_input = path
            .strip_prefix("inputs.")
            .or_else(|| path.strip_prefix("github.event.inputs."))
            .is_some_and(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                    && !self.non_text_inputs.contains(name)
            });
        (workflow_input || event_text(path)).then(|| Input {
            field: path.to_owned(),
            declarations: Vec::new(),
        })
    }
}

fn event_text(path: &str) -> bool {
    if matches!(
        path,
        "github.ref" | "github.head_ref" | "github.base_ref" | "github.ref_name"
    ) {
        return true;
    }
    let Some(field) = path.strip_prefix("github.event.") else {
        return false;
    };
    matches!(
        field,
        "comment.body"
            | "commits[].author.email"
            | "commits[].author.name"
            | "commits[].message"
            | "deployment.ref"
            | "discussion.body"
            | "discussion.title"
            | "head_commit.author.email"
            | "head_commit.author.name"
            | "head_commit.message"
            | "issue.body"
            | "issue.title"
            | "label.name"
            | "milestone.description"
            | "milestone.title"
            | "pages[].page_name"
            | "project.name"
            | "project_card.note"
            | "project_column.name"
            | "pull_request.body"
            | "pull_request.head.label"
            | "pull_request.head.ref"
            | "pull_request.head.repo.default_branch"
            | "pull_request.title"
            | "release.body"
            | "release.name"
            | "review.body"
            | "review_comment.body"
            | "workflow_run.head_branch"
            | "workflow_run.head_commit.message"
    )
}
