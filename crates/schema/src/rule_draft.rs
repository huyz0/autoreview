//! A fixed rule that a review drafted for a finding of a model and tested. It
//! isn't used in reviews until the user takes it over.

use serde::{Deserialize, Serialize};

use crate::Finding;

/// Key in `Finding::meta` that holds a `RuleDraft`.
pub const RULE_DRAFT_META_KEY: &str = "ruleDraft";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDraft {
    pub rule_id: String,
    pub yaml: String,
    /// The patch that the rule was tested on, if it isn't the finding's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// How often the rule matches elsewhere in the repository. `None` if that
    /// wasn't checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_places: Option<usize>,
    /// The folder in the repository that the rule was taken from. `None` if
    /// the review drafted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl RuleDraft {
    pub fn of(finding: &Finding) -> Option<Self> {
        serde_json::from_value(finding.meta.as_ref()?.get(RULE_DRAFT_META_KEY)?.clone()).ok()
    }

    pub fn attach(&self, finding: &mut Finding) {
        if let Ok(value) = serde_json::to_value(self) {
            finding.meta.get_or_insert_with(Default::default).insert(RULE_DRAFT_META_KEY.into(), value);
        }
    }

    /// What was checked, for people.
    pub fn summary(&self) -> String {
        let elsewhere = match self.other_places {
            None => String::new(),
            Some(0) => " It matches nothing else in this repository.".into(),
            Some(1) => " It also matches 1 other place in this repository.".into(),
            Some(count) => format!(" It also matches {count} other places in this repository."),
        };
        let fix = match (&self.fix, &self.source) {
            (None, _) => "the suggested fix",
            (Some(_), None) => "a fix that the model wrote to test it",
            (Some(_), Some(_)) => "the fix that was saved with it",
        };
        let rule = match &self.source {
            None => format!("The drafted rule `{}`", self.rule_id),
            Some(folder) => format!("The rule `{}` from an earlier suggestion in `{folder}`", self.rule_id),
        };
        format!("{rule} matches this code, and no longer does with {fix}.{elsewhere}")
    }

    /// What to call the text of the fix, for people.
    pub fn fix_label(&self) -> &'static str {
        if self.source.is_some() { "The fix that was saved with it" } else { "The fix that the model wrote to test it" }
    }

    /// The command that checks the draft again and saves it.
    pub fn command(finding_id: &str, run_id: &str) -> String {
        format!("autoreview rules draft {finding_id} --run {run_id}")
    }
}
