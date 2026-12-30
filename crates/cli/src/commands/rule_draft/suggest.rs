//! Drafts and tests a rule at the end of a review, for a finding of a model.

use std::path::Path;
use std::process::Command;
use std::time::Instant;

use anyhow::{ensure, Context};
use autoreview_core::analyzers::qedo::is_hidden;
use autoreview_core::{AgentBackend, ResolvedRulePack, Usage};
use autoreview_langsupport::{language_for_path, Language};
use autoreview_schema::{Finding, RuleDraft};

use super::super::credentials::Credentials;
use super::model::Author;
use super::suggested_fix::SuggestedFix;
use super::{overlaps, prompt_evidence, reach, scan, source_at, write_pack, Case, Draft, TestedOn};

/// A rule that matches more places than this is about a habit, not a mistake.
const MAX_OTHER_PLACES: usize = 20;

pub(crate) struct Suggester<'a> {
    pub(crate) repo: &'a Path,
    pub(crate) commit: &'a str,
    /// A checkout of `commit`.
    pub(crate) root: &'a Path,
    pub(crate) model: &'a str,
    pub(crate) deadline: Instant,
    pub(crate) packs: &'a [ResolvedRulePack],
    pub(in crate::commands) credentials: &'a Credentials,
}

/// A rule that passed all checks.
pub(crate) struct TestedRule {
    pub(crate) saved: RuleDraft,
    draft: Draft,
}

/// The language of `path`, if rules can be written for it.
pub(crate) fn rule_language(path: &str) -> Option<Language> {
    language_for_path(Path::new(path)).filter(|language| Language::from_rule_name(&format!("{language:?}")).is_some())
}

/// Without ast-grep, most rules can't be tested.
pub(crate) fn can_test_rules() -> bool {
    Command::new("ast-grep").arg("--version").output().is_ok_and(|output| output.status.success())
}

impl Suggester<'_> {
    pub(crate) fn draft(&self, backend: &dyn AgentBackend, finding: &Finding) -> (anyhow::Result<TestedRule>, Usage) {
        let (case, evidence) = match self.prepare(finding) {
            Ok(ready) => ready,
            Err(err) => return (Err(err), Usage::default()),
        };
        let author = Author { backend, model: self.model, deadline: Some(self.deadline), is_wanted: false, writes_fix: case.suggested.is_none() };
        let (rule, mut usage) = author.write(&evidence, &mut |proposal| {
            let (draft, tested_on) = case.check(proposal)?;
            self.accept(&case, draft, tested_on)
        });
        let judged = rule.and_then(|rule| {
            let reported = serde_json::json!({"line": evidence["reportedLine"], "startLine": evidence["excerptStartLine"], "code": evidence["reportedCode"]});
            author.judge(&rule.saved.yaml, &reported, &mut usage).map(|()| rule)
        });
        let judged = judged.map_err(|why| {
            // It can quote the code around the finding.
            let shows_credential = self.credentials.shown_in_rule(&finding.location.path, &format!("{why:#}"));
            if shows_credential { anyhow::anyhow!("the reason shows a credential from the source") } else { why }
        });
        (judged, usage)
    }

    fn prepare<'a>(&'a self, finding: &'a Finding) -> anyhow::Result<(Case<'a>, serde_json::Value)> {
        let path = &finding.location.path;
        let language = rule_language(path).context("rules can't be written for this language")?;
        let source = source_at(self.root, path, language)?;
        let suggested = SuggestedFix::build(self.repo, self.commit, finding, language).ok();
        let evidence = prompt_evidence(finding, language, &source, suggested.as_ref().map(|fix| fix.source.as_str()));
        Ok((Case { repo: self.repo, commit: self.commit, finding, language, root: self.root, clean: None, suggested, packs: self.packs }, evidence))
    }

    /// Nobody asked for this rule, so it has to pass more than `rules draft` asks for.
    fn accept(&self, case: &Case<'_>, draft: Draft, tested_on: TestedOn) -> anyhow::Result<TestedRule> {
        ensure!(draft.kind != "threshold", "a threshold changes a limit for the whole repository, which isn't about this mistake");
        let fix = match tested_on {
            TestedOn::Nothing => anyhow::bail!("the answer has no correction to test the rule on; put one before the rule, in a fenced block marked diff"),
            TestedOn::OwnFix(patch) => Some(patch),
            TestedOn::Commit | TestedOn::SuggestedFix => None,
        };
        // They are shown in a terminal, and to someone who decides by reading.
        let is_plain = |text: &str| !text.replace("\r\n", "\n").contains(|c| is_hidden(c) && !matches!(c, '\n' | '\t'));
        ensure!(is_plain(&draft.yaml) && fix.as_deref().is_none_or(is_plain), "the answer has characters that can't be seen");
        let path = &case.finding.location.path;
        ensure!(
            !self.credentials.shown_in_rule(path, &draft.yaml) && !fix.as_ref().is_some_and(|fix| self.credentials.shown_in_rule(path, fix)),
            "the answer shows a credential from the source"
        );
        let other_places = if draft.kind == "pattern" {
            let places = reach::other_places(&draft, case.language, &case.finding.location, self.root)?;
            if places.len() > MAX_OTHER_PLACES {
                let some: Vec<_> = places.iter().take(3).map(|(path, line)| format!("{path}:{line}")).collect();
                anyhow::bail!("the rule is too broad: it matches {} other places, such as {}", places.len(), some.join(", "));
            }
            Some(places.len())
        } else {
            None
        };
        Ok(TestedRule { saved: RuleDraft { rule_id: draft.id.clone(), yaml: draft.yaml.clone(), fix, other_places }, draft })
    }
}

impl TestedRule {
    /// Whether the rule that was drafted for one finding also reports another.
    pub(crate) fn reports(&self, root: &Path, finding: &Finding) -> anyhow::Result<bool> {
        let staging = tempfile::tempdir()?;
        let pack = write_pack(staging.path(), "rule-draft", &self.draft, &finding.id)?;
        let found = scan(&self.draft, &pack, root, &finding.location.path)?;
        Ok(found.iter().any(|other| overlaps(other.location.range, finding.location.range)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_core::analyzers::gitleaks;
    use autoreview_core::{InvokeRequest, InvokeResult};

    struct Refuses;

    impl AgentBackend for Refuses {
        fn invoke(&self, _: &InvokeRequest) -> anyhow::Result<InvokeResult> {
            let final_text = "```text\nINEXPRESSIBLE: 'swordfish1' is\u{1b}[2J above\n```".into();
            Ok(InvokeResult { final_text, usage: Usage::default(), wall_ms: 1 })
        }
    }

    #[test]
    fn a_reason_shows_no_credential_and_nothing_hidden() {
        let repo = autoreview_test_support::init_repo(&[("a.js", "const password = 'swordfish1';\nrun(1);\n")]);
        let value = |line: u32, rule: serde_json::Value| serde_json::json!({
            "id": "f-1", "fingerprints": {"primary": "p"}, "source": {"kind": "agent", "tool": "t", "ruleId": rule},
            "category": "correctness", "severity": "low", "confidence": 1.0, "title": "t", "message": "m",
            "location": {"path": "a.js", "range": {"startLine": line}, "snippet": "", "side": "new"},
        });
        let finding: Finding = serde_json::from_value(value(2, serde_json::Value::Null)).unwrap();
        let secret = serde_json::from_value(value(1, gitleaks::RULE_ID.into())).unwrap();
        for (credentials, expected) in [
            (Credentials::reported_in(&[], repo.path()), "in the DSL: 'swordfish1' is [2J above"),
            (Credentials::reported_in(&[secret], repo.path()), "the reason shows a credential from the source"),
        ] {
            let suggester = Suggester {
                repo: repo.path(), commit: "HEAD", root: repo.path(), model: "m",
                deadline: Instant::now() + std::time::Duration::from_secs(60), packs: &[], credentials: &credentials,
            };
            let Err(why) = suggester.draft(&Refuses, &finding).0 else { panic!("a rule was drafted") };
            assert!(why.to_string().ends_with(expected), "{why}");
        }
    }
}
