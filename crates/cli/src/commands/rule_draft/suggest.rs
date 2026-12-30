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
use super::model::{readable, Author};
use super::saved::{is_free, Suggestion};
use super::suggested_fix::fix_of;
use super::{ensure_new, overlaps, prepare, prompt_evidence, reach, scan, source_at, write_pack, Case, Draft, TestedOn};

/// A rule that matches more places than this is about a habit, not a mistake.
const MAX_OTHER_PLACES: usize = 20;
/// How many rules in the repository a finding is compared with.
const MAX_COMPARED: usize = 20;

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

    /// Tests a rule again that an earlier review suggested for `finding`.
    pub(crate) fn recheck(&self, earlier: &Suggestion, finding: &Finding) -> anyhow::Result<TestedRule> {
        let (case, _) = self.prepare(finding)?;
        let (draft, tested_on) = case.recheck(&earlier.draft).map_err(readable)?;
        let mut rule = self.accept(&case, draft, tested_on)?;
        rule.saved.source = Some(earlier.folder());
        Ok(rule)
    }

    /// A rule that was suggested for another finding and reports this one too.
    pub(crate) fn covering<'s>(&self, saved: &'s [Suggestion], finding: &Finding, deadline: Instant) -> Option<&'s Suggestion> {
        let language = rule_language(&finding.location.path)?;
        // One for another language or category costs next to nothing.
        let fitting = saved.iter().filter_map(|earlier| Some((earlier, prepare(&earlier.draft.yaml, finding, language).ok()?)));
        fitting.filter(|(_, draft)| draft.kind != "threshold").take(MAX_COMPARED).take_while(|_| Instant::now() < deadline).find(|(_, draft)| {
            // One that reports everything says nothing about this mistake.
            let is_narrow = || draft.kind != "pattern" || reach::other_places(draft, language, &finding.location, self.root).is_ok_and(|found| !found.are_more_than(MAX_OTHER_PLACES));
            reports(draft, self.root, finding).unwrap_or(false) && is_narrow()
        }).map(|(earlier, _)| earlier)
    }

    fn prepare<'a>(&'a self, finding: &'a Finding) -> anyhow::Result<(Case<'a>, serde_json::Value)> {
        let path = &finding.location.path;
        let language = rule_language(path).context("rules can't be written for this language")?;
        let source = source_at(self.root, path, language)?;
        let suggested = fix_of(self.repo, self.commit, finding, language).ok();
        let evidence = prompt_evidence(finding, language, &source, suggested.as_ref().map(|fix| fix.source.as_str()));
        Ok((Case { repo: self.repo, commit: self.commit, finding, language, root: self.root, clean: None, suggested }, evidence))
    }

    /// Nobody asked for this rule, so it has to pass more than `rules draft` asks for.
    fn accept(&self, case: &Case<'_>, draft: Draft, tested_on: TestedOn) -> anyhow::Result<TestedRule> {
        ensure!(draft.kind != "threshold", "a threshold changes a limit for the whole repository, which isn't about this mistake");
        let fix = match tested_on {
            TestedOn::Nothing => anyhow::bail!("the answer has no correction to test the rule on; put one before the rule, in a fenced block marked diff"),
            TestedOn::OwnFix(patch) => Some(patch),
            TestedOn::Commit | TestedOn::SuggestedFix => None,
        };
        ensure_new(&draft.id, self.repo, self.packs)?;
        ensure!(is_free(self.repo, &draft.id, &case.finding.id), "a rule that was suggested earlier has the ID '{}'", draft.id);
        ensure!(is_plain(&draft.yaml) && fix.as_deref().is_none_or(is_plain), "the answer has characters that can't be seen");
        let path = &case.finding.location.path;
        ensure!(
            !self.credentials.shown_in_rule(path, &draft.yaml) && !fix.as_ref().is_some_and(|fix| self.credentials.shown_in_rule(path, fix)),
            "the answer shows a credential from the source"
        );
        let other_places = if draft.kind == "pattern" {
            let found = reach::other_places(&draft, case.language, &case.finding.location, self.root)?;
            if found.are_more_than(MAX_OTHER_PLACES) {
                let some: Vec<_> = found.places.iter().take(3).map(|(path, line)| format!("{path}:{line}")).collect();
                anyhow::bail!("the rule is too broad: it matches {} other places, such as {}", found.count(), some.join(", "));
            }
            Some(found.places.len())
        } else {
            None
        };
        Ok(TestedRule { saved: RuleDraft { rule_id: draft.id.clone(), yaml: draft.yaml.clone(), fix, other_places, source: None }, draft })
    }
}

impl TestedRule {
    /// Whether the rule that was drafted for one finding also reports another.
    pub(crate) fn reports(&self, root: &Path, finding: &Finding) -> anyhow::Result<bool> {
        reports(&self.draft, root, finding)
    }
}

fn reports(draft: &Draft, root: &Path, finding: &Finding) -> anyhow::Result<bool> {
    let staging = tempfile::tempdir()?;
    let pack = write_pack(staging.path(), "rule-draft", draft, &finding.id)?;
    let found = scan(draft, &pack, root, &finding.location.path)?;
    Ok(found.iter().any(|other| overlaps(other.location.range, finding.location.range)))
}

/// Whether a terminal and a reader see all of `text`.
pub(super) fn is_plain(text: &str) -> bool {
    !text.replace("\r\n", "\n").contains(|c| is_hidden(c) && !matches!(c, '\n' | '\t'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::super::credentials::credentials_in;
    use super::super::super::revision::resolve_commit;
    use autoreview_core::analyzers::gitleaks;
    use autoreview_core::{InvokeRequest, InvokeResult};

    /// Always the same answer.
    struct Answers(String);

    impl AgentBackend for Answers {
        fn invoke(&self, _: &InvokeRequest) -> anyhow::Result<InvokeResult> {
            Ok(InvokeResult { final_text: self.0.clone(), usage: Usage::default(), wall_ms: 1 })
        }
    }

    fn finding(path: &str, line: u32, rule: Option<&str>) -> Finding {
        serde_json::from_value(serde_json::json!({
            "id": "f-1", "fingerprints": {"primary": "p"}, "source": {"kind": "agent", "tool": "t", "ruleId": rule},
            "category": "correctness", "severity": "low", "confidence": 1.0, "title": "t", "message": "m",
            "location": {"path": path, "range": {"startLine": line}, "snippet": "", "side": "new"},
        })).unwrap()
    }

    fn secret_in(root: &Path, path: &str, line: u32) -> Credentials {
        let secret = serde_json::from_value(serde_json::to_value(finding(path, line, Some(gitleaks::RULE_ID))).unwrap()).unwrap();
        credentials_in(&[secret], root)
    }

    /// Why `answer` leads to no suggestion for line 2 of `a.js`.
    fn refusal(root: &Path, answer: &str, credentials: &Credentials, seconds: u64) -> String {
        let deadline = Instant::now() + std::time::Duration::from_secs(seconds);
        let commit = &resolve_commit(root, "HEAD").unwrap();
        let suggester = Suggester { repo: root, commit, root, model: "m", deadline, packs: &[], credentials };
        match suggester.draft(&Answers(answer.into()), &finding("a.js", 2, None)).0 {
            Ok(_) => panic!("suggested: {answer}"),
            Err(why) => why.to_string(),
        }
    }

    #[test]
    fn a_rule_that_nobody_asked_for_has_to_be_good() {
        if !can_test_rules() {
            return;
        }
        let habit = "run(1);\n".repeat(21);
        let source = "const password = 'swordfish1';\nconst f = () => { run(1); };\n";
        let repo = autoreview_test_support::init_repo(&[("a.js", source), ("b.js", &habit)]);
        let secret = secret_in(repo.path(), "a.js", 1);
        let answer = |fix: &str, rule: &str| format!(
            "```diff\n--- a/a.js\n+++ b/a.js\n@@ -2 +2 @@\n-const f = () => {{ run(1); }};\n+const f = {fix};\n```\n```yaml\nid: runs-one\nlanguage: JavaScript\ncategory: correctness\nseverity: warning\nmessage: m\n{rule}\n```"
        );
        let narrow = "rule: {pattern: run(1), not: {precedes: {pattern: run($A), stopBy: end}}, inside: {kind: program, has: {pattern: \"const $A = $B\", stopBy: end}, stopBy: end}}";
        for (answer, seconds, expected) in [
            (answer("() => { run(2); }", "rule: {pattern: run(1)}"), 60, "it matches 21 other places, such as b.js:1"),
            (answer("() => { run(2); }", "kind: threshold\nmetric: long-method\nthreshold: 0"), 60, "a threshold only fits"),
            (answer("() => { run('swordfish1'); }", narrow), 60, "the answer shows a credential"),
            (answer("() => { run(2); }", &format!("{narrow}\nmetadata: {{note: swordfish1}}")), 60, "the answer shows a credential"),
            // All that is wrong with this one is that the second question isn't answered.
            (answer("() => { run(2); }", narrow), 60, "no readable verdict"),
            (answer("() => { run(2); }", narrow), 0, "no time was left"),
        ] {
            let why = refusal(repo.path(), &answer, &secret, seconds);
            assert!(why.contains(expected), "{expected}: {why}\n{answer}");
        }

        let commit = &resolve_commit(repo.path(), "HEAD").unwrap();
        let suggester = Suggester { repo: repo.path(), commit, root: repo.path(), model: "m", deadline: Instant::now(), packs: &[], credentials: &secret };
        let finding = finding("a.js", 2, None);
        let case = suggester.prepare(&finding).unwrap().0;
        let draft = Draft { yaml: String::new(), id: "t".into(), kind: "threshold".into(), emitted_id: "t".into() };
        let Err(why) = suggester.accept(&case, draft, TestedOn::SuggestedFix) else { panic!("a threshold was accepted") };
        assert!(why.to_string().starts_with("a threshold changes a limit"), "{why}");
    }

    #[test]
    fn a_reason_shows_no_credential_and_nothing_hidden() {
        let repo = autoreview_test_support::init_repo(&[("a.js", "const password = 'swordfish1';\nrun(1);\n")]);
        let answer = "```text\nINEXPRESSIBLE: 'swordfish1' is\u{1b}[2J above\n```";
        let why = |credentials: &Credentials| refusal(repo.path(), answer, credentials, 60);
        assert!(why(&credentials_in(&[], repo.path())).ends_with("in the DSL: 'swordfish1' is [2J above"));
        assert_eq!(why(&secret_in(repo.path(), "a.js", 1)), "the reason shows a credential from the source");
    }
}
