//! How far a suggested fix was proven: the checks it went through in a
//! scratch checkout and the label they add up to. A fix is offered by
//! default only when it was run, not just read.

use serde::{Deserialize, Serialize};

use crate::Finding;

/// The `meta` key a finding's fix verification is stored under, beside
/// `reproduction`.
pub const FIX_META_KEY: &str = "fixVerification";

/// One step of the check ladder, in the order they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixCheckKind {
    /// The patch applies to the reviewed head and every changed file
    /// still parses.
    Applies,
    /// The finding's rule no longer fires there, and the fix adds no
    /// static finding of its own.
    FindingGone,
    /// The touched projects compile.
    Builds,
    /// The test that reproduced the finding now passes.
    ReproTest,
    /// The touched packages' own tests still pass.
    ExistingTests,
}

impl FixCheckKind {
    /// The check's name as people read it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Applies => "applies",
            Self::FindingGone => "finding gone",
            Self::Builds => "builds",
            Self::ReproTest => "repro test",
            Self::ExistingTests => "existing tests",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixCheckStatus {
    Passed,
    Failed,
    /// Did not apply to this fix (no build command for the language, no
    /// reproduced test, tests already failing without the fix).
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixCheck {
    pub kind: FixCheckKind,
    pub status: FixCheckStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Why it passed, failed or was skipped; for a failure, the end of
    /// the command's output.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// The last rung a fix reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixLabel {
    /// Applied, the finding is gone, and at least one test run passed
    /// with no check failing.
    Verified,
    /// Applied, the finding is gone and it builds, but no test run
    /// shows that the bug is gone.
    Builds,
    /// No check failed, but those that ran don't show that it works.
    Unchecked,
    /// Failed a check.
    Rejected,
}

impl FixLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Builds => "builds",
            Self::Unchecked => "unchecked",
            Self::Rejected => "rejected",
        }
    }

    /// Adds up checks run in ladder order.
    pub fn from_checks(checks: &[FixCheck]) -> Self {
        if checks
            .iter()
            .any(|check| check.status == FixCheckStatus::Failed)
        {
            return Self::Rejected;
        }
        let passed = |kind| {
            checks
                .iter()
                .any(|check| check.kind == kind && check.status == FixCheckStatus::Passed)
        };
        if !passed(FixCheckKind::Applies) {
            return Self::Unchecked;
        }
        if !passed(FixCheckKind::FindingGone) {
            return Self::Unchecked;
        }
        // A passing test run compiled the code too, so it stands in for a
        // compile check the language doesn't have.
        if passed(FixCheckKind::ReproTest) || passed(FixCheckKind::ExistingTests) {
            Self::Verified
        } else if passed(FixCheckKind::Builds) {
            Self::Builds
        } else {
            Self::Unchecked
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixVerification {
    pub label: FixLabel,
    pub checks: Vec<FixCheck>,
    /// Attempts the fixer took; 1 for a fix that was only checked.
    #[serde(default = "one")]
    pub rounds: u32,
    /// Whether the patch is the reviewer's own, as it wrote it. Git finds the
    /// place by the lines around it, but its line numbers can be wrong.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_reviewer: bool,
}

fn one() -> u32 {
    1
}

impl FixVerification {
    pub fn from_checks(checks: Vec<FixCheck>, rounds: u32) -> Self {
        Self {
            label: FixLabel::from_checks(&checks),
            checks,
            rounds,
            by_reviewer: false,
        }
    }

    /// For a fix that no check ran on, and why.
    pub fn not_run(why: impl Into<String>) -> Self {
        let check = FixCheck { kind: FixCheckKind::Applies, status: FixCheckStatus::Skipped, command: None, detail: why.into() };
        Self { label: FixLabel::Unchecked, checks: vec![check], rounds: 1, by_reviewer: false }
    }

    /// The verification stored on `finding`, if any.
    pub fn of(finding: &Finding) -> Option<Self> {
        let value = finding.meta.as_ref()?.get(FIX_META_KEY)?;
        serde_json::from_value(value.clone()).ok()
    }

    /// Stores this verification on `finding`, replacing an earlier one.
    pub fn attach(&self, finding: &mut Finding) {
        if let Ok(value) = serde_json::to_value(self) {
            finding
                .meta
                .get_or_insert_with(Default::default)
                .insert(FIX_META_KEY.to_string(), value);
        }
    }

    pub fn passed(&self, kind: FixCheckKind) -> bool {
        self.checks
            .iter()
            .any(|check| check.kind == kind && check.status == FixCheckStatus::Passed)
    }

    /// One sentence on what the checks showed, for reports.
    pub fn summary(&self) -> String {
        match (self.label, self.failure()) {
            (_, Some(check)) => format!("rejected: it failed the {} check", check.kind.label()),
            (FixLabel::Verified, _) => {
                let tests = match (self.passed(FixCheckKind::ReproTest), self.passed(FixCheckKind::ExistingTests)) {
                    (true, true) => "the test that showed the bug and the existing tests pass",
                    (true, false) => "the test that showed the bug passes (the existing tests were skipped)",
                    _ => "the existing tests pass, but no test showed the bug",
                };
                format!("verified: it applies, the finding is gone, {tests}")
            }
            (FixLabel::Builds, _) if self.passed(FixCheckKind::ReproTest) => {
                "builds: it applies, the finding is gone and it compiles, but passing tests don't prove that it works, as it could decide their result".into()
            }
            (FixLabel::Builds, _) => {
                "builds: it applies, the finding is gone and it compiles, but no test showed the bug is gone".into()
            }
            _ if !self.passed(FixCheckKind::Applies) => {
                format!("unchecked: {}", self.checks.first().map_or("no check ran", |check| &check.detail))
            }
            _ => "unchecked: nothing failed, but the checks that ran do not show that it works".into(),
        }
    }

    /// The first failed check, if any.
    pub fn failure(&self) -> Option<&FixCheck> {
        self.checks
            .iter()
            .find(|check| check.status == FixCheckStatus::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(kind: FixCheckKind, status: FixCheckStatus) -> FixCheck {
        FixCheck {
            kind,
            status,
            command: None,
            detail: String::new(),
        }
    }

    #[test]
    fn labels_follow_the_last_rung_reached() {
        use FixCheckKind::*;
        use FixCheckStatus::*;
        let built = vec![
            check(Applies, Passed),
            check(FindingGone, Passed),
            check(Builds, Passed),
        ];
        assert_eq!(FixLabel::from_checks(&built), FixLabel::Builds);

        let mut tested = built.clone();
        tested.push(check(ReproTest, Skipped));
        tested.push(check(ExistingTests, Passed));
        assert_eq!(FixLabel::from_checks(&tested), FixLabel::Verified);

        let mut skipped = built.clone();
        skipped.push(check(ExistingTests, Skipped));
        assert_eq!(FixLabel::from_checks(&skipped), FixLabel::Builds);

        let mut broken = tested.clone();
        broken.push(check(ExistingTests, Failed));
        assert_eq!(FixLabel::from_checks(&broken), FixLabel::Rejected);

        let no_build = vec![
            check(Applies, Passed),
            check(FindingGone, Passed),
            check(Builds, Skipped),
        ];
        assert_eq!(FixLabel::from_checks(&no_build), FixLabel::Unchecked);
        let mut tested_without_build = no_build.clone();
        tested_without_build.push(check(ExistingTests, Passed));
        assert_eq!(
            FixLabel::from_checks(&tested_without_build),
            FixLabel::Verified
        );
        let not_rechecked = vec![
            check(Applies, Passed),
            check(FindingGone, Skipped),
            check(Builds, Passed),
            check(ReproTest, Passed),
        ];
        assert_eq!(FixLabel::from_checks(&not_rechecked), FixLabel::Unchecked);
        assert_eq!(
            FixLabel::from_checks(&[check(Applies, Passed)]),
            FixLabel::Unchecked
        );
    }

    #[test]
    fn the_summary_says_what_the_label_rests_on() {
        use FixCheckKind::*;
        use FixCheckStatus::*;
        let summary = |repro, existing| {
            let checks = [(Applies, Passed), (FindingGone, Passed), (ReproTest, repro), (ExistingTests, existing)];
            FixVerification::from_checks(checks.map(|(kind, status)| check(kind, status)).into(), 1).summary()
        };
        assert!(summary(Passed, Passed).ends_with("showed the bug and the existing tests pass"));
        assert!(summary(Passed, Skipped).ends_with("(the existing tests were skipped)"));
        assert!(summary(Skipped, Passed).ends_with("but no test showed the bug"));
        assert!(summary(Skipped, Skipped).starts_with("unchecked: nothing failed"));
        assert!(summary(Failed, Skipped).starts_with("rejected"));
        let not_run = FixCheck { detail: "it changes a.toml".into(), ..check(Applies, Skipped) };
        let not_run = FixVerification { label: FixLabel::Unchecked, checks: vec![not_run], rounds: 1, by_reviewer: false };
        assert_eq!(not_run.summary(), "unchecked: it changes a.toml");
    }

    #[test]
    fn serializes_in_camel_and_snake_case() {
        let verification = FixVerification::from_checks(
            vec![check(FixCheckKind::FindingGone, FixCheckStatus::Passed)],
            1,
        );
        let json = serde_json::to_string(&verification).unwrap();
        assert!(json.contains("\"kind\":\"finding_gone\""), "{json}");
        assert!(json.contains("\"label\":\"unchecked\""), "{json}");
    }
}
