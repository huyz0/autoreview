//! What the verify pass tells the judge about a finding beyond the finding
//! itself: how it was produced, the rule definition and past false-positive
//! notes.

use std::collections::HashMap;

use autoreview_schema::{Finding, FindingSourceKind};

/// What the verifier is told about a finding beyond the finding itself.
/// Prior work on filtering static-analysis warnings with a model (ZeroFalse,
/// Semgrep Assistant, Datadog Bits) found that the model judges far better
/// when it sees what the rule actually matched (sources, sinks, sanitizers,
/// the rule's own confidence) and what maintainers said about earlier false
/// positives, than when it sees only the message and the diff.
#[derive(Debug, Clone, Default)]
pub struct VerifyEvidence {
    /// Rule definition text (the rule file as written) by rule id.
    pub rule_definitions: HashMap<String, String>,
    /// Notes maintainers left with `--fp` feedback, by rule id or aspect,
    /// newest last.
    pub false_positive_notes: HashMap<String, Vec<String>>,
}

/// Longest rule definition quoted in a verify prompt.
const MAX_RULE_DEFINITION_CHARS: usize = 4000;
/// Most past false-positive notes quoted per finding.
const MAX_FALSE_POSITIVE_NOTES: usize = 5;
/// Longest single false-positive note quoted.
const MAX_NOTE_CHARS: usize = 400;

impl VerifyEvidence {
    /// The key false-positive notes for `finding` are stored under: the
    /// rule id for analyzer findings, the aspect for model findings.
    pub fn feedback_key(finding: &Finding) -> Option<&str> {
        finding
            .source
            .rule_id
            .as_deref()
            .or(finding.source.aspect.as_deref())
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((cut, _)) => format!("{}\n[truncated]", &text[..cut]),
        None => text.to_string(),
    }
}

/// Describes how the finding was produced and what is known about its rule.
pub(super) fn evidence_section(finding: &Finding, evidence: &VerifyEvidence) -> String {
    let mut out = String::from("How this finding was produced:\n");
    match (&finding.source.kind, finding.source.rule_id.as_deref()) {
        (FindingSourceKind::Agent, _) => out.push_str(&format!(
            "- source: a model reviewer ({} aspect), not a deterministic rule\n",
            finding.source.aspect.as_deref().unwrap_or("unknown")
        )),
        (_, Some(rule)) => out.push_str(&format!(
            "- source: deterministic rule `{rule}` from `{}`\n",
            finding.source.tool
        )),
        (_, None) => out.push_str(&format!("- source: `{}`\n", finding.source.tool)),
    }
    out.push_str(&format!(
        "- reported confidence: {:.2}\n",
        finding.confidence
    ));
    if let Some(rule_confidence) = finding
        .meta
        .as_ref()
        .and_then(|meta| meta.get("confidence"))
        .and_then(|value| value.as_str())
    {
        out.push_str(&format!(
            "- the rule rates its own precision as {rule_confidence}; a LOW rule is often wrong, a HIGH rule rarely is\n"
        ));
    }
    for related in finding.related_locations.iter().flatten() {
        out.push_str(&format!(
            "- related location: {}:{}{}\n",
            related.path,
            related.range.start_line,
            if related.snippet.is_empty() {
                String::new()
            } else {
                format!(" `{}`", truncate_chars(related.snippet.trim(), 200))
            }
        ));
    }
    if let Some(definition) = finding
        .source
        .rule_id
        .as_deref()
        .and_then(|rule| evidence.rule_definitions.get(rule))
    {
        out.push_str(&format!(
            "\nThe rule definition (what the analyzer matched, including any sources, sinks, sanitizers and notes on safe usage):\n```yaml\n{}\n```\n",
            truncate_chars(definition.trim(), MAX_RULE_DEFINITION_CHARS)
        ));
    }
    let notes: Vec<&String> = VerifyEvidence::feedback_key(finding)
        .and_then(|key| evidence.false_positive_notes.get(key))
        .map(|notes| notes.iter().rev().take(MAX_FALSE_POSITIVE_NOTES).collect())
        .unwrap_or_default();
    if !notes.is_empty() {
        out.push_str(
            "\nMaintainers marked earlier findings from this source as false positives, with these reasons. Each applies only if the same situation holds here:\n",
        );
        for note in notes {
            out.push_str(&format!(
                "- {}\n",
                truncate_chars(note.trim(), MAX_NOTE_CHARS)
            ));
        }
    }
    out
}
