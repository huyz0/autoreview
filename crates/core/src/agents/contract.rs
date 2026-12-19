use autoreview_schema::AgentOutput;
use std::fmt;

#[derive(Debug)]
pub enum ContractError {
    /// The final message had no fenced code block at all — the most common
    /// way a specialist agent fails to honor the output contract.
    NoFencedBlock,
    /// A fenced block was found but its contents didn't deserialize into
    /// `AgentOutput`. Carries the parse error so it can be relayed verbatim
    /// in the repair-turn prompt ("your output failed validation: <errors>").
    InvalidJson(serde_json::Error),
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContractError::NoFencedBlock => {
                write!(f, "no fenced ```json code block found in the final message")
            }
            ContractError::InvalidJson(err) => write!(
                f,
                "fenced block did not match the findings-json-v1 contract: {err}"
            ),
        }
    }
}

impl std::error::Error for ContractError {}

/// Extracts the *last* fenced code block in `text` — a specialist may show
/// prose or example snippets before its final answer, so taking the last
/// block (rather than the first) is what makes the contract robust to that.
/// Accepts both ```json and bare ``` fences.
pub fn extract_last_fenced_block(text: &str) -> Option<&str> {
    let mut offset = 0;
    let mut open: Option<(usize, usize)> = None;
    let mut last_block = None;
    for line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        let trimmed = line.trim_start_matches(' ');
        if line.len() - trimmed.len() > 3 {
            continue;
        }
        let ticks = trimmed.bytes().take_while(|byte| *byte == b'`').count();
        if ticks < 3 {
            continue;
        }
        let rest = trimmed[ticks..].trim();
        if let Some((start, opening_ticks)) = open {
            if ticks >= opening_ticks && rest.is_empty() {
                last_block = Some(text[start..line_start].trim_matches(['\r', '\n']));
                open = None;
            }
        } else if !rest.contains('`') {
            open = Some((offset, ticks));
        }
    }
    last_block
}

/// Parses an agent's final message against the `findings-json-v1` output
/// contract: extract the last fenced block, deserialize as `AgentOutput`.
/// The contract leaves out fields the caller sets itself (`source`,
/// `location.side`, `suggestion.safety`), so they are filled with
/// placeholders here when the agent omits them.
pub fn parse_agent_output(text: &str) -> Result<AgentOutput, ContractError> {
    let block = extract_last_fenced_block(text).ok_or(ContractError::NoFencedBlock)?;
    let mut value: serde_json::Value =
        serde_json::from_str(block).map_err(ContractError::InvalidJson)?;
    if let Some(findings) = value.get_mut("findings").and_then(|v| v.as_array_mut()) {
        for finding in findings.iter_mut().filter_map(|f| f.as_object_mut()) {
            finding
                .entry("source")
                .or_insert_with(|| serde_json::json!({"kind": "agent", "tool": "agent"}));
            if let Some(location) = finding.get_mut("location").and_then(|v| v.as_object_mut()) {
                location.entry("side").or_insert_with(|| "new".into());
                location.entry("snippet").or_insert_with(|| "".into());
            }
            if let Some(suggestion) = finding.get_mut("suggestion").and_then(|v| v.as_object_mut()) {
                suggestion.entry("safety").or_insert_with(|| "needs-review".into());
            }
        }
    }
    serde_json::from_value(value).map_err(ContractError::InvalidJson)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_well_formed_block() {
        let text = r#"I reviewed the diff and found one issue.

```json
{"findings": [{"source": {"kind": "agent", "tool": "claude-code", "aspect": "security"}, "category": "security", "severity": "high", "confidence": 0.8, "title": "t", "message": "m", "location": {"path": "a.ts", "range": {"startLine": 1}, "snippet": "x", "side": "new"}}]}
```
"#;
        let output = parse_agent_output(text).unwrap();
        assert_eq!(output.findings.len(), 1);
        assert_eq!(output.findings[0].category, "security");
    }

    #[test]
    fn fills_the_fields_the_trimmed_contract_leaves_out() {
        let text = "```json\n{\"findings\": [{\"category\": \"correctness\", \"severity\": \"medium\", \"confidence\": 0.7, \"title\": \"t\", \"message\": \"m\", \"location\": {\"path\": \"a.rs\", \"range\": {\"startLine\": 3}, \"snippet\": \"x\"}, \"suggestion\": {\"description\": \"d\"}}]}\n```";
        let output = parse_agent_output(text).unwrap();
        let finding = &output.findings[0];
        assert!(matches!(finding.source.kind, autoreview_schema::FindingSourceKind::Agent));
        assert_eq!(finding.location.side, autoreview_schema::Side::New);
        assert_eq!(
            finding.suggestion.as_ref().unwrap().safety,
            autoreview_schema::PatchSafety::NeedsReview
        );
    }

    #[test]
    fn parses_an_empty_findings_list() {
        let text = "No issues found.\n\n```json\n{\"findings\": []}\n```\n";
        let output = parse_agent_output(text).unwrap();
        assert_eq!(output.findings.len(), 0);
    }

    #[test]
    fn takes_the_last_block_when_multiple_are_present() {
        let text = r#"Here's an example of the format:

```json
{"findings": []}
```

But actually I found something:

```json
{"findings": [{"source": {"kind": "agent", "tool": "claude-code", "aspect": "security"}, "category": "security", "severity": "low", "confidence": 0.5, "title": "t", "message": "m", "location": {"path": "a.ts", "range": {"startLine": 1}, "snippet": "x", "side": "new"}}]}
```
"#;
        let output = parse_agent_output(text).unwrap();
        assert_eq!(output.findings.len(), 1);
    }

    #[test]
    fn errors_clearly_when_no_fenced_block_exists() {
        let err = parse_agent_output("I looked at the diff and it seems fine, no JSON here.")
            .unwrap_err();
        assert!(matches!(err, ContractError::NoFencedBlock));
    }

    #[test]
    fn errors_with_the_parse_failure_on_malformed_json() {
        let text = "```json\n{\"findings\": [}\n```";
        let err = parse_agent_output(text).unwrap_err();
        assert!(matches!(err, ContractError::InvalidJson(_)));
    }

    #[test]
    fn accepts_a_bare_fence_without_a_json_language_tag() {
        let text = "```\n{\"findings\": []}\n```";
        let output = parse_agent_output(text).unwrap();
        assert_eq!(output.findings.len(), 0);
    }

    #[test]
    fn keeps_inline_backticks_and_nested_fences_inside_the_response() {
        let text = "````markdown\r\nline with ``` inside\r\n```rust\r\nfn main() {}\r\n```\r\n````";
        assert_eq!(
            extract_last_fenced_block(text),
            Some("line with ``` inside\r\n```rust\r\nfn main() {}\r\n```")
        );
        let response = "```json\n{\"findings\": [], \"context\": \"```\"}\n```";
        assert!(parse_agent_output(response).is_ok());
    }
}
