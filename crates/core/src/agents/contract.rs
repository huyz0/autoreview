use autoreview_schema::AgentOutput;
use serde::de::DeserializeOwned;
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

/// The verdict in the last fenced block of `text`: a JSON object that ends with a
/// `reason`. A model often quotes code there without escaping it. What the verdict
/// says stands before that, so such an answer counts too.
pub(crate) fn read_verdict<T: DeserializeOwned>(text: &str) -> Option<T> {
    let block = extract_last_fenced_block(text)?;
    serde_json::from_str(block).ok().or_else(|| serde_json::from_str(&with_escaped_reason(block)?).ok())
}

fn with_escaped_reason(block: &str) -> Option<String> {
    let (before, after) = block.split_once("\"reason\"")?;
    let reason = after.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
    let reason = reason.trim_end().strip_suffix('}')?.trim_end().strip_suffix('"')?;
    let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&format!("{before}\"reason\": \"\"}}")).ok()?;
    // Neither fields after the reason nor a second verdict may get lost in it.
    let is_lost = |(at, _): (usize, &str)| {
        let Some((name, after)) = reason[at + 1..].split_once('"') else {
            return false;
        };
        after.trim_start().starts_with(':') && (reason[..at].trim_end().ends_with(',') || fields.contains_key(name))
    };
    if reason.match_indices('"').any(is_lost) {
        return None;
    }
    let reason = serde_json::to_string(&reason.replace("\\\"", "\"")).ok()?;
    Some(format!("{before}\"reason\": {reason}}}"))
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
    fn a_verdict_counts_whatever_its_reason_quotes() {
        #[derive(Debug, PartialEq, serde::Deserialize)]
        struct Verdict {
            keep: bool,
            #[serde(default)]
            severity: Option<String>,
            reason: String,
        }
        for (block, reason) in [
            (r#"{"keep": true, "reason": "says \"a\""}"#, Some(r#"says "a""#)),
            (r#"{"reason": "first", "keep": true}"#, Some("first")),
            (r#"{"keep": true, "reason": "got "a", want "b""}"#, Some(r#"got "a", want "b""#)),
            (r#"{"keep": true, "reason": "got "a" and \"b\": \u{200d}, \d"}"#, Some(r#"got "a" and "b": \u{200d}, \d"#)),
            (r#"{"keep": true, "reason": "breaks before `b` in `a\u{200d}Ⓜb`, passing on base"}"#, Some(r#"breaks before `b` in `a\u{200d}Ⓜb`, passing on base"#)),
            (r#"{"keep": true, "reason": "finding describes (["openid","","email",""]), while passing"}"#, Some(r#"finding describes (["openid","","email",""]), while passing"#)),
            (r#"{"keep": true, "reason": "identical ("a:b:c:d"), so the same key"}"#, Some(r#"identical ("a:b:c:d"), so the same key"#)),
            (r#"{"keep": true, "reason": "the expected `["a", "'‍😀"]` matches"}"#, Some(r#"the expected `["a", "'‍😀"]` matches"#)),
            (r#"{"keep": true, "reason": "tool.Info.Required is ["location"], matching"}"#, Some(r#"tool.Info.Required is ["location"], matching"#)),
            ("{\"keep\": true, \"reason\" : \"two\nlines\"\n}\n", Some("two\nlines")),
            (r#"{"keep": true, "reason": "the "reason" is {"a": 1}"}"#, Some(r#"the "reason" is {"a": 1}"#)),
            (r#"{"keep": true, "reason": "got "a"", "severity": "low"}"#, None),
            (r#"{"reason": "got "a"", "keep": false}"#, None),
            ("{\"keep\": true, \"reason\": \"a\"}\n\nWait, no:\n{\"keep\": false, \"reason\": \"b\"}", None),
            (r#"{"keep": true, "reason": "a"} {"reason" : "b", "keep": false, "severity": "low"}"#, None),
            (r#"{"keep": true, "reason": "a" /**/, "severity": "low", "keep": false, "x": "y"}"#, None),
            (r#"{"keep": true, "reason": "é"é"ü"}"#, Some(r#"é"é"ü"#)),
            (r#"{"keep": true, "reason": ""}"#, Some("")),
            (r#"{"keep": true, "reason": """}"#, Some(r#"""#)),
            (r#"{"reason": "got "a""}"#, None),
            (r#"{"keep": tru, "reason": "a"}"#, None),
            (r#"{"keep": true, "reason": "cut "off"#, None),
        ] {
            let verdict = read_verdict::<Verdict>(&format!("```json\n{block}\n```"));
            let wanted = reason.map(|reason| Verdict { keep: true, severity: None, reason: reason.into() });
            assert_eq!(verdict, wanted, "{block}");
        }
    }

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
