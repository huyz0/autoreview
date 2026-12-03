use autoreview_schema::{AgentFinding, Location, LocationRange, Severity, Side};

use super::{Clause, Formula, Node, Rule, SINGLE_CHILD};

pub(super) const BARE_METAVARIABLE: Rule = Rule {
    id: "semgrep-config-bare-metavariable",
    category: "performance",
    title: "Semgrep rule starts from an unbounded metavariable",
    ..SINGLE_CHILD
};

pub(super) const TOP_ELLIPSIS: Rule = Rule {
    id: "semgrep-config-top-level-ellipsis",
    title: "Semgrep search adds standalone ellipses around its match",
    ..BARE_METAVARIABLE
};

pub(super) const BROAD_FUNCTION: Rule = Rule {
    id: "semgrep-config-unanchored-function-pattern",
    title: "Semgrep JavaScript function pattern has no concrete anchor",
    ..BARE_METAVARIABLE
};

pub(super) const BROAD_PROPERTY: Rule = Rule {
    id: "semgrep-config-unanchored-property-pattern",
    title: "Semgrep JavaScript property pattern has no concrete anchor",
    ..BARE_METAVARIABLE
};

pub(super) fn inspect(
    path: &str,
    clause: &Clause<'_>,
    languages: &Node,
    findings: &mut Vec<AgentFinding>,
) {
    let languages_supported = languages.sequence().iter().all(|language| {
        language
            .text()
            .is_some_and(|name| !matches!(name, "regex" | "none" | "generic"))
    });
    if !languages_supported {
        return;
    }
    let js_family = languages.sequence().iter().all(|language| {
        matches!(
            language.text(),
            Some("javascript" | "typescript" | "js" | "ts" | "jsx" | "tsx")
        )
    });
    inspect_unbounded(path, clause, languages, js_family, findings);
}

fn inspect_unbounded(
    path: &str,
    clause: &Clause<'_>,
    languages: &Node,
    js_family: bool,
    findings: &mut Vec<AgentFinding>,
) {
    if let Formula::Group { all, clauses } = &clause.formula {
        if !all || clauses.iter().filter(|clause| clause.is_positive()).count() == 1 {
            for child in clauses {
                inspect_unbounded(path, child, languages, js_family, findings);
            }
        }
        return;
    }
    let Formula::Pattern(pattern) = clause.formula else {
        return;
    };
    let pattern = pattern.trim();
    let (rule, message) = if exact_metavariable(pattern) {
        (&BARE_METAVARIABLE, "Start with a concrete expression or statement that binds the metavariable, then constrain or focus the bound value.")
    } else if js_family && outside_ellipses(pattern) {
        (&TOP_ELLIPSIS, "Match the selective statement directly. Keep ellipses inside a block or expression only when they are needed for the intended match.")
    } else if js_family && broad_function(pattern) {
        (&BROAD_FUNCTION, "Anchor the pattern on a concrete call, function name, or statement in the function body.")
    } else if js_family && broad_property(pattern) {
        (&BROAD_PROPERTY, "Anchor the pattern on a known property, method, or receiver instead of selecting every property of any receiver.")
    } else {
        return;
    };
    let mut finding = rule.finding(
        path,
        range(clause.key),
        "Semgrep search pattern",
        message.into(),
    );
    finding.severity = Severity::Low;
    finding.related_locations = Some(vec![
        evidence(path, clause.value, "Full selector evidence"),
        evidence(path, languages, "Languages that use this selector"),
    ]);
    findings.push(finding);
}

fn exact_metavariable(pattern: &str) -> bool {
    pattern.strip_prefix('$').is_some_and(|name| {
        let mut bytes = name.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_uppercase() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase() || byte == b'_')
    })
}

fn broad_function(pattern: &str) -> bool {
    let pattern = pattern.strip_suffix(';').unwrap_or(pattern).trim_end();
    let Some((signature, body)) = pattern.split_once('{') else {
        return false;
    };
    if body
        .strip_suffix('}')
        .is_none_or(|body| body.trim() != "...")
    {
        return false;
    }
    let signature = if let Some((target, signature)) = signature.split_once('=') {
        if !exact_metavariable(target.trim()) {
            return false;
        }
        signature.trim()
    } else {
        signature.trim()
    };
    let Some(after_keyword) = signature.strip_prefix("function") else {
        return false;
    };
    if !after_keyword.starts_with('(') && !after_keyword.starts_with(char::is_whitespace) {
        return false;
    }
    let Some((name, args)) = after_keyword.split_once('(') else {
        return false;
    };
    let name = name.trim();
    let Some(args) = args.trim_end().strip_suffix(')') else {
        return false;
    };
    (name.is_empty() || exact_metavariable(name))
        && (args.trim().is_empty()
            || args
                .split(',')
                .map(str::trim)
                .all(|arg| arg == "..." || exact_metavariable(arg)))
}

fn broad_property(pattern: &str) -> bool {
    let pattern = pattern.strip_suffix(';').unwrap_or(pattern).trim_end();
    let Some((receiver, member)) = pattern.split_once('.') else {
        return false;
    };
    let (property, call_is_broad) =
        member
            .split_once('(')
            .map_or((member, true), |(property, args)| {
                (
                    property,
                    args.strip_suffix(')')
                        .is_some_and(|args| args.trim() == "..."),
                )
            });
    exact_metavariable(receiver.trim()) && exact_metavariable(property.trim()) && call_is_broad
}

fn outside_ellipses(pattern: &str) -> bool {
    let mut lines = pattern
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    matches!(
        (lines.next(), lines.next(), lines.next(), lines.next()),
        (Some("..."), Some(statement), Some("..."), None)
            if statement.bytes().any(|byte| byte.is_ascii_lowercase())
                && !statement.starts_with(['"', '\'', '#', '/'])
    )
}

fn range(node: &Node) -> LocationRange {
    LocationRange {
        start_line: node.line,
        end_line: Some(node.end_line),
        ..LocationRange::default()
    }
}

fn evidence(path: &str, node: &Node, caption: &str) -> Location {
    Location {
        path: path.into(),
        range: range(node),
        snippet: caption.into(),
        side: Side::New,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::marked_yaml::document;

    #[test]
    fn reports_unbounded_search_selectors_and_tracks_multiline_evidence() {
        let source = r#"rules:
  - id: bare
    languages: [python]
    message: Check
    severity: INFO
    pattern: $EXPR
  - id: ellipsis
    languages: [javascript]
    message: Check
    severity: INFO
    pattern: |
      ...
      sendSample();
      ...
  - id: broad
    languages: [typescript]
    message: Check
    severity: INFO
    pattern-either:
      - pattern: function $NAME($ARG, ...) {...}
      - pattern: $OBJ.$PROP(...)
  - id: bounded
    languages: [javascript]
    message: Check
    severity: INFO
    patterns:
      - pattern-inside: register(...)
      - pattern: $EXPR
      - pattern-not: $OTHER
"#;
        let parsed = document(source).unwrap();
        let mut hits = Vec::new();
        for rule in parsed.field("rules").unwrap().1.sequence() {
            let clause = super::super::search_formula(rule, super::super::pattern_text).unwrap();
            inspect(
                "config.yml",
                &clause,
                rule.field("languages").unwrap().1,
                &mut hits,
            );
        }
        assert_eq!(
            hits.iter()
                .map(|hit| (
                    hit.source.rule_id.as_deref().unwrap(),
                    hit.location.range.start_line
                ))
                .collect::<Vec<_>>(),
            [
                (BARE_METAVARIABLE.id, 6),
                (TOP_ELLIPSIS.id, 11),
                (BROAD_FUNCTION.id, 20),
                (BROAD_PROPERTY.id, 21),
            ]
        );
        let related = &hits[1].related_locations.as_ref().unwrap()[0].range;
        assert!(related.start_line <= 13 && related.end_line.unwrap() >= 13);
    }
}
