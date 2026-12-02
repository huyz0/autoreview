use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::artifact_policy::{read_snapshot_file, Rule};
use super::marked_yaml::{document, Node};

const REFERENCE: &str = "https://semgrep.dev/docs/writing-rules/rule-syntax";

const DUPLICATE: Rule = Rule {
    id: "semgrep-config-duplicate-pattern",
    category: "correctness",
    subcategory: "analysis.rule-authoring",
    tool: "autoreview-semgrep-config",
    title: "Semgrep group repeats the same pattern",
    reference: REFERENCE,
    enabled_by: "Semgrep search configuration",
};

const CONTRADICTION: Rule = Rule {
    id: "semgrep-config-contradictory-patterns",
    category: "correctness",
    subcategory: "analysis.rule-authoring",
    tool: "autoreview-semgrep-config",
    title: "Semgrep rule excludes its only positive match",
    reference: REFERENCE,
    enabled_by: "Semgrep search configuration",
};

const SINGLE_CHILD: Rule = Rule {
    id: "semgrep-config-single-child-group",
    category: "correctness",
    subcategory: "analysis.rule-authoring",
    tool: "autoreview-semgrep-config",
    title: "Semgrep group contains one plain pattern",
    reference: REFERENCE,
    enabled_by: "Semgrep search configuration",
};

pub(super) const RULES: [&Rule; 3] = [&DUPLICATE, &CONTRADICTION, &SINGLE_CHILD];

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for path in paths
        .iter()
        .filter(|path| path.ends_with(".yaml") || path.ends_with(".yml"))
    {
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        if !source.contains("rules") || !source.contains("languages") {
            continue;
        }
        let Some(config) = document(&source) else {
            continue;
        };
        if !unique_direct_fields(&config)
            || config
                .fields()
                .iter()
                .any(|(key, _)| !matches!(key.text(), Some("rules" | "missed")))
        {
            continue;
        }
        let Some((_, rules)) = config.field("rules") else {
            continue;
        };
        if rules.is_tagged() {
            continue;
        }
        for rule in rules.sequence() {
            if let Some(formula) = search_formula(rule) {
                inspect_group(path, &formula, &mut findings);
            }
        }
    }
    findings
}

fn search_formula(rule: &Node) -> Option<Clause<'_>> {
    if !unique_direct_fields(rule)
        || rule.fields().iter().any(|(key, _)| {
            matches!(
                key.text(),
                Some("match" | "taint" | "pattern-sources" | "r2c-internal-project-depends-on")
            )
        })
    {
        return None;
    }
    let (_, id) = rule.field("id")?;
    if !yaml_string(id)?
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return None;
    }
    yaml_string(rule.field("message")?.1)?;
    let language_list = rule.field("languages")?.1;
    if language_list.is_tagged()
        || language_list.sequence().is_empty()
        || !language_list
            .sequence()
            .iter()
            .all(|language| yaml_string(language).is_some())
    {
        return None;
    }
    let severity = yaml_string(rule.field("severity")?.1)?;
    if !matches!(
        severity,
        "INFO"
            | "WARNING"
            | "ERROR"
            | "LOW"
            | "MEDIUM"
            | "HIGH"
            | "CRITICAL"
            | "INVENTORY"
            | "EXPERIMENT"
    ) || rule
        .field("mode")
        .is_some_and(|(_, mode)| yaml_string(mode) != Some("search"))
    {
        return None;
    }
    let mut roots = rule.fields().iter().filter(|(key, _)| {
        matches!(
            key.text(),
            Some("pattern" | "pattern-regex" | "patterns" | "pattern-either")
        )
    });
    let (key, value) = roots.next()?;
    if roots.next().is_some() {
        return None;
    }
    Clause::parse(key, value)
}

struct Clause<'a> {
    key: &'a Node,
    formula: Formula<'a>,
}

enum Formula<'a> {
    Pattern(&'a str),
    Negative(&'a str),
    Group { all: bool, clauses: Vec<Clause<'a>> },
    RangeFilter,
    RangeExclusion,
    Constraint,
}

impl<'a> Clause<'a> {
    fn parse(key: &'a Node, value: &'a Node) -> Option<Self> {
        if value.is_tagged() {
            return None;
        }
        let formula = match key.text()? {
            "pattern" => Formula::Pattern(yaml_string(value)?),
            "pattern-not" => Formula::Negative(yaml_string(value)?),
            "pattern-inside" | "pattern-regex" => {
                yaml_string(value)?;
                Formula::RangeFilter
            }
            "pattern-not-inside" | "pattern-not-regex" => {
                yaml_string(value)?;
                Formula::RangeExclusion
            }
            "focus-metavariable" => {
                if yaml_string(value).is_none()
                    && (value.sequence().is_empty()
                        || !value
                            .sequence()
                            .iter()
                            .all(|name| yaml_string(name).is_some()))
                {
                    return None;
                }
                Formula::Constraint
            }
            "patterns" | "pattern-either" => {
                let all = key.text() == Some("patterns");
                let clauses = value
                    .sequence()
                    .iter()
                    .map(|clause| {
                        let [(key, value)] = clause.fields() else {
                            return None;
                        };
                        if clause.is_tagged() || key.is_merge_key() {
                            return None;
                        }
                        Self::parse(key, value)
                    })
                    .collect::<Option<Vec<_>>>()?;
                if !clauses.iter().any(Clause::is_positive)
                    || !all && !clauses.iter().all(Clause::is_positive)
                {
                    return None;
                }
                Formula::Group { all, clauses }
            }
            _ => return None,
        };
        Some(Self { key, formula })
    }

    fn is_positive(&self) -> bool {
        matches!(
            self.formula,
            Formula::Pattern(_) | Formula::RangeFilter | Formula::Group { .. }
        )
    }
}

fn inspect_group(path: &str, clause: &Clause<'_>, findings: &mut Vec<AgentFinding>) {
    let Formula::Group { all, clauses } = &clause.formula else {
        return;
    };
    if let [child] = clauses.as_slice() {
        if matches!(child.formula, Formula::Pattern(pattern) if !bare_metavariable(pattern)) {
            findings.push(finding(
                &SINGLE_CHILD,
                path,
                clause.key,
                child.key,
                "Use the plain pattern at this level. The group adds no other condition.",
            ));
        }
        inspect_group(path, child, findings);
        return;
    }
    let mut first_positive: HashMap<&str, &Node> = HashMap::new();
    for child in clauses {
        if let Formula::Pattern(pattern) = child.formula {
            if !bare_metavariable(pattern) {
                match first_positive.entry(pattern) {
                    std::collections::hash_map::Entry::Occupied(first) => {
                        findings.push(finding(
                            &DUPLICATE,
                            path,
                            child.key,
                            first.get(),
                            "Remove the repeated pattern from this group.",
                        ));
                    }
                    std::collections::hash_map::Entry::Vacant(first) => {
                        first.insert(child.key);
                    }
                }
            }
        }
        inspect_group(path, child, findings);
    }

    if !all
        || first_positive.len() != 1
        || !clauses.iter().all(|child| {
            matches!(child.formula, Formula::Pattern(pattern) if !bare_metavariable(pattern))
                || matches!(
                    child.formula,
                    Formula::Negative(_) | Formula::RangeExclusion
                )
        })
    {
        return;
    }
    let Some((pattern, source)) = first_positive.into_iter().next() else {
        return;
    };
    if let Some(exclusion) = clauses
        .iter()
        .find(|child| matches!(child.formula, Formula::Negative(negated) if negated == pattern))
    {
        findings.push(finding(
            &CONTRADICTION,
            path,
            exclusion.key,
            source,
            "This exclusion removes every match from the group's only positive pattern.",
        ));
    }
}

fn unique_direct_fields(node: &Node) -> bool {
    let mut seen = HashSet::new();
    node.is_mapping()
        && !node.is_tagged()
        && node
            .fields()
            .iter()
            .all(|(key, _)| !key.is_merge_key() && key.text().is_some_and(|key| seen.insert(key)))
}

fn yaml_string(node: &Node) -> Option<&str> {
    let text = node.text()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if node.is_quoted_scalar() {
        return Some(text);
    }
    let leading = trimmed.chars().next()?;
    if leading.is_ascii_digit()
        || "~.+-".contains(leading)
        || ["y", "n", "yes", "no", "true", "false", "on", "off", "null"]
            .iter()
            .any(|typed| trimmed.eq_ignore_ascii_case(typed))
    {
        return None;
    }
    Some(text)
}

fn bare_metavariable(text: &str) -> bool {
    let mut text = text.trim();
    while let Some(inner) = text
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
    {
        text = inner.trim();
    }
    if text.contains('$')
        && ["#", "//", "/*"]
            .iter()
            .any(|comment| text.starts_with(comment))
    {
        return true;
    }
    text.strip_prefix('$').is_some_and(|name| {
        let name = name.strip_prefix("...").unwrap_or(name);
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

fn finding(rule: &Rule, path: &str, primary: &Node, related: &Node, message: &str) -> AgentFinding {
    let range = |node: &Node| LocationRange {
        start_line: node.line,
        end_line: Some(node.line),
        ..LocationRange::default()
    };
    let mut finding = rule.finding(
        path,
        range(primary),
        primary.text().unwrap_or_default(),
        message.into(),
    );
    finding.related_locations = Some(vec![Location {
        path: path.into(),
        range: range(related),
        snippet: related.text().unwrap_or_default().into(),
        side: Side::New,
    }]);
    finding
}

#[cfg(test)]
mod tests {
    use super::{run, CONTRADICTION, DUPLICATE, SINGLE_CHILD};

    #[test]
    fn semgrep_authoring_checks_respect_range_drivers_and_direct_groups() {
        let source = r#"
rules:
  - id: duplicate
    languages: [python]
    message: Inspect expression
    severity: WARNING
    patterns:
      - pattern: emit($VALUE) # first-copy
      - pattern: "emit($VALUE)" # duplicate
  - id: contradictory
    languages: [python]
    message: Inspect expression
    severity: WARNING
    patterns:
      - pattern: emit($VALUE) # driver
      - pattern-not: 'emit($VALUE)' # contradiction
      - pattern-not-inside: guard(...)
  - id: same-outline-different-range
    languages: [python]
    message: Inspect expression
    severity: WARNING
    patterns:
      - pattern: emit($VALUE)
      - pattern: evaluate()
      - pattern-not: emit($VALUE)
  - id: unary
    languages: [python]
    message: Inspect expression
    severity: WARNING
    pattern-either: # unary
      - pattern: emit($VALUE) # only-child
  - id: focus-order
    languages: [python]
    message: Inspect expression
    severity: WARNING
    patterns:
      - patterns:
          - pattern: emit($VALUE)
          - focus-metavariable: $VALUE
      - pattern-not: emit($VALUE)
  - id: bare-selector
    languages: [python]
    message: Inspect expression
    severity: WARNING
    patterns:
      - pattern: '($VALUE)'
      - pattern: '($VALUE)'
  - id: unary-selector
    languages: [python]
    message: Inspect expression
    severity: WARNING
    patterns:
      - pattern: '($VALUE)'
  - id: alias-control
    languages: [python]
    message: Inspect expression
    severity: WARNING
    patterns:
      - pattern: &first emit($VALUE)
      - pattern: *first
  - id: scalar-type
    languages: [python]
    message: Inspect expression
    severity: WARNING
    patterns:
      - pattern: 1
      - pattern: "1"
  - id: valid-root-without-languages
    message: Inspect expression
    severity: WARNING
    patterns:
      - pattern: emit($VALUE)
  - id: configured-taint
    languages: [python]
    message: Inspect expression
    severity: WARNING
    mode: taint
    patterns:
      - pattern: emit($VALUE)
"#;
        let directory = tempfile::tempdir().unwrap();
        let filename = "rules.yml";
        std::fs::write(directory.path().join(filename), source).unwrap();
        let line = |marker| {
            source
                .lines()
                .position(|row| row.ends_with(marker))
                .unwrap() as u32
                + 1
        };
        let expected = [
            (DUPLICATE.id, line("# duplicate"), line("# first-copy")),
            (CONTRADICTION.id, line("# contradiction"), line("# driver")),
            (SINGLE_CHILD.id, line("# unary"), line("# only-child")),
        ];
        let findings = run(directory.path(), &[filename.into()]);
        let actual: Vec<_> = findings
            .iter()
            .map(|finding| {
                let related = finding.related_locations.as_deref().unwrap();
                assert_eq!(related.len(), 1);
                (
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.range.start_line,
                    related[0].range.start_line,
                )
            })
            .collect();
        assert_eq!(actual, expected);
    }
}
