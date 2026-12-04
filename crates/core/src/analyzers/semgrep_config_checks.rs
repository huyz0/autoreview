use std::{collections::HashMap, path::Path};

use autoreview_schema::artifact_config::{SemgrepAuthoringCheck, SemgrepAuthoringScope};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Side};

use super::artifact_policy::{read_snapshot_file, Rule};
use super::marked_yaml::{document, Node};

mod authoring_policy;
mod declarations;
mod selectivity;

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

const DUPLICATE_ID: Rule = Rule {
    id: "semgrep-config-duplicate-rule-id",
    title: "Semgrep rule ID is repeated in the file",
    enabled_by: "Semgrep rule declaration",
    ..DUPLICATE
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

const INTERFILE_METADATA: Rule = Rule {
    id: "semgrep-config-interfile-under-metadata",
    title: "Semgrep rule metadata does not enable cross-file matching",
    enabled_by: "Semgrep rule configuration",
    ..SINGLE_CHILD
};

pub(super) const RULES: [&Rule; 18] = [
    &authoring_policy::LANGUAGE,
    &authoring_policy::METADATA,
    &authoring_policy::MESSAGE,
    &authoring_policy::DISALLOWED_CWE,
    &authoring_policy::OPTION_KEY,
    &DUPLICATE,
    &DUPLICATE_ID,
    &CONTRADICTION,
    &SINGLE_CHILD,
    &INTERFILE_METADATA,
    &declarations::EMPTY_MESSAGE,
    &declarations::MISSING_LANGUAGES,
    &declarations::MISSING_MESSAGE,
    &declarations::FUSED_LIST_ITEM,
    &selectivity::BARE_METAVARIABLE,
    &selectivity::TOP_ELLIPSIS,
    &selectivity::BROAD_FUNCTION,
    &selectivity::BROAD_PROPERTY,
];

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    run_with_policy(root, paths, &[]).findings
}

pub fn run_with_policy(root: &Path, paths: &[String], scopes: &[SemgrepAuthoringScope]) -> Review {
    let Ok(root) = root.canonicalize() else {
        return Review::default();
    };
    let mut review = Review::default();
    let policies = authoring_policy::compile(scopes, &mut review.coverage);
    let findings = &mut review.findings;
    for path in paths {
        let yaml = path.ends_with(".yaml") || path.ends_with(".yml");
        if !yaml && !path.ends_with(".json") {
            continue;
        }
        let mut policy = authoring_policy::selected(&policies, path);
        if !yaml {
            policy.checks.retain(|check| {
                matches!(
                    check,
                    SemgrepAuthoringCheck::References | SemgrepAuthoringCheck::OwaspFormat
                )
            });
            if policy.checks.is_empty() {
                continue;
            }
        }
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        if !source.contains("rules")
            || (!yaml && serde_json::from_str::<serde_json::Value>(&source).is_err())
        {
            continue;
        }
        let Some(config) = document(&source) else {
            continue;
        };
        if !config.has_unique_direct_fields()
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
        let mut ids = HashMap::new();
        for rule in rules.sequence() {
            let Some((id_key, id)) = rule_identity(rule) else {
                continue;
            };
            let matching_formula = has_matching_formula(rule);
            let draft_formula = yaml && has_draft_search_formula(rule);
            if !policy.checks.is_empty() {
                if matching_formula {
                    authoring_policy::inspect(path, rule, id_key, &policy.checks, findings);
                } else if draft_formula {
                    authoring_policy::inspect_metadata(path, rule, id_key, &policy.checks, findings);
                }
            }
            if yaml && (matching_formula || draft_formula) {
                authoring_policy::inspect_registry(path, rule, id_key, &policy, findings);
            }
            if !yaml {
                continue;
            }
            declarations::inspect(path, rule, id_key, matching_formula, findings);
            let languages = rule.field("languages").map(|(_, value)| value);
            if languages.is_some_and(|languages| !valid_languages(languages)) {
                continue;
            }
            if matching_formula {
                record_occurrence(&mut ids, id, id_key, |primary, related| {
                    findings.push(finding(
                        &DUPLICATE_ID,
                        path,
                        primary,
                        related,
                        "Use a distinct ID for each Semgrep rule in this file.",
                    ));
                });
            }
            inspect_formulas(path, rule, id_key, languages, findings);
        }
    }
    review
}

fn inspect_formulas(
    path: &str,
    rule: &Node,
    id_key: &Node,
    languages: Option<&Node>,
    findings: &mut Vec<AgentFinding>,
) {
    if rule
        .field("message")
        .and_then(|(_, value)| yaml_string(value))
        .is_none()
    {
        return;
    }
    if let Some(hit) = languages.and_then(|_| misplaced_interfile(path, rule, id_key)) {
        findings.push(hit);
    }
    let formula = search_formula(rule, yaml_string);
    if let Some(formula) = formula.as_ref() {
        inspect_group(path, formula, languages.is_some(), findings);
    }
    if let Some(languages) = languages {
        // Selectivity reads the block text without extending equality checks.
        let formula = formula.or_else(|| search_formula(rule, pattern_text));
        if let Some(formula) = formula.as_ref() {
            selectivity::inspect(path, formula, languages, findings);
        }
    }
}

fn rule_identity(rule: &Node) -> Option<(&Node, &str)> {
    if !rule.has_unique_direct_fields() {
        return None;
    }
    let (id_key, id) = rule.field("id")?;
    if id_key.is_tagged() || id.is_tagged() {
        return None;
    }
    let id = yaml_string(id)?;
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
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
    ) {
        return None;
    }
    Some((id_key, id))
}

fn valid_languages(languages: &Node) -> bool {
    !languages.is_tagged()
        && !languages.sequence().is_empty()
        && languages
            .sequence()
            .iter()
            .all(|language| yaml_string(language).is_some())
}

fn search_formula_fields(rule: &Node) -> impl Iterator<Item = &(Node, Node)> {
    rule.fields().iter().filter(|(key, _)| {
        matches!(
            key.text(),
            Some("match" | "pattern" | "patterns" | "pattern-either" | "pattern-regex")
        )
    })
}

fn has_draft_search_formula(rule: &Node) -> bool {
    let mut fields = search_formula_fields(rule);
    let (Some((key, value)), None) = (fields.next(), fields.next()) else {
        return false;
    };
    key.text() == Some("patterns")
        && !value.is_tagged()
        && value.is_null()
        && rule
            .field("mode")
            .is_none_or(|(_, value)| yaml_string(value) == Some("search"))
        && [
            "taint",
            "pattern-sources",
            "pattern-sinks",
            "r2c-internal-project-depends-on",
        ]
        .iter()
        .all(|field| rule.field(field).is_none())
        && rule
            .field("languages")
            .is_some_and(|(_, value)| valid_languages(value))
        && rule
            .field("message")
            .and_then(|(_, value)| yaml_string(value))
            .is_some()
}

fn misplaced_interfile(path: &str, rule: &Node, id_key: &Node) -> Option<AgentFinding> {
    let metadata = rule.field("metadata")?.1;
    if !metadata.has_unique_direct_fields() {
        return None;
    }
    let (key, value) = metadata.field("interfile")?;
    if key.is_tagged()
        || value.is_tagged()
        || value.boolean() != Some(true)
        || !value.text()?.eq_ignore_ascii_case("true")
        || !has_matching_formula(rule)
    {
        return None;
    }
    let related = if let Some((options_key, options)) = rule.field("options") {
        if !options.has_unique_direct_fields() || options.field("interfile").is_some() {
            return None;
        }
        options_key
    } else {
        id_key
    };
    Some(finding(
        &INTERFILE_METADATA,
        path,
        key,
        related,
        "If this rule should use cross-file analysis, set interfile: true under options and run it with a compatible Semgrep engine.",
    ))
}

fn has_matching_formula(rule: &Node) -> bool {
    let mode = rule.field("mode").map(|(_, mode)| yaml_string(mode));
    let legacy_taint =
        rule.field("pattern-sources").is_some() || rule.field("pattern-sinks").is_some();
    let mut search = search_formula_fields(rule);
    let search_root = search.next();
    if search.next().is_some() {
        return false;
    }
    if let Some((_, taint)) = rule.field("taint") {
        return matches!(mode, None | Some(Some("taint")))
            && !legacy_taint
            && search_root.is_none()
            && taint.has_unique_direct_fields()
            && taint
                .field("sources")
                .is_some_and(|(_, values)| formula_list(values, true))
            && taint
                .field("sinks")
                .is_some_and(|(_, values)| formula_list(values, true));
    }
    if mode == Some(Some("taint")) {
        return search_root.is_none()
            && rule
                .field("pattern-sources")
                .is_some_and(|(_, values)| formula_list(values, false))
            && rule
                .field("pattern-sinks")
                .is_some_and(|(_, values)| formula_list(values, false));
    }
    !legacy_taint
        && matches!(mode, None | Some(Some("search")))
        && search_root.is_some_and(|(key, value)| match key.text() {
            Some("match") => yaml_string(value).is_some() || formula_mapping(value, true),
            Some("pattern" | "pattern-regex") => yaml_string(value).is_some(),
            Some("patterns" | "pattern-either") => formula_list(value, false),
            _ => false,
        })
}

fn formula_list(node: &Node, modern: bool) -> bool {
    !node.is_tagged()
        && !node.sequence().is_empty()
        && node
            .sequence()
            .iter()
            .all(|entry| formula_mapping(entry, modern) || modern && yaml_string(entry).is_some())
}

fn formula_mapping(node: &Node, modern: bool) -> bool {
    node.has_unique_direct_fields()
        && node.fields().iter().any(|(key, value)| {
            if value.is_tagged() || value.is_null() {
                return false;
            }
            if modern {
                matches!(
                    key.text(),
                    Some(
                        "pattern"
                            | "regex"
                            | "all"
                            | "any"
                            | "inside"
                            | "anywhere"
                            | "not"
                            | "taint"
                    )
                )
            } else {
                key.text().is_some_and(|key| {
                    key == "patterns"
                        || key.starts_with("pattern")
                        || key.starts_with("metavariable-")
                        || key == "focus-metavariable"
                })
            }
        })
}

fn search_formula(rule: &Node, scalar: fn(&Node) -> Option<&str>) -> Option<Clause<'_>> {
    if rule.fields().iter().any(|(key, _)| {
        matches!(
            key.text(),
            Some("match" | "taint" | "pattern-sources" | "r2c-internal-project-depends-on")
        )
    }) || rule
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
    Clause::parse(key, value, scalar)
}

struct Clause<'a> {
    key: &'a Node,
    value: &'a Node,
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
    fn parse(key: &'a Node, value: &'a Node, scalar: fn(&Node) -> Option<&str>) -> Option<Self> {
        if value.is_tagged() {
            return None;
        }
        let formula = match key.text()? {
            "pattern" => Formula::Pattern(scalar(value)?),
            "pattern-not" => Formula::Negative(scalar(value)?),
            "pattern-inside" | "pattern-regex" => {
                scalar(value)?;
                Formula::RangeFilter
            }
            "pattern-not-inside" | "pattern-not-regex" => {
                scalar(value)?;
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
                        Self::parse(key, value, scalar)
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
        Some(Self {
            key,
            value,
            formula,
        })
    }

    fn is_positive(&self) -> bool {
        matches!(
            self.formula,
            Formula::Pattern(_) | Formula::RangeFilter | Formula::Group { .. }
        )
    }
}

fn pattern_text(node: &Node) -> Option<&str> {
    if node.is_plain_scalar() {
        yaml_string(node)
    } else {
        node.string_text().filter(|text| !text.trim().is_empty())
    }
}

fn record_occurrence<'a>(
    occurrences: &mut HashMap<&'a str, (&'a Node, bool)>,
    value: &'a str,
    node: &'a Node,
    mut report: impl FnMut(&Node, &Node),
) {
    match occurrences.entry(value) {
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            let (first, reported) = entry.get_mut();
            if !*reported {
                report(first, node);
                *reported = true;
            }
            report(node, first);
        }
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert((node, false));
        }
    }
}

fn inspect_group(
    path: &str,
    clause: &Clause<'_>,
    complete_header: bool,
    findings: &mut Vec<AgentFinding>,
) {
    let Formula::Group { all, clauses } = &clause.formula else {
        return;
    };
    if let [child] = clauses.as_slice() {
        if complete_header
            && matches!(child.formula, Formula::Pattern(pattern) if !bare_metavariable(pattern))
        {
            findings.push(finding(
                &SINGLE_CHILD,
                path,
                clause.key,
                child.key,
                "Use the plain pattern at this level. The group adds no other condition.",
            ));
        }
        inspect_group(path, child, complete_header, findings);
        return;
    }
    let mut first_positive = HashMap::new();
    for child in clauses {
        if let Formula::Pattern(pattern) = child.formula {
            if !bare_metavariable(pattern) {
                record_occurrence(
                    &mut first_positive,
                    pattern,
                    child.key,
                    |primary, related| {
                        findings.push(finding(
                            &DUPLICATE,
                            path,
                            primary,
                            related,
                            "Keep only one copy of the repeated pattern in this group.",
                        ));
                    },
                );
            }
        }
        inspect_group(path, child, complete_header, findings);
    }

    if !complete_header
        || !all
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
    let Some((pattern, (source, _))) = first_positive.into_iter().next() else {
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
    use super::{run, CONTRADICTION, DUPLICATE, INTERFILE_METADATA, SINGLE_CHILD};

    #[test]
    fn interfile_metadata_reports_only_rules_without_an_explicit_option() {
        let source = r#"rules:
  - id: search
    languages: [python]
    message: Inspect
    severity: WARNING
    match: check($ITEM)
    metadata:
      interfile: true
  - id: analysis
    languages: [python]
    message: Inspect
    severity: WARNING
    mode: taint
    pattern-sources: [{pattern: source()}]
    pattern-sinks: [{pattern: sink($ITEM)}]
    options: {symbolic_propagation: true}
    metadata:
      interfile: true
  - id: disabled
    languages: [python]
    message: Inspect
    severity: WARNING
    pattern: check($ITEM)
    options: {interfile: false}
    metadata: {interfile: true}
  - id: quoted
    languages: [python]
    message: Inspect
    severity: WARNING
    pattern: check($ITEM)
    metadata: {interfile: "true"}
  - id: lookalike
    languages: [python]
    message: Inspect
    severity: WARNING
    metadata: {interfile: true}
  - id: malformed-legacy
    languages: [python]
    message: Inspect
    severity: WARNING
    patterns: [42]
    metadata: {interfile: true}
  - id: malformed-modern
    languages: [python]
    message: Inspect
    severity: WARNING
    match: {typo: true}
    metadata: {interfile: true}
"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("rules.yml"), source).unwrap();
        let hits = run(directory.path(), &["rules.yml".into()]);
        let anchors: Vec<_> = hits
            .iter()
            .map(|hit| (hit.source.rule_id.as_deref(), hit.location.range.start_line))
            .collect();
        assert_eq!(
            anchors,
            [
                (Some(INTERFILE_METADATA.id), 8),
                (Some(INTERFILE_METADATA.id), 18)
            ]
        );
    }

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
  - id: valid-root-without-languages # no-languages
    message: Inspect expression # valid-message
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
            (DUPLICATE.id, line("# first-copy"), line("# duplicate")),
            (DUPLICATE.id, line("# duplicate"), line("# first-copy")),
            (CONTRADICTION.id, line("# contradiction"), line("# driver")),
            (SINGLE_CHILD.id, line("# unary"), line("# only-child")),
            (
                super::declarations::MISSING_LANGUAGES.id,
                line("# no-languages"),
                line("# valid-message"),
            ),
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
