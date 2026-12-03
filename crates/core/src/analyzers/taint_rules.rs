//! Loads `kind: taint` rule files out of the same `rules-builtin/` tree
//! `ast_grep.rs` embeds — see that module's `RuleMeta`/`extract_pattern_rules`
//! docs for why one directory serves multiple execution backends. This
//! module is the taint backend's own loader: it deserializes each file's
//! `sources:`/`sinks:`/`sanitizers:` body into an
//! `autoreview_dataflow::taint::TaintSpec` and pairs it with the common
//! `id`/`language`/`category`/`severity`/`message` fields
//! `crates/core/src/analyzers/dataflow_check.rs` needs to build findings.

use std::collections::BTreeMap;

use serde::Deserialize;

use autoreview_dataflow::cfg::{ProvenCall, ProvenRead};
use autoreview_dataflow::taint::{
    ArgumentShape, NamePattern, ParameterSource, TaintSink, TaintSpec,
};
use autoreview_schema::Severity;

use super::ast_grep::{pack_rule_provenance, rule_roots, walk_rule_contents, RuleMeta};
use crate::rule_packs::ResolvedRulePack;

fn severity_from_str(s: &str) -> Severity {
    match s {
        "error" => Severity::High,
        "warning" => Severity::Medium,
        "info" => Severity::Low,
        "hint" => Severity::Info,
        _ => Severity::Medium,
    }
}

/// `call: <name>` or `callRegex: <pattern>` — exactly one of the two.
#[derive(Debug, Deserialize)]
struct PatternYaml {
    call: Option<String>,
    #[serde(rename = "callRegex")]
    call_regex: Option<String>,
    read: Option<String>,
    #[serde(rename = "readRegex")]
    read_regex: Option<String>,
    parameter: Option<String>,
    #[serde(rename = "provenCall")]
    proven_call: Option<String>,
    #[serde(rename = "provenRead")]
    proven_read: Option<String>,
}

impl PatternYaml {
    fn into_name_pattern(self) -> anyhow::Result<NamePattern> {
        anyhow::ensure!(
            self.read.is_none()
                && self.read_regex.is_none()
                && self.parameter.is_none()
                && self.proven_call.is_none()
                && self.proven_read.is_none(),
            "read, readRegex, parameter, provenCall and provenRead require a supported taint role"
        );
        match (self.call, self.call_regex) {
            (Some(name), None) => Ok(NamePattern::suffix(name)),
            (None, Some(pattern)) => NamePattern::regex(&pattern)
                .map_err(|e| anyhow::anyhow!("invalid callRegex {pattern:?}: {e}")),
            (None, None) => {
                anyhow::bail!("a source/sink/sanitizer entry needs either `call` or `callRegex`")
            }
            (Some(_), Some(_)) => {
                anyhow::bail!("a source/sink/sanitizer entry can't set both `call` and `callRegex`")
            }
        }
    }

    fn into_source_pattern(self, language: &str) -> anyhow::Result<NamePattern> {
        if let Some(read) = self.proven_read.as_deref() {
            anyhow::ensure!(
                language == "Go"
                    && read == "go-lambda-api-gateway-body"
                    && self.call.is_none()
                    && self.call_regex.is_none()
                    && self.read.is_none()
                    && self.read_regex.is_none()
                    && self.parameter.is_none()
                    && self.proven_call.is_none(),
                "invalid provenRead source for {language}: {read:?}"
            );
            return Ok(NamePattern::ProvenRead(ProvenRead::GoLambdaApiGatewayBody));
        }
        if self.proven_call.as_deref() == Some("go-http-request-form-get") {
            return self.into_proven_call(
                language,
                "go-http-request-form-get",
                ProvenCall::GoHttpRequestFormGet,
            );
        }
        if self.proven_call.is_some() {
            return self.into_proven_call(
                language,
                "go-http-request-query-get",
                ProvenCall::GoHttpRequestQueryGet,
            );
        }
        if let Some(parameter) = self.parameter.as_deref() {
            anyhow::ensure!(
                self.call.is_none()
                    && self.call_regex.is_none()
                    && self.read.is_none()
                    && self.read_regex.is_none(),
                "a parameter source cannot also match a call or read"
            );
            let source = match (language, parameter) {
                ("Python", "flask-route") => ParameterSource::FlaskRoute,
                ("Python" | "Ruby", "aws-lambda-event") => ParameterSource::AwsLambdaEvent,
                ("Python", "django-request") => ParameterSource::DjangoRequest,
                ("Python", "pyramid-request") => ParameterSource::PyramidRequest,
                _ => anyhow::bail!("unknown {language} parameter source {parameter:?}"),
            };
            return Ok(NamePattern::Parameter(source));
        }
        if self.read.is_none() && self.read_regex.is_none() {
            return self.into_name_pattern();
        }
        anyhow::ensure!(
            matches!(language, "Python" | "Ruby" | "Php")
                && self.call.is_none()
                && self.call_regex.is_none(),
            "read sources require Python, Ruby or PHP and cannot also match a call"
        );
        let pattern = match (self.read, self.read_regex) {
            (Some(name), None) => NamePattern::suffix(name),
            (None, Some(regex)) => NamePattern::regex(&regex)?,
            _ => anyhow::bail!("a source cannot set both read and readRegex"),
        };
        Ok(NamePattern::Read(Box::new(pattern)))
    }

    fn into_sanitizer_pattern(self, language: &str) -> anyhow::Result<NamePattern> {
        if self.proven_call.is_some() {
            return self.into_proven_call(language, "go-strconv-atoi", ProvenCall::GoStrconvAtoi);
        }
        self.into_name_pattern()
    }

    fn into_proven_call(
        self,
        language: &str,
        expected: &str,
        call: ProvenCall,
    ) -> anyhow::Result<NamePattern> {
        anyhow::ensure!(
            language == "Go"
                && self.proven_call.as_deref() == Some(expected)
                && self.call.is_none()
                && self.call_regex.is_none()
                && self.read.is_none()
                && self.read_regex.is_none()
                && self.parameter.is_none()
                && self.proven_read.is_none(),
            "invalid provenCall selector for {language}: {:?}",
            self.proven_call
        );
        Ok(NamePattern::ProvenCall(call))
    }
}

#[derive(Debug, Deserialize)]
struct SinkYaml {
    #[serde(flatten)]
    pattern: PatternYaml,
    #[serde(rename = "argPositions")]
    arg_positions: Option<Vec<usize>>,
    #[serde(rename = "argKeywords")]
    arg_keywords: Option<Vec<String>>,
    #[serde(default, rename = "whenKeywords")]
    when_keywords: BTreeMap<String, bool>,
    #[serde(rename = "argumentShape")]
    argument_shape: Option<ArgumentShapeYaml>,
    #[serde(default, rename = "taintedReceiver")]
    tainted_receiver: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ArgumentShapeYaml {
    Scalar,
    FirstSequenceElement,
    Unbound,
}

impl SinkYaml {
    fn into_sink(self, language: &str) -> anyhow::Result<TaintSink> {
        anyhow::ensure!(
            !self.tainted_receiver
                || (language == "Ruby"
                    && self.arg_positions.is_none()
                    && self.arg_keywords.is_none()
                    && self.argument_shape.is_none()),
            "taintedReceiver requires Ruby and cannot be combined with argument selectors"
        );
        anyhow::ensure!(
            matches!(language, "Python" | "Ruby")
                || (self.arg_keywords.is_none()
                    && self.when_keywords.is_empty()
                    && self.argument_shape.is_none()),
            "argKeywords, whenKeywords and argumentShape require Python or Ruby"
        );
        anyhow::ensure!(
            language != "Ruby"
                || matches!(self.argument_shape, None | Some(ArgumentShapeYaml::Scalar)),
            "Ruby argumentShape supports scalar"
        );
        for name in self
            .arg_keywords
            .iter()
            .flatten()
            .chain(self.when_keywords.keys())
        {
            anyhow::ensure!(
                valid_keyword(name),
                "invalid {language} argument name {name:?}"
            );
        }
        let call = match self.pattern.proven_call.as_deref() {
            Some("go-database-sql-query") => self.pattern.into_proven_call(
                language,
                "go-database-sql-query",
                ProvenCall::GoDatabaseSqlQuery,
            )?,
            Some("go-database-sql-query-context") => self.pattern.into_proven_call(
                language,
                "go-database-sql-query-context",
                ProvenCall::GoDatabaseSqlQueryContext,
            )?,
            Some("go-template-parse") => self.pattern.into_proven_call(
                language,
                "go-template-parse",
                ProvenCall::GoTemplateParse,
            )?,
            _ => self.pattern.into_name_pattern()?,
        };
        Ok(TaintSink {
            call,
            tainted_receiver: self.tainted_receiver,
            tainted_arg_positions: self.arg_positions,
            tainted_arg_keywords: self.arg_keywords,
            required_keywords: self.when_keywords,
            argument_shape: match self.argument_shape {
                Some(ArgumentShapeYaml::Scalar) => ArgumentShape::Scalar,
                Some(ArgumentShapeYaml::FirstSequenceElement) => {
                    ArgumentShape::FirstSequenceElement
                }
                Some(ArgumentShapeYaml::Unbound) => ArgumentShape::Unbound,
                None => ArgumentShape::Whole,
            },
        })
    }
}

fn valid_keyword(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_alphabetic())
        && name.chars().all(|ch| ch == '_' || ch.is_alphanumeric())
}

#[derive(Debug, Deserialize)]
struct TaintRuleYaml {
    #[serde(flatten)]
    common: RuleMeta,
    #[serde(default)]
    language: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    sources: Vec<PatternYaml>,
    #[serde(default)]
    sinks: Vec<SinkYaml>,
    #[serde(default)]
    sanitizers: Vec<PatternYaml>,
    #[serde(default, rename = "receiverPropagators")]
    receiver_propagators: Vec<PatternYaml>,
}

fn receiver_propagators(
    language: &str,
    patterns: Vec<PatternYaml>,
) -> anyhow::Result<Vec<NamePattern>> {
    anyhow::ensure!(
        patterns.is_empty() || language == "Ruby",
        "receiverPropagators require Ruby"
    );
    patterns
        .into_iter()
        .map(PatternYaml::into_name_pattern)
        .collect()
}

/// A loaded `kind: taint` rule, ready to hand to
/// `autoreview_dataflow::taint::check`.
pub type TaintRuleDef = super::dataflow_check::DataflowRuleDef<TaintSpec>;

pub fn validate_python_taint_rule(contents: &str) -> anyhow::Result<()> {
    validate_taint_rule(contents, "Python")
}

pub fn validate_ruby_taint_rule(contents: &str) -> anyhow::Result<()> {
    validate_taint_rule(contents, "Ruby")
}

fn validate_taint_rule(contents: &str, language: &str) -> anyhow::Result<()> {
    let rule: TaintRuleYaml = serde_yaml::from_str(contents)?;
    for source in rule.sources {
        source.into_source_pattern(language)?;
    }
    for sink in rule.sinks {
        sink.into_sink(language)?;
    }
    for sanitizer in rule.sanitizers {
        sanitizer.into_sanitizer_pattern(language)?;
    }
    receiver_propagators(language, rule.receiver_propagators)?;
    Ok(())
}

fn parse_taint_rule(contents: &str) -> Option<TaintRuleDef> {
    let yaml: TaintRuleYaml = serde_yaml::from_str(contents).ok()?;
    if yaml.common.kind != "taint" {
        return None;
    }

    let sources: Vec<NamePattern> = yaml
        .sources
        .into_iter()
        .filter_map(|pattern| pattern.into_source_pattern(&yaml.language).ok())
        .collect();
    let sinks: Vec<TaintSink> = yaml
        .sinks
        .into_iter()
        .filter_map(|sink| sink.into_sink(&yaml.language).ok())
        .collect();
    let sanitizers: Vec<NamePattern> = yaml
        .sanitizers
        .into_iter()
        .filter_map(|p| p.into_sanitizer_pattern(&yaml.language).ok())
        .collect();
    let receiver_propagators =
        receiver_propagators(&yaml.language, yaml.receiver_propagators).ok()?;

    Some(TaintRuleDef {
        id: yaml.common.id.clone(),
        language: yaml.language,
        category: yaml.common.category,
        severity: severity_from_str(&yaml.severity),
        message: yaml.message,
        spec: TaintSpec {
            rule_id: yaml.common.id,
            sources,
            sinks,
            sanitizers,
            receiver_propagators,
        },
        pack_id: None,
        metadata: yaml.common.metadata,
    })
}

/// Every `kind: taint` rule declared in `rules-builtin/` plus any
/// registered pack, across all languages — callers filter by `language`
/// themselves (see `dataflow_check.rs::run_dataflow_check`), the same way
/// `run_ast_grep` leaves language dispatch to file extension rather than
/// filtering here.
pub fn load_taint_rules(registered_packs: &[ResolvedRulePack]) -> Vec<TaintRuleDef> {
    let roots = rule_roots(registered_packs);
    let provenance = pack_rule_provenance(registered_packs);
    let mut defs = Vec::new();
    walk_rule_contents(&roots, &mut |contents| {
        if let Some(mut def) = parse_taint_rule(contents) {
            def.pack_id = provenance.get(&def.id).cloned();
            defs.push(def);
        }
    });
    defs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_the_three_builtin_go_taint_rules() {
        let rules = load_taint_rules(&[]);
        let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        assert!(ids.contains(&"go-command-injection-taint"), "got: {ids:?}");
        assert!(ids.contains(&"go-sql-injection-taint"), "got: {ids:?}");
        assert!(ids.contains(&"go-path-traversal-taint"), "got: {ids:?}");
    }

    #[test]
    fn loads_the_builtin_java_and_kotlin_taint_rules() {
        let rules = load_taint_rules(&[]);
        let by_lang = |lang: &str| -> Vec<&str> {
            rules
                .iter()
                .filter(|r| r.language == lang)
                .map(|r| r.id.as_str())
                .collect()
        };
        let java_ids = by_lang("Java");
        assert!(
            java_ids.contains(&"java-sql-injection-taint"),
            "got: {java_ids:?}"
        );
        assert!(
            java_ids.contains(&"java-command-injection-taint"),
            "got: {java_ids:?}"
        );
        let kotlin_ids = by_lang("Kotlin");
        assert!(
            kotlin_ids.contains(&"kotlin-sql-injection-taint"),
            "got: {kotlin_ids:?}"
        );
        assert!(
            kotlin_ids.contains(&"kotlin-command-injection-taint"),
            "got: {kotlin_ids:?}"
        );
    }

    #[test]
    fn a_pattern_kind_rule_is_not_loaded_as_a_taint_rule() {
        let rules = load_taint_rules(&[]);
        assert!(
            !rules.iter().any(|r| r.id == "go-tls-verification-disabled"),
            "a plain ast-grep rule must not parse as a taint rule"
        );
    }

    #[test]
    fn command_injection_taint_rule_has_the_expected_sinks() {
        let rules = load_taint_rules(&[]);
        let rule = rules
            .iter()
            .find(|r| r.id == "go-command-injection-taint")
            .expect("rule should load");
        assert_eq!(rule.category, "security");
        assert_eq!(rule.severity, Severity::High);
        assert_eq!(rule.spec.sinks.len(), 5);
        assert_eq!(rule.spec.sources.len(), 2);
    }

    #[test]
    fn parse_taint_rule_rejects_a_call_and_call_regex_together() {
        let contents = "id: bad\nkind: taint\nsources:\n  - call: FormValue\n    callRegex: \".*\"\nsinks: []\n";
        // `into_name_pattern` returning Err for the ambiguous entry means
        // it's silently dropped from `sources` rather than failing the
        // whole rule load — verify the rule still loads but with 0 sources
        // rather than panicking or including a bogus pattern.
        let def = parse_taint_rule(contents).expect("rule should still parse structurally");
        assert!(
            def.spec.sources.is_empty(),
            "the ambiguous call+callRegex entry should be dropped, not included"
        );
    }

    #[test]
    fn a_builtin_taint_rule_has_no_pack_id() {
        let rules = load_taint_rules(&[]);
        let rule = rules
            .iter()
            .find(|r| r.id == "go-command-injection-taint")
            .expect("rule should load");
        assert!(rule.pack_id.is_none());
    }

    #[test]
    fn a_pack_sourced_taint_rule_carries_its_pack_id() {
        let root = tempfile::tempdir().unwrap();
        let pack_dir = root.path().join("pack");
        std::fs::create_dir_all(&pack_dir).unwrap();
        std::fs::write(
            pack_dir.join("rulepack.yaml"),
            "id: acme-taint\nversion: \"1.0.0\"\n",
        )
        .unwrap();
        std::fs::write(
            pack_dir.join("env-taint.yml"),
            "id: acme-env-taint\nkind: taint\nlanguage: Go\ncategory: security\nseverity: error\nmessage: m\nsources:\n  - call: Getenv\nsinks:\n  - call: Println\nsanitizers: []\n",
        )
        .unwrap();
        let packs = vec![crate::rule_packs::ResolvedRulePack {
            id: "acme-taint".to_string(),
            local_path: pack_dir,
            trust: autoreview_schema::RulePackTrust::Full,
        }];

        let rules = load_taint_rules(&packs);
        let rule = rules
            .iter()
            .find(|r| r.id == "acme-env-taint")
            .expect("pack rule should load");
        assert_eq!(rule.pack_id.as_deref(), Some("acme-taint"));
    }
}
