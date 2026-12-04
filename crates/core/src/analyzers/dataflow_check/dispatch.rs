use std::collections::BTreeMap;

use autoreview_dataflow::{lower, taint::ParameterSource};
use autoreview_langsupport::{language_for_path, Language};
use autoreview_schema::AnalysisCoverageIssue;

use super::dsl::{run_call_order_rules, run_taint_rules};
use super::functions::{function_declarations, go_functions, java_functions, rust_functions};
use super::go_practices::{run_append_shared_backing_array, run_loopvar_checks};
use super::{
    call_order_rules, read_and_parse, run_npe_risk, run_typed_nil_interface_return, taint_rules,
    AgentFinding, Cfg, DataflowReviewResult, Node, ParseCache, Path, PersistentSummaryCache,
    ResolvedRulePack, Stmt, SummaryCaches, SummarySource,
};

pub(super) fn run(
    repo: &Path,
    root: &Path,
    paths: &[String],
    packs: &[ResolvedRulePack],
) -> DataflowReviewResult {
    let parse = ParseCache::new();
    let persistent = PersistentSummaryCache::load(repo, root);
    let taint = taint_rules::load_taint_rules(packs);
    let uses = |source| {
        taint
            .iter()
            .any(|rule| rule.spec.takes_parameters_from(source))
    };
    let uses_sam = uses(ParameterSource::AwsLambdaEvent);
    let uses_django = uses(ParameterSource::DjangoRequest);
    let discover_conventional = paths.iter().any(|path| {
        ((uses_sam || uses_django) && path.ends_with(".py")) || (uses_sam && path.ends_with(".rb"))
    });
    let conventional = if discover_conventional {
        super::python::conventional_files(root)
    } else {
        Default::default()
    };
    let sam = if uses_sam {
        super::sam::discover(root, paths, &conventional)
    } else {
        Default::default()
    };
    let django = if uses_django {
        super::python::django::discover(root, paths, &conventional)
    } else {
        Default::default()
    };
    let review = DataflowReview {
        root,
        taint,
        sam: &sam,
        django: &django,
        call_sequences: call_order_rules::load_call_order_rules(packs),
        go_pre_1_22: crate::analyzers::practices::go_module_targets_pre_1_22(root),
        caches: SummaryCaches {
            parse: &parse,
            persistent: &persistent,
            java_kotlin_packages: Default::default(),
            summary_issues: Default::default(),
            entries: paths.iter().map(|path| root.join(path)).collect(),
        },
    };
    let mut findings = Vec::new();
    let mut coverage = Vec::new();
    for path in paths {
        if let Some((file_findings, issue)) = review.check_file(path, &[]) {
            findings.extend(file_findings);
            coverage.extend(issue);
        }
    }
    let sqlalchemy = super::python::sqlalchemy_requirement_callers(root, paths);
    let mut dependencies = BTreeMap::<_, Vec<_>>::new();
    for path in &sqlalchemy {
        dependencies.entry(path).or_default();
    }
    for path in sam.changed_dependencies() {
        dependencies
            .entry(path)
            .or_default()
            .push(ParameterSource::AwsLambdaEvent);
    }
    for path in django.changed_dependencies() {
        dependencies
            .entry(path)
            .or_default()
            .push(ParameterSource::DjangoRequest);
    }
    for (path, sources) in dependencies {
        if paths.contains(path) {
            continue;
        }
        let selection = if sqlalchemy.contains(path) {
            &[][..]
        } else {
            &sources
        };
        if let Some((hits, issues)) = review.check_file(path, selection) {
            findings.extend(hits);
            coverage.extend(issues);
        }
    }
    coverage.extend(std::mem::take(
        &mut *review.caches.summary_issues.borrow_mut(),
    ));
    let (cross_file, limitations) =
        super::keyed_imports::run(root, paths, &review.call_sequences, &review.caches);
    findings.extend(cross_file);
    coverage.extend(limitations);
    let (helper_taint, limitations) =
        super::keyed_imports::run_jvm_taint(root, paths, &review.taint, &review.caches);
    findings.extend(helper_taint);
    coverage.extend(limitations);
    coverage.sort();
    coverage.dedup();
    persistent.save();
    DataflowReviewResult { findings, coverage }
}

struct DataflowReview<'a> {
    root: &'a Path,
    sam: &'a super::sam::Handlers,
    django: &'a super::python::django::Views,
    taint: Vec<taint_rules::TaintRuleDef>,
    call_sequences: Vec<call_order_rules::CallOrderRuleDef>,
    go_pre_1_22: bool,
    caches: SummaryCaches<'a>,
}

impl DataflowReview<'_> {
    fn check_file(
        &self,
        path: &str,
        sources: &[ParameterSource],
    ) -> Option<(Vec<AgentFinding>, Vec<AnalysisCoverageIssue>)> {
        let language = language_for_path(Path::new(path))?;
        let profile = profile(language);
        let python = language == Language::Python;
        let ruby = language == Language::Ruby;
        match language {
            Language::Python if path.ends_with(".pyi") => return None,
            Language::Python | Language::Ruby => {
                if !self.taint.iter().any(|rule| {
                    Language::from_rule_name(&rule.language) == Some(language)
                        && (!ruby
                            || rule.spec.has_expression_sources()
                            || !self.sam.for_path(path).is_empty())
                }) {
                    return None;
                }
            }
            Language::Php => {
                if !self
                    .taint
                    .iter()
                    .any(|rule| Language::from_rule_name(&rule.language) == Some(language))
                {
                    return None;
                }
            }
            _ if profile.is_none() => return None,
            _ => {}
        }
        let parsed = match read_and_parse(self.root, path, language, self.caches.parse) {
            Some(parsed) => parsed,
            None => {
                return Some((
                    Vec::new(),
                    vec![coverage_issue(
                    path,
                    "source_unavailable",
                    "The source could not be read or parsed; dataflow checks skipped this file.",
                )],
                ))
            }
        };
        let (content, tree) = parsed.as_ref();
        let issue = tree.root_node().has_error().then(|| {
            coverage_issue(
                path,
                "syntax_errors",
                "The source has syntax errors; dataflow results may be incomplete.",
            )
        });
        if python {
            let (findings, mut coverage) = super::python::run(
                self.root,
                path,
                content,
                tree,
                &self.taint,
                super::python::EntryPoints {
                    sam: self.sam.for_path(path),
                    django: self.django.for_path(path),
                    selected: sources,
                },
            );
            coverage.extend(issue);
            return Some((findings, coverage));
        }
        if ruby {
            let (findings, mut coverage) = super::ruby::run(
                path,
                content,
                tree,
                &self.taint,
                self.sam.for_path(path),
                sources,
            );
            coverage.extend(issue);
            return Some((findings, coverage));
        }
        if language == Language::Php {
            let (findings, mut coverage) = super::php::run(path, content, tree, &self.taint);
            coverage.extend(issue);
            return Some((findings, coverage));
        }
        let (extract, lower) = profile?;
        let lowered: Vec<_> = extract(tree)
            .into_iter()
            .map(|node| (node, lower(content.as_bytes(), node)))
            .collect();
        let file = SummarySource {
            root: self.root,
            path,
            content,
            caches: &self.caches,
        };
        let mut findings = language_checks(&file, language, &lowered);
        findings.extend(run_taint_rules(
            &file,
            language,
            tree,
            &lowered,
            &self.taint,
        ));
        if language == Language::Go && self.go_pre_1_22 {
            findings.extend(run_loopvar_checks(path, &lowered));
        }
        findings.extend(run_call_order_rules(
            &file,
            language,
            &lowered,
            &self.call_sequences,
        ));
        Some((findings, issue.into_iter().collect()))
    }
}

fn coverage_issue(path: &str, reason: &str, detail: &str) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: "dataflow".into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.into()),
        line: None,
        rule: None,
        detail: detail.into(),
    }
}

fn language_checks(
    file: &SummarySource,
    language: Language,
    lowered: &[(Node<'_>, Cfg<Stmt>)],
) -> Vec<AgentFinding> {
    match language {
        Language::Go => {
            let mut findings = run_append_shared_backing_array(file.path, lowered);
            findings.extend(run_typed_nil_interface_return(file, lowered));
            findings
        }
        Language::Java => run_npe_risk(file, lowered, &[]),
        // Kotlin's stdlib supplies this nullable-receiver extension.
        Language::Kotlin => run_npe_risk(file, lowered, &["toString"]),
        _ => Vec::new(),
    }
}

type Extract = fn(&tree_sitter::Tree) -> Vec<Node<'_>>;
type Lower = fn(&[u8], Node<'_>) -> Cfg<Stmt>;

pub(super) fn profile(language: Language) -> Option<(Extract, Lower)> {
    let profile: (Extract, Lower) = match language {
        Language::Go => (go_functions, lower::go::lower_function),
        Language::Java => (java_functions, lower::java::lower_function),
        Language::Kotlin => (function_declarations, lower::kotlin::lower_function),
        Language::TypeScript | Language::Tsx => {
            (function_declarations, lower::javascript::lower_function)
        }
        Language::JavaScript => (function_declarations, lower::javascript::lower_function),
        Language::Rust => (rust_functions, lower::rust::lower_function),
        Language::Python
        | Language::Ruby
        | Language::Php
        | Language::CSharp
        | Language::C
        | Language::Elixir
        | Language::Solidity
        | Language::Scala
        | Language::Apex
        | Language::Ocaml
        | Language::OcamlInterface => {
            return None;
        }
    };
    Some(profile)
}
