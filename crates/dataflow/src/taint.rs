//! A generic, declarative taint-tracking engine — the same shape as
//! Semgrep's free-tier `mode: taint` (sources/sinks/sanitizers,
//! auto-propagating through assignments and calls), implemented with this
//! crate's CFG solver. Source summaries can propagate taint back from
//! helpers. The JVM helper analysis also seeds positional parameters to
//! summarize flows into sensitive operations.
//!
//! Unlike the earlier dataflow rules (`append-shared-backing-array`,
//! `typed-nil-interface-return`, `go_loopvar`), which are each their own
//! hand-written lattice + transfer function, taint rules are
//! **declarative**: a [`TaintSpec`] is a plain data table (source/sink/
//! sanitizer name patterns), and this module's generic [`check`]
//! function runs it. Adding a new taint rule for a new sink/source
//! family (e.g. a future Java SQL-injection rule) means adding a new
//! `TaintSpec` value, not new lattice/solver code — the same tradeoff
//! ast-grep's YAML rules made over hand-rolled Rust analyzers, applied
//! here to the dataflow side.
//!
//! Name selectors match the lowered call spelling. A proven-call selector
//! uses evidence recorded during language-specific lowering, independently
//! of the name used for helper resolution.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use regex::Regex;

use crate::cfg::{
    CallSite, CallTarget, Cfg, CfgNode, IdentityOperand, NodeId, ProvenCall, ProvenRead, RhsShape,
    Stmt,
};
use crate::lattice::Lattice;
use crate::solver;

mod helpers;
mod values;
pub(crate) use helpers::{has_direct_source, scan_helper_calls, TaintedCall};
use values::Value;

/// A name pattern for matching a `Stmt::Call`'s target name (as lowered
/// by e.g. `lower::go::call_target_name`: `"name"` for a bare call,
/// `"operand.field"` for a selector call). Owned (not `&'static str`)
/// since specs are now built at runtime from YAML rule files, not written
/// as Rust consts.
#[derive(Debug, Clone)]
pub enum NamePattern {
    /// Exact-or-trailing-`.method` match — i.e. `Suffix("FormValue")`
    /// matches both a bare `FormValue(...)` and any `X.FormValue(...)`,
    /// regardless of what `X` is (no type resolution available). The
    /// original (and still default) matcher.
    Suffix(String),
    /// A regex tested against the call's full lowered name — added for
    /// sink/source families a suffix match can't express in one rule
    /// (e.g. "any `db.Query*` variant"), matching how frequently
    /// Semgrep's own sink/source patterns are regex-shaped.
    Regex(Arc<Regex>),
    /// A pattern that introduces taint at a resolved member read.
    Read(Box<NamePattern>),
    Parameter(ParameterSource),
    ProvenCall(ProvenCall),
    ProvenRead(ProvenRead),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterSource {
    FlaskRoute,
    AwsLambdaEvent,
    DjangoRequest,
    PyramidRequest,
}

impl NamePattern {
    pub fn suffix(name: impl Into<String>) -> Self {
        NamePattern::Suffix(name.into())
    }

    pub fn regex(pattern: &str) -> Result<Self, regex::Error> {
        Ok(NamePattern::Regex(Arc::new(Regex::new(pattern)?)))
    }

    pub(crate) fn matches(&self, call_name: &str) -> bool {
        match self {
            NamePattern::Suffix(name) => {
                call_name == name
                    || call_name
                        .strip_suffix(name.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            NamePattern::Regex(re) => re.is_match(call_name),
            NamePattern::Read(_)
            | NamePattern::Parameter(_)
            | NamePattern::ProvenCall(_)
            | NamePattern::ProvenRead(_) => false,
        }
    }
}

/// A sink's dangerous argument positions — `None` means any argument
/// reaching this call is dangerous (matches Semgrep's default `...`
/// sink-argument behavior); `Some(positions)` restricts the check to
/// specific zero-indexed argument slots.
#[derive(Debug, Clone)]
pub struct TaintSink {
    pub call: NamePattern,
    pub tainted_receiver: bool,
    pub tainted_arg_positions: Option<Vec<usize>>,
    pub tainted_arg_keywords: Option<Vec<String>>,
    pub required_keywords: BTreeMap<String, bool>,
    pub argument_shape: ArgumentShape,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ArgumentShape {
    #[default]
    Whole,
    Scalar,
    FirstSequenceElement,
    Unbound,
}

impl TaintSink {
    fn matches_call(&self, name: &str, site: Option<&CallSite>) -> bool {
        matches_proven_call(&self.call, name, site)
            && self.required_keywords.iter().all(|(name, expected)| {
                site.is_some_and(|site| {
                    site.named_arguments.iter().any(|arg| {
                        arg.label == *name
                            && arg.value.as_ref() == Some(&IdentityOperand::Boolean(*expected))
                    })
                })
            })
    }

    fn accepts_argument(&self, index: usize, keyword: Option<&str>) -> bool {
        if self.tainted_arg_positions.is_none() && self.tainted_arg_keywords.is_none() {
            return true;
        }
        match keyword {
            Some(name) => self
                .tainted_arg_keywords
                .as_ref()
                .is_some_and(|keywords| keywords.iter().any(|keyword| keyword == name)),
            None => self
                .tainted_arg_positions
                .as_ref()
                .is_some_and(|positions| positions.contains(&index)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TaintSpec {
    pub rule_id: String,
    /// A call matching one of these makes its assigned variable tainted
    /// (Semgrep's `pattern-sources`).
    pub sources: Vec<NamePattern>,
    /// A call matching one of these, reached with a tainted argument in
    /// a dangerous position, is a hit (Semgrep's `pattern-sinks`).
    pub sinks: Vec<TaintSink>,
    /// A call matching one of these clears taint on its assigned
    /// variable (Semgrep's `pattern-sanitizers`) — note this only
    /// sanitizes the *assigned* variable, not variables passed as
    /// arguments; matches this crate's "sanitizer wraps and reassigns"
    /// idiom (`clean := sanitize(dirty)`), not an in-place mutation.
    pub sanitizers: Vec<NamePattern>,
    /// Approved call results that preserve taint from their receiver.
    pub receiver_propagators: Vec<NamePattern>,
}

impl TaintSpec {
    pub fn has_proven_call_source(&self) -> bool {
        self.sources
            .iter()
            .any(|source| matches!(source, NamePattern::ProvenCall(_)))
    }

    fn matches_source_call(&self, call: &str, site: Option<&CallSite>) -> bool {
        self.sources
            .iter()
            .any(|pattern| matches_proven_call(pattern, call, site))
    }

    pub fn has_call_sources(&self) -> bool {
        self.sources.iter().any(|pattern| {
            !matches!(
                pattern,
                NamePattern::Read(_) | NamePattern::Parameter(_) | NamePattern::ProvenRead(_)
            )
        })
    }

    pub fn has_expression_sources(&self) -> bool {
        self.sources
            .iter()
            .any(|pattern| !matches!(pattern, NamePattern::Parameter(_)))
    }

    pub fn takes_parameters_from(&self, source: ParameterSource) -> bool {
        self.sources
            .iter()
            .any(|pattern| matches!(pattern, NamePattern::Parameter(kind) if *kind == source))
    }
    pub fn matches_sink(&self, call: &str) -> bool {
        self.sinks.iter().any(|sink| sink.call.matches(call))
    }

    pub fn matches_read(&self, read: &str) -> bool {
        self.sources
            .iter()
            .any(|source| matches!(source, NamePattern::Read(pattern) if pattern.matches(read)))
    }

    pub(crate) fn sanitizes(&self, call: &str) -> bool {
        self.sanitizers.iter().any(|pattern| pattern.matches(call))
    }
}

fn matches_proven_call(pattern: &NamePattern, name: &str, site: Option<&CallSite>) -> bool {
    match pattern {
        NamePattern::ProvenCall(kind) => site.and_then(|site| site.proven_call) == Some(*kind),
        _ => pattern.matches(name),
    }
}

#[derive(Debug, Clone, PartialEq)]
struct TaintFacts(Option<HashMap<String, Value>>);

impl Lattice for TaintFacts {
    fn bottom() -> Self {
        Self(None)
    }
    fn join(&self, other: &Self) -> Self {
        let (Some(left), Some(right)) = (&self.0, &other.0) else {
            return Self(self.0.as_ref().or(other.0.as_ref()).cloned());
        };
        let unbound = Value::default();
        let mut out = left.clone();
        for (name, value) in &mut out {
            *value = value.join(right.get(name).unwrap_or(&unbound));
        }
        for (name, value) in right {
            if !left.contains_key(name) {
                out.insert(name.clone(), unbound.join(value));
            }
        }
        Self(Some(out))
    }
}

fn is_tainted(facts: &TaintFacts, var: &str) -> bool {
    facts
        .0
        .as_ref()
        .and_then(|values| values.get(var))
        .is_some_and(Value::is_tainted)
}

fn is_aggregate(facts: &TaintFacts, var: &str) -> bool {
    matches!(
        facts.0.as_ref().and_then(|values| values.get(var)),
        Some(Value::Aggregate(_))
    )
}

/// `summaries`, when `Some`, maps a same-file/same-package/imported-
/// package function's bare name to "does it have a path where a taint
/// source reaches its own return value" (see [`compute_source_summary`]
/// below) — rule engine roadmap item 6 (`RULE_ENGINE_RESEARCH.md`): the
/// existing "unrecognized call auto-propagates taint from a tainted
/// argument" default only ever sees taint that's already visible in
/// *this* function's own facts. It structurally cannot see a source
/// hidden entirely inside a niladic (or argument-independent) helper —
/// `func getUserID() string { return req.FormValue("id") }` called as
/// `id := getUserID()` has no tainted argument for the default rule to
/// notice at all. `summaries` closes exactly that gap, the same "one
/// hop of same-file/same-package/cross-package resolution propagating a
/// coarse per-function summary" scope every other interprocedural rule
/// in this crate already uses — not a general interprocedural fixpoint.
/// `None` preserves this function's prior behavior exactly (existing
/// intraprocedural-only callers are unaffected).
fn apply(
    spec: &TaintSpec,
    facts: &TaintFacts,
    stmt: &Stmt,
    summaries: Option<&HashMap<String, bool>>,
) -> TaintFacts {
    let mut out = facts.0.clone().unwrap_or_default();
    match stmt {
        Stmt::Call {
            target: crate::cfg::CallTarget::Named(name),
            args,
            assigned_to: Some(v),
            site,
        } => {
            if spec
                .sanitizers
                .iter()
                .any(|pattern| matches_proven_call(pattern, name, site.as_deref()))
            {
                out.insert(v.clone(), Value::Opaque(false));
            } else if spec.matches_source_call(name, site.as_deref()) {
                out.insert(v.clone(), Value::Opaque(true));
            } else {
                // Default auto-propagation: taint flows through an
                // unrecognized call if any of its (identifier) arguments
                // are already tainted — matches Semgrep's own default
                // taint-mode propagation through function calls. ORed
                // with the interprocedural summary lookup: either one
                // alone is enough to taint the result.
                let dependencies = site
                    .as_ref()
                    .and_then(|site| site.projected_return.as_deref())
                    .unwrap_or(args);
                let propagated_from_arguments = dependencies.iter().any(|input| {
                    out.get(input.trim_start_matches('&'))
                        .is_some_and(Value::is_tainted)
                });
                let propagated_from_summary = summaries
                    .and_then(|s| s.get(name))
                    .copied()
                    .unwrap_or(false);
                let propagated_from_receiver =
                    site.as_deref()
                        .and_then(|site| site.receiver_value.as_deref())
                        .is_some_and(|receiver| {
                            is_tainted(facts, receiver)
                                && spec.receiver_propagators.iter().any(|pattern| {
                                    matches_proven_call(pattern, name, site.as_deref())
                                })
                        });
                out.insert(
                    v.clone(),
                    Value::Opaque(
                        propagated_from_arguments
                            || propagated_from_summary
                            || propagated_from_receiver,
                    ),
                );
            }
        }
        Stmt::Assign {
            lhs,
            rhs: RhsShape::Var(rhs),
        } => {
            let val = out.get(rhs).cloned().unwrap_or_default();
            out.insert(lhs.clone(), val);
        }
        Stmt::Assign {
            lhs,
            rhs: RhsShape::Concat { parts },
        } => {
            // A query/path/command string built by concatenating a
            // tainted part (`"SELECT ... " + userInput`) is itself
            // tainted — the classic indirect-injection shape none of
            // the direct source-to-sink rules above would catch on
            // their own.
            let tainted = parts
                .iter()
                .any(|part| out.get(part).is_some_and(Value::is_tainted));
            out.insert(lhs.clone(), Value::Opaque(tainted));
        }
        Stmt::Assign {
            lhs,
            rhs: RhsShape::Read { name, receiver },
        } => {
            let source = spec.matches_read(name);
            let propagated = receiver
                .as_deref()
                .is_some_and(|variable| is_tainted(facts, variable));
            out.insert(lhs.clone(), Value::Opaque(source || propagated));
        }
        Stmt::Assign {
            lhs,
            rhs: RhsShape::ProvenRead(kind),
        } => {
            let tainted = spec.sources.iter().any(
                |source| matches!(source, NamePattern::ProvenRead(expected) if expected == kind),
            );
            out.insert(lhs.clone(), Value::Opaque(tainted));
        }
        Stmt::Assign {
            lhs,
            rhs: RhsShape::Aggregate(entries),
        } => {
            let value = Value::aggregate(entries, |name| out.get(name));
            out.insert(lhs.clone(), value);
        }
        Stmt::Assign {
            lhs,
            rhs:
                RhsShape::Projection {
                    receiver,
                    keys,
                    fallback,
                },
        } => {
            let value = out
                .get(receiver)
                .unwrap_or(&Value::default())
                .project(keys, fallback.as_ref().and_then(|name| out.get(name)));
            out.insert(lhs.clone(), value);
        }
        Stmt::Assign { lhs, .. } => {
            out.insert(lhs.clone(), Value::Opaque(false));
        }
        _ => {}
    }
    TaintFacts(Some(out))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintHit {
    pub sink_call: String,
    pub tainted_arg: String,
    pub node: NodeId,
    pub source_line: u32,
    pub call_span: Option<(usize, usize)>,
}

/// Runs `spec` against one function's already-lowered CFG, purely
/// intraprocedurally (`summaries: None` — see [`check_with_summaries`]
/// for the interprocedural variant). Kept as its own entry point rather
/// than a thin `check_with_summaries(spec, cfg, None)` wrapper only for
/// call-site brevity — every existing caller stays unchanged.
pub fn check(spec: &TaintSpec, cfg: &Cfg<Stmt>) -> Vec<TaintHit> {
    check_with_summaries(spec, cfg, None)
}

/// Does this function have a path from entry to `return` where a taint
/// source reaches the returned value? Used to summarize same-file/same-
/// package/imported-package helper functions for
/// [`check_with_summaries`]'s interprocedural lookup — same "compute a
/// per-function summary once, consult it via the same lattice machinery"
/// shape as `go_typed_nil_interface_return::compute_summary` and
/// `java_kotlin_npe_risk::compute_summary`.
pub fn compute_source_summary(spec: &TaintSpec, cfg: &Cfg<Stmt>) -> bool {
    let out_facts = solver::solve(cfg, |_id, node: &CfgNode<Stmt>, in_fact: &TaintFacts| {
        node.stmts.iter().fold(in_fact.clone(), |facts, stmt| {
            apply(spec, &facts, stmt, None)
        })
    });

    for (node_id, node) in cfg.nodes.iter().enumerate() {
        let preds = cfg.predecessors(node_id);
        let mut facts = preds
            .iter()
            .fold(TaintFacts::bottom(), |acc, &p| acc.join(&out_facts[p]));
        for stmt in &node.stmts {
            if let Stmt::Return { value: Some(v) } = stmt {
                if is_tainted(&facts, v) {
                    return true;
                }
            }
            facts = apply(spec, &facts, stmt, None);
        }
    }
    false
}

/// Runs `spec` against one function's already-lowered CFG, resolving an
/// unrecognized call's interprocedural taint against `summaries` (see
/// `apply`'s own doc comment on exactly what gap this closes and how it
/// stays scoped).
pub fn check_with_summaries(
    spec: &TaintSpec,
    cfg: &Cfg<Stmt>,
    summaries: Option<&HashMap<String, bool>>,
) -> Vec<TaintHit> {
    let mut hits = Vec::new();
    visit_calls(spec, cfg, Inputs::Summaries(summaries), |call, facts| {
        hits.extend(sink_arguments(spec, &call, call.site, facts).map(|arg| call.hit(arg)));
    });
    hits
}

pub fn check_python(spec: &TaintSpec, cfg: &Cfg<Stmt>, parameters: &[&str]) -> Vec<TaintHit> {
    check_with_parameters(spec, cfg, parameters, "#python:")
}

pub fn check_with_parameters(
    spec: &TaintSpec,
    cfg: &Cfg<Stmt>,
    parameters: &[&str],
    temporary_prefix: &str,
) -> Vec<TaintHit> {
    let mut hits = Vec::new();
    visit_calls(spec, cfg, Inputs::Reachable(parameters), |call, facts| {
        for arg in sink_arguments(spec, &call, call.site, facts) {
            let display = if arg.starts_with(temporary_prefix) {
                "expression"
            } else {
                arg
            };
            let hit = call.hit(display);
            if !hits.contains(&hit) {
                hits.push(hit);
            }
        }
    });
    hits
}

struct Call<'a> {
    name: &'a str,
    args: &'a [String],
    site: Option<&'a CallSite>,
    node: NodeId,
    line: u32,
}

impl Call<'_> {
    fn hit(&self, arg: &str) -> TaintHit {
        TaintHit {
            sink_call: self.name.to_owned(),
            tainted_arg: arg.to_owned(),
            node: self.node,
            source_line: self.line,
            call_span: self.site.map(|site| (site.start, site.end)),
        }
    }
}

enum Inputs<'a> {
    Summaries(Option<&'a HashMap<String, bool>>),
    Reachable(&'a [&'a str]),
}

fn visit_calls<'a>(
    spec: &TaintSpec,
    cfg: &'a Cfg<Stmt>,
    inputs: Inputs<'_>,
    mut visit: impl FnMut(Call<'a>, &TaintFacts),
) {
    let (summaries, parameters, reachable) = match inputs {
        Inputs::Summaries(summaries) => (summaries, &[][..], None),
        Inputs::Reachable(parameters) => (None, parameters, Some(cfg.reachable())),
    };
    let is_reachable = |id: NodeId| reachable.as_ref().is_none_or(|nodes| nodes[id]);
    let seed_entry = |id, facts: &mut TaintFacts| {
        if id == cfg.entry {
            facts.0.get_or_insert_with(HashMap::new).extend(
                parameters
                    .iter()
                    .map(|param| ((*param).to_owned(), Value::Opaque(true))),
            );
        }
    };
    let out_facts = solver::solve(cfg, |id, node, in_fact: &TaintFacts| {
        if !is_reachable(id) || (reachable.is_some() && id != cfg.entry && in_fact.0.is_none()) {
            return TaintFacts::bottom();
        }
        let mut facts = in_fact.clone();
        seed_entry(id, &mut facts);
        node.stmts
            .iter()
            .fold(facts, |facts, stmt| apply(spec, &facts, stmt, summaries))
    });

    for (id, node) in cfg
        .nodes
        .iter()
        .enumerate()
        .filter(|(id, _)| is_reachable(*id))
    {
        let mut facts = cfg
            .predecessors(id)
            .iter()
            .fold(TaintFacts::bottom(), |acc, &prev| {
                acc.join(&out_facts[prev])
            });
        seed_entry(id, &mut facts);
        for (index, stmt) in node.stmts.iter().enumerate() {
            if let Stmt::Call {
                target: CallTarget::Named(name),
                args,
                site,
                ..
            } = stmt
            {
                visit(
                    Call {
                        name,
                        args,
                        site: site.as_deref(),
                        node: id,
                        line: node.statement_line(index),
                    },
                    &facts,
                );
            }
            facts = apply(spec, &facts, stmt, summaries);
        }
    }
}

fn sink_arguments<'a>(
    spec: &'a TaintSpec,
    call: &Call<'a>,
    site: Option<&'a CallSite>,
    facts: &'a TaintFacts,
) -> impl Iterator<Item = &'a str> {
    let Call { name, args, .. } = *call;
    let named = site.map_or(&[][..], |site| &site.named_arguments);
    let positions = call
        .site
        .and_then(|site| site.argument_positions.as_deref());
    let argument_position = move |index| {
        positions
            .and_then(|positions| positions.get(index))
            .copied()
            .unwrap_or(index)
    };
    spec.sinks
        .iter()
        .filter(move |sink| sink.matches_call(name, site))
        .flat_map(move |sink| {
            let receiver = site
                .and_then(|site| site.receiver_value.as_deref())
                .filter(|receiver| sink.tainted_receiver && is_tainted(facts, receiver));
            let args = if sink.tainted_receiver { &[][..] } else { args };
            let tainted_arguments = args
                .iter()
                .enumerate()
                .filter(move |(index, _)| {
                    let index = argument_position(*index);
                    let keyword = named
                        .iter()
                        .find(|argument| argument.index == index)
                        .map(|argument| argument.label.as_str());
                    sink.accepts_argument(index, keyword)
                })
                .filter_map(move |(index, arg)| {
                    let index = argument_position(index);
                    if sink.argument_shape == ArgumentShape::Scalar && is_aggregate(facts, arg) {
                        return None;
                    }
                    if sink.argument_shape == ArgumentShape::Unbound
                        && site.is_some_and(|site| site.bound_arguments.contains(&index))
                    {
                        return None;
                    }
                    let sequence = site.and_then(|site| {
                        site.first_sequence_elements
                            .iter()
                            .find(|(position, _)| *position == index)
                    });
                    match (sink.argument_shape, sequence) {
                        (ArgumentShape::Scalar, Some(_)) => None,
                        (ArgumentShape::FirstSequenceElement, Some((_, first))) => first.as_deref(),
                        _ => Some(arg.trim_start_matches('&')),
                    }
                })
                .filter(move |arg| is_tainted(facts, arg));
            receiver.into_iter().chain(tainted_arguments)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> TaintSpec {
        TaintSpec {
            rule_id: "test-taint".to_string(),
            sources: vec![NamePattern::suffix("FormValue")],
            sinks: vec![all_arguments("exec.Command")],
            sanitizers: vec![NamePattern::suffix("sanitize")],
            receiver_propagators: Vec::new(),
        }
    }

    fn all_arguments(name: &str) -> TaintSink {
        TaintSink {
            call: NamePattern::suffix(name),
            tainted_receiver: false,
            tainted_arg_positions: None,
            tainted_arg_keywords: None,
            required_keywords: BTreeMap::new(),
            argument_shape: ArgumentShape::Whole,
        }
    }

    fn lower(source: &str) -> Cfg<Stmt> {
        let mut parser =
            autoreview_langsupport::parser_for(autoreview_langsupport::Language::Go).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let mut cursor = root.walk();
        let fn_node = root
            .named_children(&mut cursor)
            .find(|n| n.kind() == "function_declaration")
            .expect("no function_declaration found");
        crate::lower::go::lower_function(source.as_bytes(), fn_node)
    }

    #[test]
    fn flags_a_source_reaching_a_sink_directly() {
        let cfg = lower("package p\nfunc f(r *Req) {\n\tcmd := r.FormValue(\"cmd\")\n\texec.Command(\"sh\", \"-c\", cmd)\n}\n");
        let hits = check(&spec(), &cfg);
        assert_eq!(hits.len(), 1, "got: {hits:#?}");
        assert_eq!(hits[0].tainted_arg, "cmd");
    }

    #[test]
    fn flags_taint_propagated_through_an_intermediate_assignment() {
        let cfg = lower("package p\nfunc f(r *Req) {\n\tcmd := r.FormValue(\"cmd\")\n\tuserCmd := cmd\n\texec.Command(\"sh\", \"-c\", userCmd)\n}\n");
        let hits = check(&spec(), &cfg);
        assert_eq!(hits.len(), 1, "got: {hits:#?}");
    }

    #[test]
    fn does_not_flag_an_untainted_argument() {
        let cfg = lower("package p\nfunc f() {\n\texec.Command(\"ls\", \"-la\")\n}\n");
        let hits = check(&spec(), &cfg);
        assert!(hits.is_empty(), "got: {hits:#?}");
    }

    #[test]
    fn does_not_flag_after_the_sanitizer_wraps_the_value() {
        let cfg = lower("package p\nfunc f(r *Req) {\n\tcmd := r.FormValue(\"cmd\")\n\tclean := sanitize(cmd)\n\texec.Command(\"sh\", \"-c\", clean)\n}\n");
        let hits = check(&spec(), &cfg);
        assert!(hits.is_empty(), "got: {hits:#?}");
    }

    #[test]
    fn flags_a_source_reaching_an_exec_cmd_struct_literals_path_field() {
        let mut spec = spec();
        spec.sinks.push(all_arguments("exec.Cmd{Path}"));
        let cfg = lower("package p\nfunc f(r *Req) {\n\tcmd := r.FormValue(\"cmd\")\n\tc := &exec.Cmd{Path: cmd}\n\t_ = c\n}\n");
        let hits = check(&spec, &cfg);
        assert_eq!(hits.len(), 1, "got: {hits:#?}");
        assert_eq!(hits[0].tainted_arg, "cmd");
        assert_eq!(hits[0].sink_call, "exec.Cmd{Path}");
    }

    #[test]
    fn does_not_flag_an_untainted_exec_cmd_struct_literals_path_field() {
        let mut spec = spec();
        spec.sinks.push(all_arguments("exec.Cmd{Path}"));
        let cfg = lower("package p\nfunc f() {\n\tc := &exec.Cmd{Path: \"/bin/ls\"}\n\t_ = c\n}\n");
        let hits = check(&spec, &cfg);
        assert!(hits.is_empty(), "got: {hits:#?}");
    }

    #[test]
    fn does_not_flag_a_call_matching_neither_source_nor_sink_pattern() {
        let cfg = lower(
            "package p\nfunc f() {\n\tx := os.Getenv(\"PATH\")\n\texec.Command(\"echo\", x)\n}\n",
        );
        // os.Getenv isn't a declared source, and taint-through-call
        // propagation only applies to *unrecognized* calls whose args
        // are already tainted — os.Getenv's result starts untainted, so
        // this correctly stays silent.
        let hits = check(&spec(), &cfg);
        assert!(hits.is_empty(), "got: {hits:#?}");
    }

    #[test]
    fn compute_source_summary_is_true_when_a_source_reaches_the_return() {
        let cfg = lower("package p\nfunc getUserID(r *Req) string {\n\tid := r.FormValue(\"id\")\n\treturn id\n}\n");
        assert!(compute_source_summary(&spec(), &cfg));
    }

    #[test]
    fn compute_source_summary_is_false_when_no_source_reaches_the_return() {
        let cfg = lower("package p\nfunc getUserID() string {\n\treturn \"anonymous\"\n}\n");
        assert!(!compute_source_summary(&spec(), &cfg));
    }

    #[test]
    fn check_with_summaries_flags_a_niladic_call_to_a_summarized_source_wrapper() {
        // The exact gap this closes: getUserID() takes no arguments at
        // all, so the existing "unrecognized call auto-propagates from a
        // tainted argument" default has nothing to look at — only the
        // summary lookup can see that this call's *result* is tainted.
        let cfg = lower(
            "package p\nfunc f() {\n\tid := getUserID()\n\texec.Command(\"sh\", \"-c\", id)\n}\n",
        );
        let mut summaries = HashMap::new();
        summaries.insert("getUserID".to_string(), true);
        let hits = check_with_summaries(&spec(), &cfg, Some(&summaries));
        assert_eq!(hits.len(), 1, "got: {hits:#?}");
        assert_eq!(hits[0].tainted_arg, "id");
    }

    #[test]
    fn check_without_summaries_does_not_flag_the_same_niladic_call() {
        // Regression guard: plain `check` (summaries: None) must keep its
        // exact prior behavior — this is the false negative that
        // motivated check_with_summaries, not something check itself
        // should start catching.
        let cfg = lower(
            "package p\nfunc f() {\n\tid := getUserID()\n\texec.Command(\"sh\", \"-c\", id)\n}\n",
        );
        let hits = check(&spec(), &cfg);
        assert!(hits.is_empty(), "got: {hits:#?}");
    }

    #[test]
    fn check_with_summaries_does_not_flag_a_call_to_an_unsummarized_function() {
        let cfg = lower(
            "package p\nfunc f() {\n\tid := getUserID()\n\texec.Command(\"sh\", \"-c\", id)\n}\n",
        );
        let summaries = HashMap::new();
        let hits = check_with_summaries(&spec(), &cfg, Some(&summaries));
        assert!(hits.is_empty(), "got: {hits:#?} — an empty/missing summaries entry is an unknown boundary, never flagged");
    }

    #[test]
    fn check_with_summaries_still_respects_a_sanitizer_after_a_summarized_source() {
        let cfg = lower("package p\nfunc f() {\n\tid := getUserID()\n\tclean := sanitize(id)\n\texec.Command(\"sh\", \"-c\", clean)\n}\n");
        let mut summaries = HashMap::new();
        summaries.insert("getUserID".to_string(), true);
        let hits = check_with_summaries(&spec(), &cfg, Some(&summaries));
        assert!(hits.is_empty(), "got: {hits:#?}");
    }
}
