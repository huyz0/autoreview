//! A deliberately small, language-agnostic control-flow-graph
//! representation. Not a full IR: `Stmt` only models the handful of
//! statement shapes the dataflow-powered rules actually need to
//! recognize (assignment, return, call, guard, closure capture) — most
//! real statements lower to `Stmt::Other`, present in the graph for
//! control-flow/line-number fidelity but contributing no dataflow facts.
//! No SSA, no points-to/alias analysis.

pub type NodeId = usize;
pub type VarId = String;

#[derive(Debug, Clone)]
pub(crate) struct Evaluation {
    pub(crate) operand: Option<OperandEvaluation>,
    pub(crate) span: std::ops::Range<usize>,
    pub(crate) syntax_kind: u16,
    pub(crate) returned: bool,
    pub(crate) assignment: Option<(std::ops::Range<usize>, u16)>,
    pub(crate) pattern_slot: Option<std::ops::Range<usize>>,
}

#[derive(Debug, Clone)]
pub(crate) struct OperandEvaluation {
    pub(crate) slot: std::ops::Range<usize>,
    pub(crate) has_value: bool,
    pub(crate) projection_owner: Option<usize>,
}

#[derive(Debug, Clone)]
pub enum RhsShape {
    /// A bare `nil`/`null` literal.
    NilLiteral,
    /// `x[a:b]` — re-slicing another variable.
    Reslice {
        of: VarId,
    },
    /// A plain variable reference, `x = y`.
    Var(VarId),
    /// `&x` — taking a reference/address of another variable.
    AddressOf {
        of: VarId,
    },
    /// `a + b + "literal"` — string concatenation. Carries every
    /// identifier operand found anywhere in the expression (over-
    /// approximate — doesn't distinguish which operand is which), used
    /// by the taint engine to propagate taint through a concatenated
    /// value (e.g. a SQL query or file path built from a tainted part).
    Concat {
        parts: Vec<VarId>,
    },
    /// A resolved member read, which can introduce taint or project a receiver's taint.
    Read {
        name: String,
        receiver: Option<VarId>,
    },
    ProvenRead(ProvenRead),
    Aggregate(Vec<AggregateField>),
    Projection {
        receiver: VarId,
        keys: Vec<Option<AggregateKey>>,
        fallback: Option<VarId>,
    },
    /// Anything this lowering pass doesn't specifically recognize.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum AggregateKey {
    String(String),
    Symbol(String),
    Integer(i64),
}

#[derive(Debug, Clone)]
pub enum AggregateField {
    Known { key: AggregateKey, value: VarId },
    Computed { key: VarId, value: VarId },
}

#[derive(Debug, Clone)]
pub enum CallTarget {
    /// `name(...)` or `recv.name(...)` — kept as text; resolution against
    /// a `SymbolIndex` happens one layer up, not inside the CFG itself.
    Named(String),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentityOperand {
    Binding(String),
    Fresh {
        name: String,
        start: usize,
        age: u8,
        unit: usize,
    },
    Scoped {
        name: String,
        owner: usize,
        unit: usize,
    },
    CallResult {
        start: usize,
        fallback: bool,
    },
    String(String),
    Integer(String),
    Boolean(bool),
}

#[derive(Debug, Clone)]
pub(crate) struct NamedArgument {
    pub(crate) index: usize,
    pub(crate) label: String,
    pub(crate) value: Option<IdentityOperand>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenCall {
    GoHttpRequestQueryGet,
    GoHttpRequestFormGet,
    GoTemplateParse,
    GoStrconvAtoi,
    GoDatabaseSqlQuery,
    GoDatabaseSqlQueryContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenRead {
    GoLambdaApiGatewayBody,
}

/// Positional operands are separate from the flattened arguments used for taint.
#[derive(Debug, Clone)]
pub struct CallSite {
    pub start: usize,
    pub end: usize,
    pub discarded: bool,
    pub awaited: bool,
    pub observed: bool,
    pub receiver: Option<String>,
    pub(crate) receiver_value: Option<VarId>,
    pub arguments: Vec<Option<IdentityOperand>>,
    pub(crate) proven_call: Option<ProvenCall>,
    /// Source position of each flattened argument dependency, when needed.
    pub(crate) argument_positions: Option<Box<[usize]>>,
    /// Named operands are kept separate from positional selectors.
    pub(crate) named_arguments: Box<[NamedArgument]>,
    pub(crate) first_sequence_elements: Box<[(usize, Option<VarId>)]>,
    pub(crate) bound_arguments: Box<[usize]>,
    pub(crate) projected_return: Option<Box<[VarId]>>,
    pub(crate) local: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ThrowingCall {
    pub(crate) name: String,
    pub(crate) start: usize,
    pub(crate) site: Option<Box<CallSite>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOp {
    Equal,
    NotEqual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardAgainst {
    Nil,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosureKind {
    Goroutine,
    Deferred,
}

#[derive(Debug, Clone)]
pub struct BindingWrite {
    pub(crate) name: String,
    pub(crate) start: usize,
    pub(crate) value: Option<IdentityOperand>,
}

impl BindingWrite {
    pub fn target(&self) -> (&str, usize) {
        (&self.name, self.start)
    }

    pub fn value(&self) -> Option<&IdentityOperand> {
        self.value.as_ref()
    }
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Assign {
        lhs: VarId,
        rhs: RhsShape,
    },
    Return {
        value: Option<VarId>,
    },
    ReturnIdentity(Option<IdentityOperand>),
    Throw {
        exception: Option<String>,
        implicit: bool,
    },
    Rebind(BindingWrite),
    LoopJump {
        target: NodeId,
        boundary: NodeId,
    },
    DeferredBlock(Box<Cfg<Stmt>>),
    DeferredCall {
        target: String,
        site: Option<Box<CallSite>>,
    },
    Call {
        target: CallTarget,
        args: Vec<VarId>,
        assigned_to: Option<VarId>,
        site: Option<Box<CallSite>>,
    },
    Guard {
        var: VarId,
        op: GuardOp,
        against: GuardAgainst,
    },
    ClosureCapture {
        captured: Vec<VarId>,
        kind: ClosureKind,
    },
    /// Marks the point where `vars` come into scope as a range-loop's own
    /// loop variables (pushed once, at the top of the loop body). Rules
    /// that need to know "is this variable a currently-active loop
    /// variable" (the pre-1.22 capture/address rules) key off this rather
    /// than any generic `Assign`, since an ordinary reassignment
    /// shouldn't be conflated with loop-variable scoping.
    LoopVarBind {
        vars: Vec<VarId>,
    },
    /// Anything not specifically recognized above. Keeps the statement's
    /// raw source text so a rule can still fall back to a textual
    /// whole-word reference check (e.g. "is `full` mentioned here at
    /// all?") without this crate needing a dedicated `Stmt` variant for
    /// every possible use-site shape.
    Other(String),
}

#[derive(Debug, Clone)]
pub struct CfgNode<S> {
    pub stmts: Vec<S>,
    pub source_line: u32,
    statement_lines: Vec<Option<u32>>,
    pub(crate) condition: Option<(String, bool)>,
    pub(crate) condition_span: Option<std::ops::Range<usize>>,
    pub(crate) return_start: Option<usize>,
    pub(crate) throwing_call: Option<ThrowingCall>,
    pub(crate) loop_condition: bool,
    pub(crate) evaluations: Vec<Evaluation>,
}

impl<S> CfgNode<S> {
    pub fn condition_span(&self) -> Option<std::ops::Range<usize>> {
        self.condition_span.clone()
    }

    pub fn return_start(&self) -> Option<usize> {
        self.return_start
    }

    pub(crate) fn record_statement_lines(&mut self, start: usize, line: u32) {
        if start == self.stmts.len() {
            return;
        }
        self.statement_lines.resize(self.stmts.len(), None);
        for slot in &mut self.statement_lines[start..] {
            slot.get_or_insert(line);
        }
    }

    pub(crate) fn statement_line(&self, index: usize) -> u32 {
        self.statement_lines
            .get(index)
            .copied()
            .flatten()
            .unwrap_or(self.source_line)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    /// Straight-line flow, or an unconditional loop back-edge.
    Fallthrough,
    /// The true/false arms of a conditional.
    True,
    False,
    Exceptional,
    /// A loop's back-edge (re-entering the loop header).
    Loop,
}

#[derive(Debug, Clone)]
pub struct Cfg<S> {
    pub entry: NodeId,
    pub exit: NodeId,
    pub nodes: Vec<CfgNode<S>>,
    pub edges: Vec<(NodeId, NodeId, EdgeKind)>,
    // Remaining copies of finally blocks for distinct exit paths.
    pub(crate) keyed_flow: Option<usize>,
    pub(crate) keyed_exceptions: bool,
    pub(crate) loop_targets: Vec<(NodeId, NodeId, NodeId)>,
    pub(crate) unreachable_calls: Vec<usize>,
}

impl<S> Cfg<S> {
    pub fn predecessors(&self, node: NodeId) -> Vec<NodeId> {
        self.edges
            .iter()
            .filter(|(_, to, _)| *to == node)
            .map(|(from, _, _)| *from)
            .collect()
    }

    pub fn successors(&self, node: NodeId) -> Vec<NodeId> {
        self.edges
            .iter()
            .filter(|(from, _, _)| *from == node)
            .map(|(_, to, _)| *to)
            .collect()
    }

    /// Marks nodes reachable from the entry through the modeled edges.
    pub fn reachable(&self) -> Vec<bool> {
        self.reachable_where(|_, _| true)
    }

    pub fn reachable_where(&self, take_edge: impl Fn(NodeId, EdgeKind) -> bool) -> Vec<bool> {
        let mut reachable = vec![false; self.nodes.len()];
        let mut pending: Vec<_> = self
            .nodes
            .get(self.entry)
            .map(|_| self.entry)
            .into_iter()
            .collect();
        while let Some(node) = pending.pop() {
            if !std::mem::replace(&mut reachable[node], true) {
                pending.extend(self.edges.iter().filter_map(|&(from, to, kind)| {
                    (from == node && take_edge(from, kind)).then_some(to)
                }));
            }
        }
        reachable
    }

    /// A minimal builder: pushes an empty node and returns its id. Callers
    /// (the per-language lowering passes, or tests) fill in `stmts` and
    /// wire `edges` directly — this is intentionally low-level rather than
    /// a fluent builder API, since the lowering passes' control flow is
    /// varied enough that a generic builder would just get in the way.
    pub fn push_node(&mut self, source_line: u32) -> NodeId {
        self.nodes.push(CfgNode {
            stmts: Vec::new(),
            source_line,
            statement_lines: Vec::new(),
            condition: None,
            condition_span: None,
            return_start: None,
            throwing_call: None,
            loop_condition: false,
            evaluations: Vec::new(),
        });
        self.nodes.len() - 1
    }

    pub(crate) fn emit(&mut self, at: NodeId, stmt: S, line: u32) {
        let node = &mut self.nodes[at];
        let start = node.stmts.len();
        node.stmts.push(stmt);
        node.record_statement_lines(start, line);
    }

    pub fn new_empty() -> Self {
        Cfg {
            entry: 0,
            exit: 0,
            nodes: Vec::new(),
            edges: Vec::new(),
            keyed_flow: None,
            keyed_exceptions: false,
            loop_targets: Vec::new(),
            unreachable_calls: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_predecessors_and_successors() {
        let mut cfg: Cfg<Stmt> = Cfg::new_empty();
        let a = cfg.push_node(1);
        let b = cfg.push_node(2);
        let c = cfg.push_node(3);
        cfg.edges.push((a, b, EdgeKind::True));
        cfg.edges.push((a, c, EdgeKind::False));
        cfg.entry = a;
        cfg.exit = c;

        assert_eq!(cfg.successors(a), vec![b, c]);
        assert_eq!(cfg.predecessors(c), vec![a]);
        assert!(cfg.predecessors(a).is_empty());
    }
}
