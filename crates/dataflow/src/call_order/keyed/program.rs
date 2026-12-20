use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

use crate::cfg::{CallSite, CallTarget, Cfg, IdentityOperand, Stmt};
mod build;
mod kotlin;
pub(super) use kotlin::{DefaultArgument, DefaultValue, KotlinTarget};
mod associated;
mod values;
mod signature;
use associated::Associated;
pub use signature::has_attributes as has_rust_attributes;
pub use signature::has_conditional_attributes as has_conditional_rust_attributes;
pub use values::{rust_value_member, RustValueMember};
mod exports;
pub use exports::{
    resolve_declaration_import, DeclarationResolution, KeyedDeclaration, KeyedExport, KeyedImport,
};
use signature::Export;

use super::super::identity::Syntax;
use super::{Plan, Values};

/// A parsed function and the graph used by keyed cleanup rules.
pub struct KeyedFunction<'tree, 'graph> {
    pub node: Node<'tree>,
    pub graph: &'graph Cfg<Stmt>,
}

/// A source file, its lowered functions, and the imports resolved by the caller.
pub struct KeyedUnit<'src, 'tree, 'graph> {
    pub path: &'src str,
    pub source: &'src [u8],
    pub functions: &'graph [KeyedFunction<'tree, 'graph>],
    pub imports: &'graph [KeyedImport],
    pub exports: &'graph [KeyedExport],
    pub entry: bool,
}

pub(in crate::call_order) struct Program<'spec, 'src, 'graph> {
    pub frames: Vec<Frame<'spec, 'src, 'graph>>,
    targets: BTreeMap<(Scope, String, usize), Option<usize>>,
    kotlin_names: BTreeMap<Scope, BTreeMap<String, kotlin::KotlinName>>,
    has_kotlin_defaults: bool,
    associated: Associated,
    units: Vec<Unit<'src, 'graph>>,
    paths: BTreeMap<&'src str, usize>,
    unresolved: RefCell<BTreeSet<(usize, usize, &'static str)>>,
    /// Names that may lead to a contract method (see
    /// `drop_rust_gaps_without_api`); `None` when no Rust contract applies.
    relevant_names: Option<BTreeSet<String>>,
    /// Per frame, the byte ranges of the function and of its name.
    spans: Vec<FrameSpan>,
}

/// Byte ranges of a frame's function, and of its name if it has one, in
/// its unit's source.
#[derive(Clone, Copy)]
pub(super) struct FrameSpan {
    pub(super) body: (usize, usize),
    pub(super) name: Option<(usize, usize)>,
}

pub(in crate::call_order) struct Frame<'spec, 'src, 'graph> {
    pub graph: &'graph Cfg<Stmt>,
    pub unit: usize,
    export: Option<Export>,
    pub plan: Option<Plan<'spec, 'src>>,
    resolution_syntax: Option<Box<Syntax<'src>>>,
    scope: Scope,
    direct_kotlin_calls: bool,
    pub(super) kotlin_defaults: Vec<DefaultArgument>,
    unsupported_rust_line: Option<u32>,
    declined_cleanup: Option<(u32, bool)>,
    declined_contract: Option<u32>,
    rust_pattern_projections: Vec<crate::lower::rust::ProjectionSite>,
    pub(in crate::call_order) params: Vec<String>,
}

impl Frame<'_, '_, '_> {
    fn call_arity(&self, site: &CallSite) -> usize {
        match site.arguments.as_slice() {
            [Some(IdentityOperand::CallResult { start, .. })] => self
                .plan
                .as_ref()
                .and_then(|plan| plan.result_components.get(start))
                .map_or(1, |shape| shape.count),
            _ => site.arguments.len(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    File(usize),
    Class(usize, usize),
}

struct Unit<'src, 'graph> {
    path: &'src str,
    source: &'src [u8],
    imports: &'graph [KeyedImport],
    exports: &'graph [KeyedExport],
    entry: bool,
    frames: Vec<usize>,
}

impl<'spec, 'src, 'graph> Program<'spec, 'src, 'graph> {
    pub(in crate::call_order) fn path(&self, unit: usize) -> Option<String> {
        let path = self.units[unit].path;
        (!path.is_empty()).then(|| path.to_owned())
    }

    pub(in crate::call_order) fn has_registration(&self) -> bool {
        self.frames
            .iter()
            .filter_map(|frame| frame.plan.as_ref())
            .any(Plan::has_registration)
    }

    pub(in crate::call_order) fn target(
        &self,
        from: usize,
        name: &str,
        site: &CallSite,
    ) -> Option<usize> {
        let frame = &self.frames[from];
        let root = self.unshadowed_root(from, name, site)?;
        if let Some((owner, member)) = name.split_once("::") {
            if self.is_not_helper(frame.unit, owner, member) {
                return None;
            }
        }
        let arity = frame.call_arity(site);
        if let Some(target) = self
            .associated
            .lookup(frame.unit, frame.export.as_ref(), name, arity)
        {
            if target.is_none() && !self.unreachable_member(name) {
                self.unresolved
                    .borrow_mut()
                    .insert((from, site.start, "unresolved_helper_target"));
            }
            return target;
        }
        self.resolve_named(from, name, root, site, arity)
    }

    /// Whether `Owner::member`, with `Owner` declared in `unit`, is known
    /// not to be a helper the rule must follow: an enum variant constructor,
    /// a method a standard derive provides on a type whose fields all have
    /// standard types, or another derived method when no function of that
    /// name can reach the contract API. Derived code only calls the same
    /// trait method on each field, so a manual `impl Default` that does reach
    /// the API keeps `default` relevant and the call unresolved.
    pub(super) fn is_not_helper(&self, unit: usize, owner: &str, member: &str) -> bool {
        if member.contains(':') {
            return false;
        }
        match self.associated.value_member(unit, owner, member) {
            Some(RustValueMember::Variant | RustValueMember::InertDerive) => true,
            Some(RustValueMember::Derive) => self
                .relevant_names
                .as_ref()
                .is_some_and(|names| !names.contains(member)),
            None => false,
        }
    }

    /// Whether no function named like the member of `Owner::member` can
    /// reach the rule's API, so an ambiguous local associated call, such as
    /// a trait method a non-standard derive provides (`Cli::parse()`), is
    /// not a helper the rule must follow.
    fn unreachable_member(&self, name: &str) -> bool {
        let Some((_, member)) = name.split_once("::") else {
            return false;
        };
        self.relevant_names
            .as_ref()
            .is_some_and(|names| !member.contains(':') && !names.contains(member))
    }

    fn unshadowed_root<'name>(
        &self,
        from: usize,
        name: &'name str,
        site: &CallSite,
    ) -> Option<&'name str> {
        let frame = &self.frames[from];
        let root = name.split(['.', ':']).next()?;
        let syntax = frame
            .plan
            .as_ref()
            .map(|plan| &plan.syntax)
            .or(frame.resolution_syntax.as_deref())?;
        if name.contains("::")
            && (syntax.shadows_type(root) || syntax.local_import_shadows(root, site.start))
        {
            self.unresolved
                .borrow_mut()
                .insert((from, site.start, "unresolved_helper_target"));
            return None;
        }
        if syntax.taken_name_at(root, site.start)
            || syntax.shadows_type(root)
            || (frame.plan.is_none() && syntax.shadows_api_at(root, site.start))
        {
            return None;
        }
        Some(root)
    }

    pub(super) fn entry_frames(&self) -> impl Iterator<Item = usize> + '_ {
        self.units
            .iter()
            .filter(|unit| unit.entry)
            .flat_map(|unit| unit.frames.iter().copied())
    }

    pub(super) fn roots(&self) -> Vec<usize> {
        let entries: Vec<_> = self.entry_frames().collect();
        let mut pending = entries.clone();
        let mut incoming = BTreeSet::new();
        let mut seen = BTreeSet::new();
        while let Some(from) = pending.pop() {
            if seen.insert(from) {
                let frame = &self.frames[from];
                if let Some(plan) = &frame.plan {
                    let targets = self.resolved_calls(from, frame.graph, plan);
                    let targets: BTreeSet<_> = targets
                        .into_iter()
                        .map(|(_, target)| target)
                        .filter(|target| *target != from)
                        .collect();
                    pending.extend(targets.iter().copied());
                    incoming.extend(targets);
                }
            }
        }
        entries
            .into_iter()
            .filter(|index| !incoming.contains(index))
            .collect()
    }

    pub(in crate::call_order) fn resolution_limitations(&self) -> Vec<super::KeyedLimitation> {
        if self.unresolved.borrow().is_empty()
            && self.frames.iter().all(|frame| {
                frame.unsupported_rust_line.is_none()
                    && frame.rust_pattern_projections.is_empty()
                    && frame.declined_cleanup.is_none()
                    && frame.declined_contract.is_none()
            })
        {
            return Vec::new();
        }
        let mut pending: Vec<_> = self.entry_frames().collect();
        let mut reachable = BTreeSet::new();
        while let Some(index) = pending.pop() {
            if !reachable.insert(index) {
                continue;
            }
            let frame = &self.frames[index];
            if let Some(plan) = &frame.plan {
                pending.extend(
                    self.resolved_calls(index, frame.graph, plan)
                        .into_iter()
                        .map(|(_, target)| target),
                );
            }
        }
        let mut limitations: Vec<_> = reachable
            .iter()
            .filter_map(|&frame| {
                self.frames[frame]
                    .unsupported_rust_line
                    .map(|line| super::KeyedLimitation {
                        reason: "unsupported_rust_control_flow",
                        path: self.path(self.frames[frame].unit),
                        line: Some(line),
                    })
            })
            .collect();
        limitations.extend(reachable.iter().filter_map(|&frame| {
            self.frames[frame]
                .declined_contract
                .map(|line| super::KeyedLimitation {
                    reason: "unmodeled_contract_handle",
                    path: self.path(self.frames[frame].unit),
                    line: Some(line),
                })
        }));
        let has_registration = reachable.iter().any(|&frame| {
            let frame = &self.frames[frame];
            frame.plan.as_ref().is_some_and(Plan::has_registration)
                || frame
                    .declined_cleanup
                    .is_some_and(|(_, registered)| registered)
        });
        if has_registration {
            limitations.extend(reachable.iter().filter_map(|&frame| {
                self.frames[frame]
                    .declined_cleanup
                    .map(|(line, _)| super::KeyedLimitation {
                        reason: "unmodeled_cleanup_call",
                        path: self.path(self.frames[frame].unit),
                        line: Some(line),
                    })
            }));
        }
        limitations.extend(reachable.iter().flat_map(|&frame| {
            self.frames[frame]
                .rust_pattern_projections
                .iter()
                .map(move |site| super::KeyedLimitation {
                    reason: site.reason,
                    path: self.path(self.frames[frame].unit),
                    line: Some(site.line),
                })
        }));
        limitations.extend(self.unresolved.borrow().iter().filter_map(
            |&(frame, start, reason)| {
                if !reachable.contains(&frame) {
                    return None;
                }
                let unit = &self.units[self.frames[frame].unit];
                let line = unit
                    .source
                    .get(..start)
                    .map(|before| before.iter().filter(|byte| **byte == b'\n').count() as u32 + 1);
                Some(super::KeyedLimitation {
                    reason,
                    path: self.path(self.frames[frame].unit),
                    line,
                })
            },
        ));
        limitations
    }

    /// Return reachable modeled calls with their source positions and unique
    /// target frames. The frame identifies the source file for each position.
    pub(in crate::call_order) fn resolved_calls(
        &self,
        from: usize,
        cfg: &Cfg<Stmt>,
        plan: &Plan<'_, '_>,
    ) -> BTreeSet<((usize, usize), usize)> {
        let mut resolved = BTreeSet::new();
        let nodes = reachable_nodes(cfg);
        for call in nodes.iter().filter_map(|node| node.throwing_call.as_ref()) {
            if let Some(site) = &call.site {
                self.record_target(from, &call.name, site, plan, &mut resolved);
            }
        }
        for stmt in nodes.iter().flat_map(|node| &node.stmts) {
            let (name, site) = match stmt {
                Stmt::Call {
                    target: CallTarget::Named(name),
                    site: Some(site),
                    ..
                }
                | Stmt::DeferredCall {
                    target: name,
                    site: Some(site),
                } => (name, site),
                Stmt::DeferredBlock(body) => {
                    resolved.extend(self.resolved_calls(from, body, plan));
                    continue;
                }
                _ => continue,
            };
            self.record_target(from, name, site, plan, &mut resolved);
        }
        resolved
    }

    fn record_target(
        &self,
        from: usize,
        name: &str,
        site: &CallSite,
        plan: &Plan<'_, '_>,
        resolved: &mut BTreeSet<((usize, usize), usize)>,
    ) {
        // A verified result source is modeled at its call site, not as an
        // unresolved helper body. Its exception paths remain in the CFG.
        if plan.extra_sources.contains(&site.start)
            || plan.extra_spans.contains(&(site.start, site.end))
        {
            return;
        }
        if plan.may_throw(name, site.start, &Values::new()) {
            if let Some(callee) = self.target(from, name, site) {
                resolved.insert(((site.start, site.end), callee));
            }
        }
    }
}

impl Frame<'_, '_, '_> {
    fn matches_export(&self, binding: &KeyedImport, name: &str, arity: usize) -> bool {
        self.params.len() == arity
            && self.export.as_ref().is_some_and(|export| {
                (export.name == name || (name == "default" && export.default))
                    && export.owner == binding.owner
                    && (!binding.exported || export.visible)
            })
    }

    pub(super) fn bind(&self, arguments: Vec<Option<IdentityOperand>>) -> Values {
        self.params.iter().cloned().zip(arguments).collect()
    }
}

impl KeyedImport {
    fn target<'a>(&'a self, called: &'a str) -> Option<&'a str> {
        match &self.name {
            Some(name) => (self.local == called).then_some(name),
            None => {
                let member = called.strip_prefix(&self.local)?;
                (!member.is_empty() && !member.contains(['.', ':'])).then_some(member)
            }
        }
    }
}

fn reachable_nodes(cfg: &Cfg<Stmt>) -> Vec<&crate::cfg::CfgNode<Stmt>> {
    let edges = super::outgoing_edges(cfg);
    let mut seen = BTreeSet::new();
    let mut work = vec![cfg.entry];
    while let Some(id) = work.pop() {
        if seen.insert(id) {
            work.extend(edges[id].iter().map(|(to, _)| *to));
        }
    }
    seen.into_iter().map(|id| &cfg.nodes[id]).collect()
}
