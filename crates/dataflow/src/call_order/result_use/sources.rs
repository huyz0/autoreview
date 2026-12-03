use super::super::keyed::KeyedLimitation;
use super::{CallOrderSpec, KeyedUnit, Program};
use std::collections::{BTreeMap, BTreeSet};

/// Candidate call sites and limitations discovered while inspecting them.
pub struct FactorySourceDiscovery {
    pub candidates: BTreeMap<usize, BTreeSet<usize>>,
    pub spans: BTreeMap<usize, BTreeSet<(usize, usize)>>,
    pub limitations: Vec<KeyedLimitation>,
}

/// Discover direct imported calls with factory-return annotation evidence.
/// This returns syntactic candidates only: callers must independently prove
/// that `Promise` denotes the intended project type before treating them as
/// result-use sources. Nested scopes are scanned from their outermost frame so
/// any local shadowing in that frame conservatively excludes the name.
pub fn discover_factory_sources(
    spec: &CallOrderSpec,
    modules: &[crate::promise_types::TypeModule<'_>],
    units: &[KeyedUnit<'_, '_, '_>],
) -> FactorySourceDiscovery {
    if modules.len() != units.len()
        || modules
            .iter()
            .zip(units)
            .any(|(module, unit)| module.path != unit.path || module.source != unit.source)
    {
        return FactorySourceDiscovery {
            spans: BTreeMap::new(),
            candidates: BTreeMap::new(),
            limitations: vec![KeyedLimitation {
                reason: "factory_module_graph_incomplete",
                path: None,
                line: None,
            }],
        };
    }
    let program = Program::new(spec, units);
    let functions: Vec<_> = units
        .iter()
        .flat_map(|unit| unit.functions.iter())
        .collect();
    let reachable = reachable_frames(&program, units, &functions);
    let mut scan = CandidateScan {
        modules,
        units,
        cache: BTreeMap::new(),
        unsupported_factories: BTreeMap::new(),
        unsupported: BTreeSet::new(),
        discovery: FactorySourceDiscovery {
            spans: BTreeMap::new(),
            candidates: BTreeMap::new(),
            limitations: inventory_limitations(modules),
        },
    };
    for (index, (function, frame)) in functions.iter().zip(&program.frames).enumerate() {
        if !reachable.contains(&index) {
            continue;
        }
        if let Some(plan) = &frame.plan {
            scan.frame(frame.unit, function.node, plan);
        } else {
            scan.unmodeled(frame.unit, function.node);
        }
    }
    scan.discovery
}

struct CandidateScan<'a, 'm, 's, 't, 'g> {
    modules: &'a [crate::promise_types::TypeModule<'m>],
    units: &'a [KeyedUnit<'s, 't, 'g>],
    cache: BTreeMap<(usize, String, usize), bool>,
    unsupported_factories: BTreeMap<(usize, String), bool>,
    unsupported: BTreeSet<(usize, usize)>,
    discovery: FactorySourceDiscovery,
}

impl CandidateScan<'_, '_, '_, '_, '_> {
    fn record_unsupported(
        &mut self,
        unit_index: usize,
        node: tree_sitter::Node<'_>,
        function: tree_sitter::Node<'_>,
        plan: Option<&super::Plan<'_, '_>>,
    ) {
        let unit = &self.units[unit_index];
        let Some(name) = unsupported_call(node, unit.source) else {
            return;
        };
        if !unit.imports.iter().any(|binding| {
            binding.local == name
                && binding.name.is_some()
                && binding.owner.is_none()
                && binding.exported
        }) || plan.is_some_and(|plan| plan.syntax.shadows_api(name))
            || enclosing_scope_shadows(function, unit.source, name)
        {
            return;
        }
        let factory = *self
            .unsupported_factories
            .entry((unit_index, name.to_owned()))
            .or_insert_with(|| {
                crate::promise_types::imported_factory_evidence_any_arity(
                    self.modules,
                    self.units,
                    unit_index,
                    name,
                )
                .is_some()
            });
        if !factory || !self.unsupported.insert((unit_index, node.start_byte())) {
            return;
        }
        self.discovery.limitations.push(KeyedLimitation {
            reason: "factory_call_unmodeled",
            path: Some(unit.path.to_owned()),
            line: Some(node.start_position().row as u32 + 1),
        });
    }

    fn unmodeled(&mut self, unit_index: usize, function: tree_sitter::Node<'_>) {
        let unit = &self.units[unit_index];
        let mut pending = vec![function];
        while let Some(node) = pending.pop() {
            if node != function
                && matches!(
                    node.kind(),
                    "function_declaration"
                        | "function_expression"
                        | "arrow_function"
                        | "method_definition"
                )
            {
                continue;
            }
            self.record_unsupported(unit_index, node, function, None);
            let candidate = direct_call(node, unit.source)
                .filter(|(name, _)| unit.imports.iter().any(|binding| binding.local == *name));
            if candidate.is_some_and(|(name, arity)| {
                crate::promise_types::imported_factory_evidence(
                    self.modules,
                    self.units,
                    unit_index,
                    name,
                    arity,
                )
                .is_some()
            }) {
                self.discovery.limitations.push(KeyedLimitation {
                    reason: "factory_flow_unmodeled",
                    path: Some(unit.path.to_owned()),
                    line: Some(function.start_position().row as u32 + 1),
                });
                return;
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
    }

    fn frame(
        &mut self,
        unit_index: usize,
        function: tree_sitter::Node<'_>,
        plan: &super::Plan<'_, '_>,
    ) {
        let unit = &self.units[unit_index];
        let mut pending = vec![function];
        while let Some(node) = pending.pop() {
            self.record_unsupported(unit_index, node, function, Some(plan));
            let candidate = direct_call(node, unit.source).filter(|(name, _)| {
                !plan.syntax.shadows_api(name)
                    && !enclosing_scope_shadows(function, unit.source, name)
                    && unit.imports.iter().any(|binding| {
                        binding.local == *name
                            && binding.name.is_some()
                            && binding.owner.is_none()
                            && binding.exported
                    })
            });
            if let Some((name, arity)) = candidate {
                let valid = *self
                    .cache
                    .entry((unit_index, name.to_owned(), arity))
                    .or_insert_with(|| {
                        crate::promise_types::imported_factory_evidence(
                            self.modules,
                            self.units,
                            unit_index,
                            name,
                            arity,
                        )
                        .is_some()
                    });
                if valid
                    && self
                        .discovery
                        .candidates
                        .entry(unit_index)
                        .or_default()
                        .insert(node.start_byte())
                {
                    self.discovery.limitations.push(KeyedLimitation {
                        reason: "promise_type_unresolved",
                        path: Some(unit.path.to_owned()),
                        line: Some(node.start_position().row as u32 + 1),
                    });
                }
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
    }
}

pub(super) fn reachable_frames(
    program: &Program<'_, '_, '_>,
    units: &[KeyedUnit<'_, '_, '_>],
    functions: &[&super::super::KeyedFunction<'_, '_>],
) -> BTreeSet<usize> {
    let mut pending: Vec<_> = program
        .frames
        .iter()
        .enumerate()
        .filter_map(|(index, frame)| units[frame.unit].entry.then_some(index))
        .collect();
    let mut reachable = BTreeSet::new();
    while let Some(index) = pending.pop() {
        if !reachable.insert(index) {
            continue;
        }
        let frame = &program.frames[index];
        let parent = functions[index].node;
        pending.extend(
            functions
                .iter()
                .enumerate()
                .filter_map(|(other, function)| {
                    (other != index
                        && program.frames[other].unit == frame.unit
                        && function.node.start_byte() >= parent.start_byte()
                        && function.node.end_byte() <= parent.end_byte())
                    .then_some(other)
                }),
        );
        if let Some(plan) = &frame.plan {
            pending.extend(
                program
                    .resolved_calls(index, frame.graph, plan)
                    .into_iter()
                    .map(|(_, target)| target),
            );
        }
    }
    reachable
}

fn inventory_limitations(modules: &[crate::promise_types::TypeModule<'_>]) -> Vec<KeyedLimitation> {
    let mut limitations = Vec::new();
    for (index, module) in modules.iter().enumerate() {
        if crate::promise_types::module_bindings(module, index).is_none() {
            limitations.push(KeyedLimitation {
                reason: "factory_binding_inventory_incomplete",
                path: Some(module.path.to_owned()),
                line: None,
            });
        }
    }
    limitations
}

fn enclosing_scope_shadows(function: tree_sitter::Node<'_>, source: &[u8], name: &str) -> bool {
    std::iter::successors(function.parent(), |node| node.parent())
        .filter(|node| {
            matches!(
                node.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
            )
        })
        .any(|node| super::super::identity::Syntax::may_shadow(node, source, name))
}

fn direct_call<'a>(node: tree_sitter::Node<'_>, source: &'a [u8]) -> Option<(&'a str, usize)> {
    if node.kind() != "call_expression"
        || node
            .children(&mut node.walk())
            .any(|child| matches!(child.kind(), "optional_chain" | "?."))
    {
        return None;
    }
    let name = node
        .child_by_field_name("function")
        .filter(|node| node.kind() == "identifier")?
        .utf8_text(source)
        .ok()?;
    let arguments = node.child_by_field_name("arguments")?;
    let args: Vec<_> = arguments
        .named_children(&mut arguments.walk())
        .filter(|arg| arg.kind() != "comment")
        .collect();
    if args
        .iter()
        .any(|arg| matches!(arg.kind(), "spread_element" | "spread_expression"))
    {
        return None;
    }
    Some((name, args.len()))
}

fn unsupported_call<'a>(node: tree_sitter::Node<'_>, source: &'a [u8]) -> Option<&'a str> {
    if node.kind() != "call_expression" {
        return None;
    }
    let name = node
        .child_by_field_name("function")
        .filter(|node| node.kind() == "identifier")?
        .utf8_text(source)
        .ok()?;
    let optional = node
        .children(&mut node.walk())
        .any(|child| matches!(child.kind(), "optional_chain" | "?."));
    let arguments = node.child_by_field_name("arguments")?;
    let spread = arguments
        .named_children(&mut arguments.walk())
        .any(|arg| matches!(arg.kind(), "spread_element" | "spread_expression"));
    (optional || spread).then_some(name)
}
