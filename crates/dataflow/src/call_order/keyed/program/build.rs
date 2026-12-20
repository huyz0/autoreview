use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use crate::call_order::contract::ContractLanguage;
use crate::call_order::CallOrderSpec;

use super::kotlin::{direct_kotlin_scope, kotlin_parameter_list, kotlin_parameters};
use super::signature::{candidate, export, parameters};
use super::{Associated, Frame, FrameSpan, KeyedFunction, KeyedUnit, Plan, Program, Scope, Unit};

impl<'spec, 'src, 'graph> Program<'spec, 'src, 'graph> {
    pub(in crate::call_order) fn new(
        spec: &'spec CallOrderSpec,
        inputs: &[KeyedUnit<'src, '_, 'graph>],
    ) -> Self {
        Self::build(Some(spec), inputs)
    }

    pub(in crate::call_order::keyed) fn for_resolution(
        inputs: &[KeyedUnit<'src, '_, 'graph>],
    ) -> Self {
        Self::build(None, inputs)
    }

    fn build(spec: Option<&'spec CallOrderSpec>, inputs: &[KeyedUnit<'src, '_, 'graph>]) -> Self {
        let mut program = Self {
            frames: Vec::new(),
            targets: BTreeMap::new(),
            kotlin_names: BTreeMap::new(),
            has_kotlin_defaults: false,
            associated: Associated::default(),
            paths: BTreeMap::new(),
            unresolved: RefCell::new(BTreeSet::new()),
            relevant_names: None,
            spans: Vec::new(),
            units: Vec::new(),
        };
        for (unit, input) in inputs.iter().enumerate() {
            program.associated.index_types(unit, input);
            program.paths.insert(input.path, unit);
            program.units.push(Unit {
                path: input.path,
                source: input.source,
                imports: input.imports,
                exports: input.exports,
                entry: input.entry,
                frames: Vec::new(),
            });
            for function in input.functions {
                program.add_frame(spec, unit, input.source, function);
                program.spans.push(FrameSpan {
                    body: (function.node.start_byte(), function.node.end_byte()),
                    name: function
                        .node
                        .child_by_field_name("name")
                        .map(|name| (name.start_byte(), name.end_byte())),
                });
            }
        }
        if let Some(methods) = spec.and_then(rust_contract_methods) {
            program.drop_rust_gaps_without_api(methods);
        }
        program
    }

    /// Rust lowering gaps are coverage limits only where the rule could
    /// apply. A function that never names one of the contract's methods,
    /// directly or through a helper that does, cannot hold a result the
    /// rule tracks, so a pattern the lowering cannot follow there does not
    /// make the rule's answer incomplete. Without this, every `if let` or
    /// `let ... else` in a changed Rust file was reported as a gap for every
    /// Rust contract rule, and complete-coverage gates failed on ordinary
    /// code. The check is textual and errs toward keeping a gap: any
    /// identifier equal to a method name, or to the name of a function that
    /// mentions one, counts. A call to a helper that cannot be resolved is
    /// still reported as its own gap, so a wrapper outside the analysed
    /// sources is not silently missed.
    fn drop_rust_gaps_without_api(&mut self, methods: &[String]) {
        let text = |frame: &Frame<'_, '_, '_>, (start, end): (usize, usize)| {
            self.units[frame.unit]
                .source
                .get(start..end)
                .unwrap_or_default()
        };
        let mut names: BTreeSet<&str> = methods.iter().map(String::as_str).collect();
        let mut relevant = vec![false; self.frames.len()];
        loop {
            let mut grew = false;
            for (index, frame) in self.frames.iter().enumerate() {
                if relevant[index] || !mentions_any(text(frame, self.spans[index].body), &names) {
                    continue;
                }
                relevant[index] = true;
                grew = true;
                if let Some(export) = &frame.export {
                    names.insert(export.name.as_str());
                }
            }
            if !grew {
                break;
            }
        }
        // Trait impl methods have no export, but derived code can still
        // reach them by name (`Type::default()` through a field's manual
        // `impl Default`), so their names count for derived calls.
        let mut names: BTreeSet<String> = names.into_iter().map(str::to_owned).collect();
        for (index, frame) in self.frames.iter().enumerate() {
            if !relevant[index] {
                continue;
            }
            if let Some(name) = self.spans[index]
                .name
                .and_then(|span| std::str::from_utf8(text(frame, span)).ok())
            {
                names.insert(name.to_owned());
            }
        }
        // A match whose names can only be bound from a value built without
        // the API cannot project a tracked result either.
        let name_set: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        let units = &self.units;
        for (frame, relevant) in self.frames.iter_mut().zip(relevant) {
            if !relevant {
                frame.unsupported_rust_line = None;
                frame.rust_pattern_projections.clear();
                continue;
            }
            let source = units[frame.unit].source;
            frame.rust_pattern_projections.retain(|site| {
                site.inputs.as_ref().is_none_or(|spans| {
                    spans.iter().any(|&(start, end)| {
                        mentions_any(source.get(start..end).unwrap_or_default(), &name_set)
                    })
                })
            });
        }
        self.relevant_names = Some(names);
    }

    fn add_frame(
        &mut self,
        spec: Option<&'spec CallOrderSpec>,
        unit: usize,
        source: &'src [u8],
        function: &KeyedFunction<'_, 'graph>,
    ) {
        let node = function.node;
        let scope = scope(node, unit);
        let kotlin_list = spec
            .is_none()
            .then(|| kotlin_parameter_list(node))
            .flatten();
        if let Some(list) = kotlin_list {
            self.index_kotlin_name(node, list, source, scope);
        }
        let (params, kotlin_defaults) = match kotlin_list {
            Some(list) => kotlin_parameters(list, source)
                .map_or((None, Vec::new()), |(params, defaults)| {
                    (Some(params), defaults)
                }),
            None => (parameters(node, source), Vec::new()),
        };
        let export = params.as_ref().and_then(|params| {
            let name = candidate(node, source)?;
            self.targets
                .entry((scope, name.clone(), params.len()))
                .and_modify(|target| *target = None)
                .or_insert(Some(self.frames.len()));
            self.associated
                .register(unit, (node, source), &name, params.len(), self.frames.len());
            Some(export(node, source, name))
        });
        self.units[unit].frames.push(self.frames.len());
        let plan = spec.and_then(|spec| Plan::new(spec, function.graph, node, source, unit));
        let declined = spec.filter(|_| plan.is_none());
        let declined_cleanup = declined
            .and_then(|spec| Plan::declined_cleanup(spec, function.graph, node, source, unit));
        let declined_contract = declined
            .and_then(|spec| Plan::declined_contract(spec, function.graph, node, source, unit));
        let resolution_syntax = spec
            .is_none()
            .then(|| Plan::resolution_syntax(function.graph, node, source, unit))
            .flatten()
            .map(Box::new);
        let rust_support = (node.kind() == "function_item")
            .then(|| crate::lower::rust::supports_function_with_source(node, source));
        let rust_pattern_projections = if rust_support == Some(true) {
            crate::lower::rust::pattern_projection_sites(node, source, |aggregate| {
                spec.is_some_and(CallOrderSpec::tracks_result_use)
                    && !plan.as_ref().is_some_and(|plan| {
                        plan.rust_elements.tracks_aggregate(aggregate.start_byte())
                    })
            })
        } else {
            Vec::new()
        };
        self.frames.push(Frame {
            graph: function.graph,
            plan,
            resolution_syntax,
            declined_cleanup,
            declined_contract,
            unit,
            scope,
            direct_kotlin_calls: kotlin_list.is_some() && direct_kotlin_scope(node),
            kotlin_defaults,
            unsupported_rust_line: (rust_support == Some(false))
                .then_some(node.start_position().row as u32 + 1),
            rust_pattern_projections,
            params: params.unwrap_or_default(),
            export,
        });
    }
}

/// The methods of a named-API Rust contract, if `spec` has one.
fn rust_contract_methods(spec: &CallOrderSpec) -> Option<&[String]> {
    let contract = spec.contract.as_ref()?;
    let named = contract.language == ContractLanguage::Rust
        && !contract.methods.is_empty()
        && !(contract.typed_promise || contract.typed_promise_factory || contract.typed_go_error);
    named.then_some(contract.methods.as_slice())
}

/// Whether `text` contains any of `names` as a whole identifier.
fn mentions_any(text: &[u8], names: &BTreeSet<&str>) -> bool {
    let is_ident = |byte: u8| byte == b'_' || byte.is_ascii_alphanumeric();
    let mut start = None;
    for (index, &byte) in text.iter().chain(std::iter::once(&b' ')).enumerate() {
        match (is_ident(byte), start) {
            (true, None) => start = Some(index),
            (false, Some(begin)) => {
                if std::str::from_utf8(&text[begin..index]).is_ok_and(|word| names.contains(word)) {
                    return true;
                }
                start = None;
            }
            _ => {}
        }
    }
    false
}

fn scope(node: Node<'_>, unit: usize) -> Scope {
    std::iter::successors(node.parent(), |parent| parent.parent())
        .find(|parent| {
            matches!(
                parent.kind(),
                "class_body" | "interface_body" | "enum_body" | "impl_item"
            )
        })
        .map_or(Scope::File(unit), |parent| {
            Scope::Class(unit, parent.start_byte())
        })
}
