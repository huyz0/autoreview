use tree_sitter::Node;

use super::site::children;
use crate::cfg::{CallTarget, Cfg, EdgeKind, NodeId, RhsShape, Stmt, VarId};

pub const TEMPORARY_PREFIX: &str = "#php:";
pub const HTTP_INPUT: &str = "php.http-input";
pub const OUTPUT: &str = "php.output";
pub const TRIM: &str = "php.string.trim";

const INPUTS: [&str; 3] = ["$_GET", "$_POST", "$_REQUEST"];

pub fn is_request_input(name: &str) -> bool {
    INPUTS.contains(&name)
}

pub fn has_request_input(source: &str) -> bool {
    INPUTS.iter().any(|name| source.contains(name))
}

pub fn lower(
    source: &[u8],
    body: Node<'_>,
    resolve: impl Fn(&str) -> Option<&'static str>,
) -> (Cfg<Stmt>, Vec<u32>) {
    let mut cfg = Cfg::new_empty();
    cfg.entry = cfg.push_node(line(body));
    cfg.exit = cfg.push_node(body.end_position().row as u32 + 1);
    let entry = cfg.entry;
    for name in INPUTS {
        cfg.emit(
            entry,
            Stmt::Assign {
                lhs: name.into(),
                rhs: RhsShape::Read {
                    name: HTTP_INPUT.into(),
                    receiver: None,
                },
            },
            line(body),
        );
    }
    let mut lower = Lower {
        cfg,
        source,
        resolve,
        unsupported: Vec::new(),
    };
    if let Some(end) = lower.block(body, entry, 0) {
        lower.edge(end, lower.cfg.exit, EdgeKind::Fallthrough);
    }
    (lower.cfg, lower.unsupported)
}

struct Lower<'source, F> {
    cfg: Cfg<Stmt>,
    source: &'source [u8],
    resolve: F,
    unsupported: Vec<u32>,
}

impl<F: Fn(&str) -> Option<&'static str>> Lower<'_, F> {
    fn edge(&mut self, from: NodeId, to: NodeId, kind: EdgeKind) {
        self.cfg.edges.push((from, to, kind));
    }

    fn block(&mut self, node: Node<'_>, mut current: NodeId, depth: usize) -> Option<NodeId> {
        for statement in children(node) {
            current = self.statement(statement, current, depth + 1)?;
        }
        Some(current)
    }

    fn statement(&mut self, node: Node<'_>, at: NodeId, depth: usize) -> Option<NodeId> {
        let result = match node.kind() {
            _ if depth > 64 => Err(node),
            "program" | "compound_statement" | "colon_block" => return self.block(node, at, depth),
            "namespace_definition" => {
                return node
                    .child_by_field_name("body")
                    .map_or(Some(at), |body| self.block(body, at, depth));
            }
            "function_definition"
            | "method_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration"
            | "namespace_use_declaration"
            | "empty_statement"
            | "php_tag"
            | "text"
            | "text_interpolation" => return Some(at),
            "if_statement" => return self.branch(node, at, depth),
            "return_statement" => {
                if let Some(value) = children(node).next() {
                    if let Err(problem) = self.value(value, at, depth + 1) {
                        self.unsupported.push(line(problem));
                    }
                }
                self.edge(at, self.cfg.exit, EdgeKind::Fallthrough);
                return None;
            }
            "expression_statement" => children(node)
                .next()
                .ok_or(node)
                .and_then(|expression| self.value(expression, at, depth + 1)),
            "echo_statement" => self.output(node, at, depth),
            "unset_statement" => {
                for argument in children(node) {
                    if argument.kind() != "variable_name" {
                        self.unsupported.push(line(argument));
                        return None;
                    }
                    self.assign(self.text(argument).into(), RhsShape::Unknown, argument, at);
                }
                return Some(at);
            }
            _ => Err(node),
        };
        match result {
            Ok(_) => Some(at),
            Err(problem) => {
                self.unsupported.push(line(problem));
                None
            }
        }
    }

    fn branch(&mut self, node: Node<'_>, at: NodeId, depth: usize) -> Option<NodeId> {
        let condition = node.child_by_field_name("condition")?;
        if let Err(problem) = self.value(condition, at, depth + 1) {
            self.unsupported.push(line(problem));
            return None;
        }
        let body = node.child_by_field_name("body")?;
        let mut cursor = node.walk();
        let mut alternatives = node.children_by_field_name("alternative", &mut cursor);
        let alternative = alternatives.next();
        if alternative.is_some_and(|arm| arm.kind() != "else_clause")
            || alternatives.next().is_some()
        {
            self.unsupported.push(line(node));
            return None;
        }
        let alternate = alternative.and_then(|arm| arm.child_by_field_name("body"));
        let truth = match children(condition).next().map(|inner| self.text(inner)) {
            Some(value) if value.eq_ignore_ascii_case("true") => Some(true),
            Some(value) if value.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        };
        let join = self.cfg.push_node(line(node));
        let mut reaches_join = false;
        for (taken, arm) in [(true, Some(body)), (false, alternate)] {
            if truth.is_some_and(|value| value != taken) {
                continue;
            }
            let start = self.cfg.push_node(arm.map_or(line(node), line));
            self.edge(
                at,
                start,
                if taken {
                    EdgeKind::True
                } else {
                    EdgeKind::False
                },
            );
            let end = arm.map_or(Some(start), |arm| self.statement(arm, start, depth + 1));
            if let Some(end) = end {
                self.edge(end, join, EdgeKind::Fallthrough);
                reaches_join = true;
            }
        }
        reaches_join.then_some(join)
    }

    fn value<'tree>(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
        depth: usize,
    ) -> Result<VarId, Node<'tree>> {
        if depth > 64 {
            return Err(node);
        }
        let next = depth + 1;
        let rhs = match node.kind() {
            "variable_name" => RhsShape::Var(self.text(node).into()),
            "assignment_expression" => {
                let lhs = field(node, "left")?;
                if lhs.kind() != "variable_name" {
                    return Err(node);
                }
                let rhs = self.value(field(node, "right")?, at, next)?;
                let name = self.text(lhs).to_owned();
                self.assign(name.clone(), RhsShape::Var(rhs), lhs, at);
                return Ok(name);
            }
            "parenthesized_expression" => {
                return self.value(children(node).next().ok_or(node)?, at, next);
            }
            "subscript_expression" => {
                let mut operands = children(node);
                let receiver = self.value(operands.next().ok_or(node)?, at, next)?;
                if let Some(key) = operands.next() {
                    self.value(key, at, next)?;
                }
                RhsShape::Var(receiver)
            }
            "binary_expression" => {
                let operator = field(node, "operator")?.kind();
                if matches!(operator, "&&" | "||" | "and" | "or" | "??") {
                    return Err(node);
                }
                let left = self.value(field(node, "left")?, at, next)?;
                let right = self.value(field(node, "right")?, at, next)?;
                if operator == "." {
                    RhsShape::Concat {
                        parts: vec![left, right],
                    }
                } else {
                    RhsShape::Unknown
                }
            }
            "encapsed_string" | "sequence_expression" => {
                let parts = children(node)
                    .map(|part| self.value(part, at, next))
                    .collect::<Result<Vec<_>, _>>()?;
                RhsShape::Concat { parts }
            }
            "function_call_expression" => return self.call(node, at, depth),
            "print_intrinsic" => return self.output(node, at, depth),
            "string" | "string_content" | "escape_sequence" | "integer" | "float" | "boolean"
            | "null" | "name" => RhsShape::Unknown,
            _ => return Err(node),
        };
        Ok(self.temporary(node, at, rhs))
    }

    fn call<'tree>(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
        depth: usize,
    ) -> Result<VarId, Node<'tree>> {
        let name = field(node, "function")?;
        let target = (self.resolve)(self.text(name)).ok_or(node)?;
        let args = children(field(node, "arguments")?)
            .map(|argument| {
                if argument.kind() != "argument"
                    || argument.child_by_field_name("name").is_some()
                    || argument.child_by_field_name("reference_modifier").is_some()
                {
                    return Err(argument);
                }
                self.value(children(argument).next().ok_or(argument)?, at, depth + 1)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if target == TRIM {
            let ([value] | [value, _]) = args.as_slice() else {
                return Err(node);
            };
            return Ok(self.temporary(node, at, RhsShape::Var(value.clone())));
        }
        let value = temporary_name(node);
        self.cfg.emit(
            at,
            Stmt::Call {
                target: CallTarget::Named(target.into()),
                args,
                assigned_to: Some(value.clone()),
                site: None,
            },
            line(node),
        );
        Ok(value)
    }

    fn output<'tree>(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
        depth: usize,
    ) -> Result<VarId, Node<'tree>> {
        let arg = self.value(children(node).next().ok_or(node)?, at, depth + 1)?;
        self.cfg.emit(
            at,
            Stmt::Call {
                target: CallTarget::Named(OUTPUT.into()),
                args: vec![arg],
                assigned_to: None,
                site: None,
            },
            line(node),
        );
        Ok(self.temporary(node, at, RhsShape::Unknown))
    }

    fn text<'tree>(&self, node: Node<'tree>) -> &str {
        node.utf8_text(self.source).unwrap_or_default()
    }

    fn temporary(&mut self, node: Node<'_>, at: NodeId, rhs: RhsShape) -> VarId {
        let name = temporary_name(node);
        self.assign(name.clone(), rhs, node, at);
        name
    }

    fn assign(&mut self, lhs: VarId, rhs: RhsShape, node: Node<'_>, at: NodeId) {
        self.cfg.emit(at, Stmt::Assign { lhs, rhs }, line(node));
    }
}

fn field<'tree>(node: Node<'tree>, name: &str) -> Result<Node<'tree>, Node<'tree>> {
    node.child_by_field_name(name).ok_or(node)
}

fn temporary_name(node: Node<'_>) -> VarId {
    format!(
        "{TEMPORARY_PREFIX}{}:{}",
        node.start_byte(),
        node.end_byte()
    )
}

fn line(node: Node<'_>) -> u32 {
    node.start_position().row as u32 + 1
}
