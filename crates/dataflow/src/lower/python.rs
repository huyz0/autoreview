use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::cfg::{CallTarget, Cfg, EdgeKind, NodeId, RhsShape, Stmt, VarId};

use super::site::{self, children};

#[derive(Debug)]
pub struct Unsupported {
    pub line: u32,
    pub syntax: String,
}

pub struct LoweredFunction {
    pub cfg: Cfg<Stmt>,
    pub unsupported: Option<Unsupported>,
}

#[derive(Default)]
pub struct CallModel {
    pub bound_arguments: Vec<usize>,
    pub result_from_receiver_and_unbound: bool,
    pub literal_first_sequence_arguments: Vec<usize>,
}

pub struct StatementEffect<'tree> {
    pub statement: Node<'tree>,
    pub operand: Node<'tree>,
    pub sink: Option<&'static str>,
}

pub enum ExpressionSource {
    Read(&'static str),
    Parameter(String),
}

type Result<T> = std::result::Result<T, Unsupported>;

pub fn lower_function<'tree>(
    source: &[u8],
    body: Node<'tree>,
    resolve: impl Fn(Node<'tree>) -> Option<String>,
    model: impl Fn(Node<'tree>, &str) -> CallModel,
    effects: &[StatementEffect<'tree>],
    expression_source: impl Fn(Node<'tree>) -> Option<ExpressionSource>,
) -> LoweredFunction {
    let mut cfg = Cfg::new_empty();
    cfg.entry = cfg.push_node(line(body));
    cfg.exit = cfg.push_node(body.end_position().row as u32 + 1);
    let entry = cfg.entry;
    let mut lower = Lower {
        cfg,
        source,
        resolve,
        model,
        expression_source,
        exception_target: None,
        captured: effects
            .iter()
            .filter(|effect| effect.sink.is_some())
            .map(|effect| effect.operand.id())
            .collect(),
        effects: effects
            .iter()
            .fold(HashMap::<_, Vec<_>>::new(), |mut map, effect| {
                map.entry(effect.statement.id()).or_default().push(effect);
                map
            }),
    };
    let result = lower.block(body, entry, None);
    if let Ok(Some(end)) = result {
        lower.edge(end, lower.cfg.exit, EdgeKind::Fallthrough);
    }
    LoweredFunction {
        cfg: lower.cfg,
        unsupported: result.err(),
    }
}

#[derive(Clone, Copy)]
struct Loop {
    header: NodeId,
    after: NodeId,
}

struct Lower<'a, 'tree, F, M, E> {
    cfg: Cfg<Stmt>,
    source: &'a [u8],
    resolve: F,
    model: M,
    expression_source: E,
    exception_target: Option<NodeId>,
    captured: HashSet<usize>,
    effects: HashMap<usize, Vec<&'a StatementEffect<'tree>>>,
}

impl<'tree, F, M, E> Lower<'_, 'tree, F, M, E>
where
    F: Fn(Node<'tree>) -> Option<String>,
    M: Fn(Node<'tree>, &str) -> CallModel,
    E: Fn(Node<'tree>) -> Option<ExpressionSource>,
{
    fn block(
        &mut self,
        block: Node<'tree>,
        mut at: NodeId,
        inside: Option<Loop>,
    ) -> Result<Option<NodeId>> {
        for statement in children(block) {
            if let Some(handler) = self.exception_target.filter(|_| may_raise(statement)) {
                // An exception may observe the incoming state, before the statement writes.
                self.edge(at, handler, EdgeKind::Exceptional);
                let next = self.cfg.push_node(line(statement));
                self.edge(at, next, EdgeKind::Fallthrough);
                at = next;
            }
            let Some(next) = self.statement(statement, at, inside)? else {
                return Ok(None);
            };
            at = next;
        }
        Ok(Some(at))
    }

    fn statement(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
        inside: Option<Loop>,
    ) -> Result<Option<NodeId>> {
        match node.kind() {
            "expression_statement" => {
                let value = children(node).next().ok_or_else(|| unsupported(node))?;
                if value.kind() == "assignment" && self.effects.contains_key(&node.id()) {
                    // The framework models this property write as an external effect.
                    self.value(child(value, "right")?, at)?;
                    self.emit_effects(node, at);
                } else if value.kind() == "assignment" || value.kind() == "augmented_assignment" {
                    self.assignment(value, at)?;
                } else {
                    self.value(value, at)?;
                }
            }
            "return_statement" => {
                let value = match children(node).next() {
                    Some(value) => self.value(value, at)?,
                    None => None,
                };
                self.emit_effects(node, at);
                self.push(at, node, Stmt::Return { value });
                self.edge(at, self.cfg.exit, EdgeKind::Fallthrough);
                return Ok(None);
            }
            "raise_statement" => {
                for value in children(node) {
                    self.value(value, at)?;
                }
                self.edge(at, self.cfg.exit, EdgeKind::Fallthrough);
                return Ok(None);
            }
            "if_statement" => return self.branches(node, at, inside),
            "for_statement" | "while_statement" => return self.loop_body(node, at, inside),
            "try_statement" => return self.try_body(node, at, inside),
            "with_statement" => return self.with_body(node, at, inside),
            "break_statement" | "continue_statement" => {
                let inside = inside.ok_or_else(|| unsupported(node))?;
                let target = if node.kind() == "break_statement" {
                    inside.after
                } else {
                    inside.header
                };
                self.edge(at, target, EdgeKind::Fallthrough);
                return Ok(None);
            }
            "import_statement" | "import_from_statement" | "pass_statement" => {}
            "function_definition" if inert_definition(node) => {
                self.assign(child(node, "name")?, None, at)?;
            }
            _ => return Err(unsupported(node)),
        }
        Ok(Some(at))
    }

    fn emit_effects(&mut self, node: Node<'tree>, at: NodeId) {
        let Some(effects) = self.effects.get(&node.id()) else {
            return;
        };
        for effect in effects {
            let Some(name) = effect.sink else { continue };
            let call_site = (node.kind() == "call")
                .then(|| site::capture(node, self.source))
                .flatten()
                .map(|mut site| {
                    // This synthetic call exposes one projected operand.
                    site.arguments = vec![None];
                    site.named_arguments = Box::default();
                    site.receiver = None;
                    site.local = false;
                    site
                });
            let block = &mut self.cfg.nodes[at];
            let start = block.stmts.len();
            block.stmts.push(Stmt::Call {
                target: CallTarget::Named(name.to_owned()),
                args: vec![captured_operand(effect.operand)],
                assigned_to: None,
                site: call_site,
            });
            let anchor = if node.kind() == "call" {
                node
            } else {
                effect.operand
            };
            block.record_statement_lines(start, line(anchor));
        }
    }

    fn with_body(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
        inside: Option<Loop>,
    ) -> Result<Option<NodeId>> {
        let asynchronous = node
            .children(&mut node.walk())
            .any(|part| part.kind() == "async");
        let clause = children(node)
            .find(|part| part.kind() == "with_clause")
            .ok_or_else(|| unsupported(node))?;
        for item in children(clause) {
            let expression = child(item, "value")?;
            let alias = expression.child_by_field_name("alias");
            let manager = if let Some(alias) = alias {
                children(expression)
                    .find(|part| *part != alias)
                    .ok_or_else(|| unsupported(expression))?
            } else {
                expression
            };
            let receiver = unparenthesized(manager)?;
            let target = receiver
                .child_by_field_name("function")
                .and_then(|callee| (self.resolve)(callee))
                .or_else(|| (self.resolve)(receiver));
            // These context managers yield the modeled binding and rethrow body exceptions.
            if !database_context(target.as_deref(), asynchronous) {
                return Err(unsupported(node));
            }
            let value = self.value(manager, at)?;
            if let Some(alias) = alias {
                let target = if alias.kind() == "identifier" {
                    alias
                } else {
                    children(alias).next().ok_or_else(|| unsupported(alias))?
                };
                self.assign(target, value, at)?;
            }
        }
        let end = self.block(child(node, "body")?, at, inside)?;
        if let (Some(end), Some(handler)) = (end, self.exception_target) {
            self.edge(end, handler, EdgeKind::Exceptional);
        }
        Ok(end)
    }

    fn try_body(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
        inside: Option<Loop>,
    ) -> Result<Option<NodeId>> {
        let handlers: Vec<_> = children(node)
            .filter(|part| part.kind() == "except_clause")
            .collect();
        let cleanup = children(node).find(|part| part.kind() == "finally_clause");
        if let Some(cleanup) = cleanup {
            if handlers.is_empty() {
                if let Some(body) = self.pool_release_cleanup(cleanup) {
                    let end = self.block(child(node, "body")?, at, inside)?;
                    return match end {
                        Some(end) => self.block(body, end, inside),
                        None => Ok(None),
                    };
                }
            }
            return Err(unsupported(node));
        }
        if handlers.is_empty()
            || handlers.iter().any(|handler| {
                handler
                    .children(&mut handler.walk())
                    .any(|part| part.kind() == "*")
            })
        {
            return Err(unsupported(node));
        }

        let dispatch = self.cfg.push_node(line(handlers[0]));
        let outer_handler = self.exception_target.replace(dispatch);
        let normal = self.block(child(node, "body")?, at, inside);
        self.exception_target = outer_handler;
        let normal = normal?;
        let after = self.cfg.push_node(node.end_position().row as u32 + 1);
        let mut continues = false;

        if let Some(normal) = normal {
            let alternate = children(node).find(|part| part.kind() == "else_clause");
            let normal = if let Some(alternate) = alternate {
                self.block(child(alternate, "body")?, normal, inside)?
            } else {
                Some(normal)
            };
            if let Some(end) = normal {
                self.edge(end, after, EdgeKind::Fallthrough);
                continues = true;
            }
        }

        // Exception types are unknown at this layer. Every handler may match a throw.
        for handler in handlers {
            let start = self.cfg.push_node(line(handler));
            self.edge(dispatch, start, EdgeKind::Exceptional);
            let alias = handler.child_by_field_name("alias");
            if let Some(alias) = alias {
                self.assign(alias, None, start)?;
            }
            let body = children(handler)
                .find(|part| part.kind() == "block")
                .ok_or_else(|| unsupported(handler))?;
            if let Some(end) = self.block(body, start, inside)? {
                if let Some(alias) = alias {
                    self.assign(alias, None, end)?;
                }
                self.edge(end, after, EdgeKind::Fallthrough);
                continues = true;
            }
        }
        if let Some(outer_handler) = outer_handler {
            self.edge(dispatch, outer_handler, EdgeKind::Exceptional);
        }
        Ok(continues.then_some(after))
    }

    fn pool_release_cleanup(&self, cleanup: Node<'tree>) -> Option<Node<'tree>> {
        let body = children(cleanup).find(|node| node.kind() == "block")?;
        let mut statements = children(body);
        let statement = statements.next()?;
        if statement.kind() != "expression_statement" || statements.next().is_some() {
            return None;
        }
        let awaited = unparenthesized(children(statement).next()?).ok()?;
        if awaited.kind() != "await" {
            return None;
        }
        let call = unparenthesized(children(awaited).next()?).ok()?;
        let target = call
            .child_by_field_name("function")
            .and_then(|callee| (self.resolve)(callee));
        (call.kind() == "call" && target.as_deref() == Some("asyncpg.pool.release")).then_some(body)
    }

    fn branches(
        &mut self,
        node: Node<'tree>,
        mut at: NodeId,
        inside: Option<Loop>,
    ) -> Result<Option<NodeId>> {
        let join = self.cfg.push_node(node.end_position().row as u32 + 1);
        let mut joins = false;
        let mut cursor = node.walk();
        let alternatives = node.children_by_field_name("alternative", &mut cursor);
        for clause in std::iter::once(node).chain(alternatives) {
            if clause.kind() == "else_clause" {
                let body = child(clause, "body")?;
                if let Some(end) = self.block(body, at, inside)? {
                    self.edge(end, join, EdgeKind::Fallthrough);
                    joins = true;
                }
                return Ok(joins.then_some(join));
            }
            let condition = child(clause, "condition")?;
            self.value(condition, at)?;
            if truth(condition) != Some(false) {
                let body = child(clause, "consequence")?;
                let start = self.cfg.push_node(line(body));
                self.edge(at, start, EdgeKind::True);
                if let Some(end) = self.block(body, start, inside)? {
                    self.edge(end, join, EdgeKind::Fallthrough);
                    joins = true;
                }
            }
            if truth(condition) == Some(true) {
                return Ok(joins.then_some(join));
            }
            let next = self.cfg.push_node(line(clause));
            self.edge(at, next, EdgeKind::False);
            at = next;
        }
        self.edge(at, join, EdgeKind::Fallthrough);
        Ok(Some(join))
    }

    fn loop_body(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
        outer: Option<Loop>,
    ) -> Result<Option<NodeId>> {
        let header = self.cfg.push_node(line(node));
        let after = self.cfg.push_node(node.end_position().row as u32 + 1);
        let body = child(node, "body")?;
        let start = self.cfg.push_node(line(body));
        let mut constant = None;
        if node.kind() == "for_statement" {
            let iterator = self.value(child(node, "right")?, at)?;
            let target = child(node, "left")?;
            self.assign(target, iterator, start)?;
        } else {
            let condition = child(node, "condition")?;
            self.value(condition, header)?;
            constant = truth(condition);
        }
        self.edge(at, header, EdgeKind::Fallthrough);
        if constant != Some(false) {
            self.edge(header, start, EdgeKind::True);
            if let Some(end) = self.block(body, start, Some(Loop { header, after }))? {
                self.edge(end, header, EdgeKind::Loop);
            }
        }
        if constant != Some(true) {
            if let Some(alternative) = node.child_by_field_name("alternative") {
                let otherwise = self.cfg.push_node(line(alternative));
                self.edge(header, otherwise, EdgeKind::False);
                if let Some(end) = self.block(child(alternative, "body")?, otherwise, outer)? {
                    self.edge(end, after, EdgeKind::Fallthrough);
                }
            } else {
                self.edge(header, after, EdgeKind::False);
            }
        }
        Ok(Some(after))
    }

    fn assignment(&mut self, node: Node<'tree>, at: NodeId) -> Result<()> {
        let left = child(node, "left")?;
        let Some(right) = node.child_by_field_name("right") else {
            return Ok(());
        };
        let rhs = self.value(right, at)?;
        let rhs = if node.kind() == "augmented_assignment" {
            let previous = self.value(left, at)?;
            let value = self.merge(node, at, previous.into_iter().chain(rhs).collect());
            self.with_expression_source(node, value, at)
        } else {
            rhs
        };
        self.assign(left, rhs, at)
    }

    fn assign(&mut self, name: Node<'tree>, value: Option<VarId>, at: NodeId) -> Result<()> {
        if matches!(
            name.kind(),
            "pattern_list" | "tuple_pattern" | "list_pattern"
        ) {
            for item in children(name) {
                self.assign(item, value.clone(), at)?;
            }
            return Ok(());
        }
        if name.kind() == "subscript" {
            let receiver = child(name, "value")?;
            if receiver.kind() != "identifier" {
                return Err(unsupported(name));
            }
            let mut parts: Vec<_> = value.into_iter().collect();
            parts.extend(self.value(receiver, at)?);
            let mut cursor = name.walk();
            for index in name.children_by_field_name("subscript", &mut cursor) {
                parts.extend(self.value(index, at)?);
            }
            let mutated = self.merge(name, at, parts);
            return self.assign(receiver, mutated, at);
        }
        if name.kind() != "identifier" {
            return Err(unsupported(name));
        }
        let lhs = name.utf8_text(self.source).unwrap_or_default().to_owned();
        let rhs = value.map_or(RhsShape::Unknown, RhsShape::Var);
        self.push(at, name, Stmt::Assign { lhs, rhs });
        Ok(())
    }

    fn value(&mut self, node: Node<'tree>, at: NodeId) -> Result<Option<VarId>> {
        let value = self.expression(node, at)?;
        let value = self.with_expression_source(node, value, at);
        self.record_capture(node, at, value.as_ref());
        Ok(value)
    }

    fn record_capture(&mut self, node: Node<'tree>, at: NodeId, value: Option<&VarId>) {
        if self.captured.contains(&node.id()) {
            let snapshot = captured_operand(node);
            self.push(
                at,
                node,
                Stmt::Assign {
                    lhs: snapshot,
                    rhs: value.cloned().map_or(RhsShape::Unknown, RhsShape::Var),
                },
            );
        }
    }

    fn with_expression_source(
        &mut self,
        node: Node<'tree>,
        value: Option<VarId>,
        at: NodeId,
    ) -> Option<VarId> {
        let Some(source) = (self.expression_source)(node) else {
            return value;
        };
        let source = match source {
            ExpressionSource::Parameter(parameter) => {
                return self.merge(node, at, value.into_iter().chain([parameter]).collect());
            }
            ExpressionSource::Read(source) => source,
        };
        let lhs = temporary(node);
        self.push(
            at,
            node,
            Stmt::Assign {
                lhs: lhs.clone(),
                rhs: RhsShape::Read {
                    name: source.into(),
                    receiver: value,
                },
            },
        );
        Some(lhs)
    }

    fn expression(&mut self, node: Node<'tree>, at: NodeId) -> Result<Option<VarId>> {
        if node.has_error() {
            return Err(unsupported(node));
        }
        match node.kind() {
            "identifier" => Ok(node.utf8_text(self.source).ok().map(str::to_owned)),
            "none" | "true" | "false" | "integer" | "float" | "ellipsis" | "string_start"
            | "string_end" | "string_content" | "escape_sequence" | "lambda" => Ok(None),
            "call" => self.call(node, at),
            "boolean_operator" => self.boolean_value(node, at),
            "conditional_expression" => self.conditional_value(node, at),
            "attribute" => {
                let receiver = self.value(child(node, "object")?, at)?;
                let Some(name) = (self.resolve)(node) else {
                    return Ok(receiver);
                };
                let lhs = temporary(node);
                self.push(
                    at,
                    node,
                    Stmt::Assign {
                        lhs: lhs.clone(),
                        rhs: RhsShape::Read { name, receiver },
                    },
                );
                Ok(Some(lhs))
            }
            "subscript" => {
                let value = self.value(child(node, "value")?, at)?;
                let mut cursor = node.walk();
                for index in node.children_by_field_name("subscript", &mut cursor) {
                    self.value(index, at)?;
                }
                Ok(value)
            }
            "interpolation" | "format_expression" => {
                let expression = child(node, "expression")?;
                let mut parts: Vec<_> = self.value(expression, at)?.into_iter().collect();
                if let Some(format) = node.child_by_field_name("format_specifier") {
                    parts.extend(self.value(format, at)?);
                }
                Ok(self.merge(node, at, parts))
            }
            "string"
            | "concatenated_string"
            | "format_specifier"
            | "binary_operator"
            | "unary_operator"
            | "comparison_operator"
            | "not_operator"
            | "await"
            | "parenthesized_expression"
            | "expression_list"
            | "tuple"
            | "list"
            | "dictionary"
            | "dictionary_splat"
            | "set"
            | "pair"
            | "slice" => {
                let mut parts = Vec::new();
                for part in children(node) {
                    parts.extend(self.value(part, at)?);
                }
                Ok(self.merge(node, at, parts))
            }
            _ => Err(unsupported(node)),
        }
    }

    fn boolean_value(&mut self, node: Node<'tree>, at: NodeId) -> Result<Option<VarId>> {
        let left = child(node, "left")?;
        let right = child(node, "right")?;
        let value = self.value(left, at)?;
        let is_or = child(node, "operator")?.kind() == "or";
        match truth(left) {
            Some(truthy) if truthy == is_or => Ok(value),
            Some(_) => self.value(right, at),
            None => {
                let alternative = self.value(right, at)?;
                Ok(self.merge(node, at, value.into_iter().chain(alternative).collect()))
            }
        }
    }

    fn conditional_value(&mut self, node: Node<'tree>, at: NodeId) -> Result<Option<VarId>> {
        let mut operands = children(node);
        let (Some(yes), Some(condition), Some(no)) =
            (operands.next(), operands.next(), operands.next())
        else {
            return Err(unsupported(node));
        };
        self.value(condition, at)?;
        match truth(condition) {
            Some(true) => self.value(yes, at),
            Some(false) => self.value(no, at),
            None => {
                let yes = self.value(yes, at)?;
                let no = self.value(no, at)?;
                Ok(self.merge(node, at, yes.into_iter().chain(no).collect()))
            }
        }
    }

    fn call(&mut self, node: Node<'tree>, at: NodeId) -> Result<Option<VarId>> {
        let callee = child(node, "function")?;
        let target = (self.resolve)(callee);
        let receiver = self.value(callee, at)?;
        let operands = child(node, "arguments")?;
        if operands.kind() != "argument_list" {
            return Err(unsupported(operands));
        }
        let mut args = Vec::new();
        let mut first_elements = Vec::new();
        for (index, arg) in children(operands).enumerate() {
            if matches!(arg.kind(), "list_splat" | "dictionary_splat") {
                if !matches!(
                    target.as_deref(),
                    Some(
                        "psycopg.connect"
                            | "psycopg2.connect"
                            | "pg8000.connect"
                            | "pg8000.dbapi.connect"
                            | "pg8000.native.Connection"
                            | "aiopg.connect"
                            | "aiopg.create_pool"
                            | "asyncpg.connect"
                            | "asyncpg.create_pool"
                    )
                ) {
                    return Err(unsupported(arg));
                }
                let mut parts = Vec::new();
                for part in children(arg) {
                    parts.extend(self.value(part, at)?);
                }
                args.push(self.merge(arg, at, parts).unwrap_or_default());
                continue;
            }
            let operand = if arg.kind() == "keyword_argument" {
                child(arg, "value")?
            } else {
                arg
            };
            let operand = unparenthesized(operand)?;
            let value = if matches!(operand.kind(), "list" | "tuple") {
                let resolved: Vec<_> = children(operand)
                    .map(|element| self.value(element, at))
                    .collect::<Result<_>>()?;
                first_elements.push((index, resolved.first().cloned().flatten()));
                let merged = self.merge(operand, at, resolved.into_iter().flatten().collect());
                self.record_capture(operand, at, merged.as_ref());
                merged
            } else {
                self.value(operand, at)?
            };
            args.push(value.unwrap_or_default());
        }
        self.emit_effects(node, at);
        let Some(name) = target else {
            return Ok(self.merge(
                node,
                at,
                receiver
                    .into_iter()
                    .chain(args.into_iter().filter(|argument| !argument.is_empty()))
                    .collect(),
            ));
        };
        let model = (self.model)(node, &name);
        first_elements.extend(
            model
                .literal_first_sequence_arguments
                .iter()
                .map(|index| (*index, None)),
        );
        let projected_return = model.result_from_receiver_and_unbound.then(|| {
            receiver
                .into_iter()
                .chain(args.iter().enumerate().filter_map(|(index, value)| {
                    (!value.is_empty() && !model.bound_arguments.contains(&index))
                        .then_some(value)
                        .cloned()
                }))
                .collect()
        });
        let result = temporary(node);
        let mut statement = site::named(name, args, Some(result.clone()), node, self.source);
        if let Stmt::Call {
            site: Some(site), ..
        } = &mut statement
        {
            site.first_sequence_elements = first_elements.into_boxed_slice();
            site.bound_arguments = model.bound_arguments.into_boxed_slice();
            site.projected_return = projected_return;
        }
        self.push(at, node, statement);
        Ok(Some(result))
    }

    fn merge(&mut self, node: Node<'tree>, at: NodeId, parts: Vec<VarId>) -> Option<VarId> {
        if parts.len() <= 1 {
            return parts.into_iter().next();
        }
        let name = temporary(node);
        self.push(
            at,
            node,
            Stmt::Assign {
                lhs: name.clone(),
                rhs: RhsShape::Concat { parts },
            },
        );
        Some(name)
    }

    fn edge(&mut self, from: NodeId, to: NodeId, kind: EdgeKind) {
        self.cfg.edges.push((from, to, kind));
    }

    fn push(&mut self, at: NodeId, node: Node<'_>, statement: Stmt) {
        let block = &mut self.cfg.nodes[at];
        let start = block.stmts.len();
        block.stmts.push(statement);
        block.record_statement_lines(start, line(node));
    }
}

fn database_context(target: Option<&str>, asynchronous: bool) -> bool {
    if asynchronous {
        return matches!(
            target,
            Some(
                "aiopg.connect"
                    | "aiopg.connection.connect"
                    | "aiopg.create_pool"
                    | "aiopg.pool.create_pool"
                    | "aiopg.connection.cursor"
                    | "aiopg.pool.cursor"
                    | "aiopg.pool.acquire"
                    | "aiopg.pool.context"
                    | "asyncpg.create_pool"
                    | "asyncpg.pool.create_pool"
                    | "asyncpg.pool.acquire"
                    | "asyncpg.connection.transaction"
                    | "psycopg.connection.awaited_context"
                    | "psycopg.async_connection.cursor"
            )
        );
    }
    matches!(
        target,
        Some(
            "open"
                | "builtins.open"
                | "io.open"
                | "_io.open"
                | "contextlib.nullcontext"
                | "shelve.open"
                | "mysql.connector.connect"
                | "mysql.connector.connection.cursor"
                | "psycopg.connect"
                | "psycopg.connection.cursor"
                | "psycopg2.connect"
                | "psycopg2.connection.cursor"
                | "pymssql.connect"
                | "pymssql.connection.cursor"
                | "pymysql.connect"
                | "pymysql.connection.cursor"
                | "django.db.connection.cursor"
                | "sqlalchemy.engine.connect"
                | "sqlalchemy.engine.begin"
                | "aiopg.cursor.awaited_context"
                | "psycopg.connection.context"
        )
    )
}

fn child<'tree>(node: Node<'tree>, field: &str) -> Result<Node<'tree>> {
    node.child_by_field_name(field)
        .ok_or_else(|| unsupported(node))
}

fn unparenthesized(mut node: Node<'_>) -> Result<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).next().ok_or_else(|| unsupported(node))?;
    }
    Ok(node)
}

fn truth(mut node: Node<'_>) -> Option<bool> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).next()?;
    }
    match node.kind() {
        "true" => Some(true),
        "false" | "none" => Some(false),
        _ => None,
    }
}

fn may_raise(statement: Node<'_>) -> bool {
    !matches!(
        statement.kind(),
        "pass_statement" | "break_statement" | "continue_statement"
    )
}

fn inert_definition(node: Node<'_>) -> bool {
    node.child_by_field_name("return_type").is_none()
        && node.child_by_field_name("type_parameters").is_none()
        && node
            .child_by_field_name("parameters")
            .is_some_and(|parameters| {
                children(parameters).all(|parameter| match parameter.kind() {
                    "identifier"
                    | "positional_separator"
                    | "keyword_separator"
                    | "list_splat_pattern"
                    | "dictionary_splat_pattern" => true,
                    "default_parameter" => {
                        parameter
                            .child_by_field_name("value")
                            .is_some_and(|default| {
                                matches!(
                                    default.kind(),
                                    "integer" | "float" | "true" | "false" | "none"
                                )
                            })
                    }
                    _ => false,
                })
            })
}

fn temporary(node: Node<'_>) -> VarId {
    format!("#python:{}:{}", node.start_byte(), node.end_byte())
}

fn captured_operand(node: Node<'_>) -> VarId {
    format!("#python:returned:{}:{}", node.start_byte(), node.end_byte())
}

fn unsupported(node: Node<'_>) -> Unsupported {
    Unsupported {
        line: line(node),
        syntax: node.kind().to_string(),
    }
}

fn line(node: Node<'_>) -> u32 {
    node.start_position().row as u32 + 1
}
