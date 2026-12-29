use tree_sitter::Node;

use crate::cfg::{
    AggregateField, AggregateKey, CallSite, CallTarget, Cfg, EdgeKind, IdentityOperand,
    NamedArgument, NodeId, RhsShape, Stmt, VarId,
};

use super::site::children;

pub const TEMPORARY_PREFIX: &str = "#ruby:";
pub const RAILS_RENDER: &str = "rails.controller.render";
pub const RAILS_REFLECTION: &str = "rails.reflection";
pub const RAILS_SYMBOL_TAP: &str = "rails.reflection.tap_symbol";

pub fn keyword_label<'source>(pair: Node<'_>, source: &'source [u8]) -> Option<&'source str> {
    let key = pair.child_by_field_name("key")?;
    let text = key.utf8_text(source).ok()?;
    let name = match key.kind() {
        "hash_key_symbol" => text,
        "simple_symbol" => text.strip_prefix(':')?,
        "delimited_symbol" => quoted_literal(key, text.strip_prefix(':')?)?,
        "string"
            if pair
                .children(&mut pair.walk())
                .any(|node| node.kind() == ":") =>
        {
            quoted_literal(key, text)?
        }
        _ => return None,
    };
    Some(name)
}

pub fn literal_options(arguments: Node<'_>) -> Option<Node<'_>> {
    children(arguments)
        .last()
        .filter(|node| node.kind() == "hash")
}

pub struct Unsupported {
    pub line: u32,
    pub syntax: String,
}

pub struct LoweredFunction {
    pub cfg: Cfg<Stmt>,
    pub unsupported: Vec<Unsupported>,
}

pub fn lower_function<'tree>(
    source: &[u8],
    body: Node<'tree>,
    resolve: impl Fn(Option<Node<'tree>>, Node<'tree>) -> Option<String>,
    read_source: impl Fn(Node<'tree>) -> Option<&'static str>,
) -> LoweredFunction {
    let mut cfg = Cfg::new_empty();
    cfg.entry = cfg.push_node(line(body));
    cfg.exit = cfg.push_node(body.end_position().row as u32 + 1);
    let entry = cfg.entry;
    let mut lower = Lower {
        cfg,
        source,
        resolve,
        read_source,
        unsupported: Vec::new(),
    };
    if let Some(end) = lower.block(body, entry) {
        lower.edge(end, lower.cfg.exit, EdgeKind::Fallthrough);
    }
    LoweredFunction {
        cfg: lower.cfg,
        unsupported: lower.unsupported,
    }
}

struct Lower<'a, F, R> {
    cfg: Cfg<Stmt>,
    source: &'a [u8],
    resolve: F,
    read_source: R,
    unsupported: Vec<Unsupported>,
}

type Value<'tree> = Result<VarId, Node<'tree>>;

impl<'source, 'tree, F, R> Lower<'source, F, R>
where
    F: Fn(Option<Node<'tree>>, Node<'tree>) -> Option<String>,
    R: Fn(Node<'tree>) -> Option<&'static str>,
{
    fn edge(&mut self, from: NodeId, to: NodeId, kind: EdgeKind) {
        self.cfg.edges.push((from, to, kind));
    }

    fn block(&mut self, node: Node<'tree>, mut at: NodeId) -> Option<NodeId> {
        for statement in children(node) {
            at = self.statement(statement, at)?;
        }
        Some(at)
    }

    fn statement(&mut self, node: Node<'tree>, at: NodeId) -> Option<NodeId> {
        let result = match node.kind() {
            "body_statement" | "then" | "else" | "parenthesized_statements" | "begin" => {
                return self.block(node, at);
            }
            "if" | "elsif" | "unless" | "if_modifier" | "unless_modifier" => {
                return self.branch(node, at);
            }
            "return" => {
                let operands = node
                    .named_child(0)
                    .map(|args| self.operands(args, at))
                    .transpose();
                if let Err(syntax) = operands {
                    self.skipped(syntax);
                }
                self.edge(at, self.cfg.exit, EdgeKind::Fallthrough);
                return None;
            }
            "empty_statement" => return Some(at),
            _ => self.value(node, at),
        };
        match result {
            Ok(_) => Some(at),
            Err(syntax) => {
                self.skipped(syntax);
                None
            }
        }
    }

    fn skipped(&mut self, node: Node<'_>) {
        self.unsupported.push(Unsupported {
            line: line(node),
            syntax: node.kind().to_string(),
        });
    }

    fn branch(&mut self, node: Node<'tree>, at: NodeId) -> Option<NodeId> {
        let condition = node.child_by_field_name("condition")?;
        if let Err(syntax) = self.value(condition, at) {
            self.skipped(syntax);
            return None;
        }
        let body = node
            .child_by_field_name("consequence")
            .or_else(|| node.child_by_field_name("body"));
        let alternative = node.child_by_field_name("alternative");
        let inverted = matches!(node.kind(), "unless" | "unless_modifier");
        let truth = match condition.kind() {
            "true" => Some(true),
            "false" | "nil" => Some(false),
            _ => None,
        };
        let join = self.cfg.push_node(line(node));
        let branches = [(true, body), (false, alternative)];
        let mut reaches_join = false;
        for (consequence, arm) in branches {
            let taken_when = consequence != inverted;
            if truth.is_some_and(|value| value != taken_when) {
                continue;
            }
            let start = self.cfg.push_node(arm.map_or(line(node), line));
            let kind = if taken_when {
                EdgeKind::True
            } else {
                EdgeKind::False
            };
            self.edge(at, start, kind);
            let end = match arm {
                Some(arm) => self.statement(arm, start),
                None => Some(start),
            };
            if let Some(end) = end {
                self.edge(end, join, EdgeKind::Fallthrough);
                reaches_join = true;
            }
        }
        reaches_join.then_some(join)
    }

    fn value(&mut self, node: Node<'tree>, at: NodeId) -> Value<'tree> {
        if let Some(name) = (self.read_source)(node) {
            return Ok(self.temporary(
                node,
                at,
                RhsShape::Read {
                    name: name.into(),
                    receiver: None,
                },
            ));
        }
        match node.kind() {
            "identifier" | "instance_variable" => Ok(self.text(node)?.into()),
            "assignment" => self.assignment(node, at),
            "call" => self.call(node, at),
            "element_reference" => {
                if node.child_by_field_name("block").is_some() {
                    return Err(node);
                }
                let object = field(node, "object")?;
                let receiver = self.snapshot(object, at)?;
                let indices = children(node)
                    .filter(|child| *child != object)
                    .collect::<Vec<_>>();
                for &index in &indices {
                    self.value(index, at)?;
                }
                let key = match indices.as_slice() {
                    [index] => self.aggregate_key(*index, false),
                    _ => None,
                };
                Ok(self.projection(node, at, receiver, vec![key], None))
            }
            "string" | "delimited_symbol" => {
                let parts = children(node)
                    .filter(|child| child.kind() == "interpolation")
                    .map(|child| self.value(child, at))
                    .collect::<Result<_, _>>()?;
                Ok(self.temporary(node, at, RhsShape::Concat { parts }))
            }
            "interpolation" | "parenthesized_statements" => {
                let mut values = children(node);
                let value = values.next().ok_or(node)?;
                if values.next().is_some() {
                    return Err(node);
                }
                self.value(value, at)
            }
            "array" | "hash" => {
                let entries = if node.kind() == "array" {
                    self.array_fields(node, at)?
                } else {
                    self.hash_fields(node, at)?
                };
                Ok(self.temporary(node, at, RhsShape::Aggregate(entries)))
            }
            "chained_string" => {
                let parts = self.operands(node, at)?;
                Ok(self.temporary(node, at, RhsShape::Concat { parts }))
            }
            "pair" => {
                self.value(field(node, "key")?, at)?;
                self.value(field(node, "value")?, at)
            }
            "binary" => {
                let operator = field(node, "operator")?.kind();
                if matches!(operator, "&&" | "||" | "and" | "or") {
                    return Err(node);
                }
                let left = field(node, "left")?;
                let parts = vec![
                    self.value(left, at)?,
                    self.value(field(node, "right")?, at)?,
                ];
                let formatted_string = operator == "%" && left.kind() == "string";
                let rhs = if matches!(operator, "+" | "*") || formatted_string {
                    RhsShape::Concat { parts }
                } else {
                    RhsShape::Unknown
                };
                Ok(self.temporary(node, at, rhs))
            }
            "unary" => {
                let operand = self.value(field(node, "operand")?, at)?;
                let rhs = if matches!(field(node, "operator")?.kind(), "+" | "-" | "~") {
                    RhsShape::Concat {
                        parts: vec![operand],
                    }
                } else {
                    RhsShape::Unknown
                };
                Ok(self.temporary(node, at, rhs))
            }
            "nil" | "true" | "false" | "integer" | "float" | "simple_symbol"
            | "hash_key_symbol" | "constant" | "scope_resolution" | "self" => {
                Ok(self.temporary(node, at, RhsShape::Unknown))
            }
            _ => Err(node),
        }
    }

    fn assignment(&mut self, node: Node<'tree>, at: NodeId) -> Value<'tree> {
        let lhs = field(node, "left")?;
        if !matches!(lhs.kind(), "identifier" | "instance_variable") {
            return Err(node);
        }
        let name = self.text(lhs)?.to_owned();
        let rhs = self.value(field(node, "right")?, at)?;
        self.cfg.emit(
            at,
            Stmt::Assign {
                lhs: name.clone(),
                rhs: RhsShape::Var(rhs),
            },
            line(node),
        );
        Ok(name)
    }

    fn operands(&mut self, node: Node<'tree>, at: NodeId) -> Result<Vec<VarId>, Node<'tree>> {
        children(node)
            .map(|operand| self.snapshot(operand, at))
            .collect()
    }

    fn snapshot(&mut self, node: Node<'tree>, at: NodeId) -> Value<'tree> {
        let value = self.value(node, at)?;
        Ok(self.temporary(node, at, RhsShape::Var(value)))
    }

    fn hash_fields(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
    ) -> Result<Vec<AggregateField>, Node<'tree>> {
        children(node)
            .map(|entry| {
                let key = field(entry, "key")?;
                let label = entry
                    .children(&mut entry.walk())
                    .any(|part| part.kind() == ":");
                let selected = self.aggregate_key(key, label);
                let key_var = self.snapshot(key, at)?;
                let value = self.snapshot(field(entry, "value")?, at)?;
                Ok(match selected {
                    Some(key) => AggregateField::Known { key, value },
                    None => AggregateField::Computed {
                        key: key_var,
                        value,
                    },
                })
            })
            .collect()
    }

    fn array_fields(
        &mut self,
        node: Node<'tree>,
        at: NodeId,
    ) -> Result<Vec<AggregateField>, Node<'tree>> {
        let elements = self.operands(node, at)?;
        let count = elements.len() as i64;
        let mut entries = Vec::with_capacity(elements.len() * 2);
        for (offset, value) in elements.into_iter().enumerate() {
            let index = offset as i64;
            entries.push(AggregateField::Known {
                key: AggregateKey::Integer(index),
                value: value.clone(),
            });
            entries.push(AggregateField::Known {
                key: AggregateKey::Integer(index - count),
                value,
            });
        }
        Ok(entries)
    }

    fn aggregate_key(&self, node: Node<'tree>, label: bool) -> Option<AggregateKey> {
        let text = self.text(node).ok()?;
        match node.kind() {
            "hash_key_symbol" => Some(AggregateKey::Symbol(text.into())),
            "simple_symbol" => Some(AggregateKey::Symbol(text.strip_prefix(':')?.into())),
            "delimited_symbol" | "string" => {
                let text = text.strip_prefix(':').unwrap_or(text);
                let value = quoted_literal(node, text)?.into();
                let symbol = label || node.kind() == "delimited_symbol";
                Some(if symbol {
                    AggregateKey::Symbol(value)
                } else {
                    AggregateKey::String(value)
                })
            }
            "integer" | "unary" => {
                let index = text.parse::<i64>().ok()?;
                (index.to_string() == text).then_some(AggregateKey::Integer(index))
            }
            _ => None,
        }
    }

    fn projection(
        &mut self,
        node: Node<'_>,
        at: NodeId,
        receiver: VarId,
        keys: Vec<Option<AggregateKey>>,
        fallback: Option<VarId>,
    ) -> VarId {
        self.temporary(
            node,
            at,
            RhsShape::Projection {
                receiver,
                keys,
                fallback,
            },
        )
    }

    fn call(&mut self, node: Node<'tree>, at: NodeId) -> Value<'tree> {
        if node
            .child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "&.")
        {
            return Err(node);
        }
        let receiver = node.child_by_field_name("receiver");
        let value = receiver
            .map(|receiver| self.snapshot(receiver, at))
            .transpose()?;
        let method = node.child_by_field_name("method");
        let arguments = node.child_by_field_name("arguments");
        if method.is_none() && (receiver.is_none() || arguments.is_none()) {
            return Err(node);
        }
        // Ruby renders receiver.(args) without a method node.
        let name = method
            .map(|method| self.text(method))
            .transpose()?
            .unwrap_or("call");
        let target = method.and_then(|method| (self.resolve)(receiver, method));
        let block = node.child_by_field_name("block");
        if let Some(value) = value.as_ref() {
            match name {
                "fetch" | "dig" if block.is_none() => {
                    if let Some(arguments) = arguments {
                        let args = self.operands(arguments, at)?;
                        let len = if name == "fetch" { 1 } else { args.len() };
                        let keys = children(arguments)
                            .take(len)
                            .map(|key| self.aggregate_key(key, false))
                            .collect();
                        let fallback = if name == "fetch" {
                            args.get(1).cloned()
                        } else {
                            None
                        };
                        return Ok(self.projection(node, at, value.clone(), keys, fallback));
                    }
                }
                "to_s" | "to_str"
                    if arguments.is_none_or(|args| children(args).next().is_none()) =>
                {
                    return Ok(self.temporary(
                        node,
                        at,
                        RhsShape::Concat {
                            parts: vec![value.clone()],
                        },
                    ));
                }
                "[]=" | "store" | "replace" | "update" | "merge!" | "clear" | "delete" | "push"
                | "append" | "prepend" | "insert" | "concat"
                    if target.is_none() =>
                {
                    return Err(node)
                }
                _ => {}
            }
        }
        let render = target
            .as_ref()
            .is_some_and(|name| name.starts_with(RAILS_RENDER));
        let reflection_receiver = value.filter(|_| {
            target
                .as_deref()
                .is_some_and(|name| name.starts_with(RAILS_REFLECTION))
        });
        let symbol_tap = target.as_deref() == Some(RAILS_SYMBOL_TAP);
        let (args, named) = if symbol_tap {
            let operand = arguments
                .and_then(|args| children(args).next())
                .and_then(|block| children(block).next())
                .ok_or(node)?;
            (vec![self.snapshot(operand, at)?], Vec::new())
        } else {
            self.call_arguments(arguments, at, render)?
        };
        let mut site = call_site(node, named, reflection_receiver);
        if symbol_tap {
            if let Some(site) = &mut site {
                // Object#tap returns the receiver, regardless of the block result.
                site.projected_return = site.receiver_value.clone().map(|value| vec![value].into());
            }
        }
        let target = target.map_or(CallTarget::Unknown, CallTarget::Named);
        let result = temporary_name(node);
        self.cfg.emit(
            at,
            Stmt::Call {
                target,
                args,
                assigned_to: Some(result.clone()),
                site,
            },
            line(node),
        );
        if let Some(block) = block {
            return Err(block);
        }
        Ok(result)
    }

    fn call_arguments(
        &mut self,
        arguments: Option<Node<'tree>>,
        at: NodeId,
        render: bool,
    ) -> Result<(Vec<VarId>, Vec<NamedArgument>), Node<'tree>> {
        let Some(arguments) = arguments else {
            return Ok((Vec::new(), Vec::new()));
        };
        let options = if render {
            literal_options(arguments)
        } else {
            None
        };
        let mut positional = Vec::new();
        let mut keywords = Vec::new();
        for arg in children(arguments) {
            if arg.kind() == "pair" {
                self.keyword_operand(arg, at, &mut keywords)?;
            } else if Some(arg) == options {
                for pair in children(arg) {
                    self.keyword_operand(pair, at, &mut keywords)?;
                }
            } else {
                positional.push(self.snapshot(arg, at)?);
            }
        }
        let mut named = Vec::new();
        for (label, value, operand) in keywords {
            named.push(NamedArgument {
                index: positional.len(),
                label,
                value,
            });
            positional.push(operand);
        }
        Ok((positional, named))
    }

    fn keyword_operand(
        &mut self,
        pair: Node<'tree>,
        at: NodeId,
        keywords: &mut Vec<(String, Option<IdentityOperand>, VarId)>,
    ) -> Result<(), Node<'tree>> {
        let key = field(pair, "key")?;
        self.value(key, at)?;
        let value = field(pair, "value")?;
        let operand = self.snapshot(value, at)?;
        let label = keyword_label(pair, self.source).unwrap_or_default();
        if !label.is_empty() {
            keywords.retain(|(previous, _, _)| previous != label);
        }
        let value = match value.kind() {
            "true" => Some(IdentityOperand::Boolean(true)),
            "false" => Some(IdentityOperand::Boolean(false)),
            _ => None,
        };
        keywords.push((label.into(), value, operand));
        Ok(())
    }

    fn text(&self, node: Node<'tree>) -> Result<&'source str, Node<'tree>> {
        node.utf8_text(self.source).map_err(|_| node)
    }

    fn temporary(&mut self, node: Node<'_>, at: NodeId, rhs: RhsShape) -> VarId {
        let name = temporary_name(node);
        self.cfg.emit(
            at,
            Stmt::Assign {
                lhs: name.clone(),
                rhs,
            },
            line(node),
        );
        name
    }
}

fn quoted_literal<'source>(node: Node<'_>, text: &'source str) -> Option<&'source str> {
    if children(node).any(|child| child.kind() != "string_content") || text.contains('\\') {
        return None;
    }
    let quote = text
        .chars()
        .next()
        .filter(|quote| matches!(quote, '\'' | '"'))?;
    text.strip_prefix(quote)?.strip_suffix(quote)
}

fn call_site(
    node: Node<'_>,
    named: Vec<NamedArgument>,
    receiver_value: Option<VarId>,
) -> Option<Box<CallSite>> {
    (!named.is_empty() || receiver_value.is_some()).then(|| {
        Box::new(CallSite {
            start: node.start_byte(),
            end: node.end_byte(),
            discarded: false,
            awaited: false,
            observed: false,
            receiver: None,
            receiver_value,
            arguments: Vec::new(),
            proven_call: None,
            argument_positions: None,
            named_arguments: named.into_boxed_slice(),
            first_sequence_elements: Box::default(),
            bound_arguments: Box::default(),
            projected_return: None,
            local: false,
        })
    })
}

fn field<'a>(node: Node<'a>, name: &str) -> Result<Node<'a>, Node<'a>> {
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
