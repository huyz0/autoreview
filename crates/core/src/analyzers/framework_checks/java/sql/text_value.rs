use tree_sitter::Node;

use super::{arguments, bindings, children, descendants, jdk, unwrap, Hierarchy, Java};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Content {
    Fixed(Option<String>),
    Runtime,
    Constructed,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum JavaValue {
    String(Content),
    Builder(Content),
    Scalar(bool),
    Unknown,
}

impl JavaValue {
    fn fixed(&self) -> bool {
        matches!(
            self,
            Self::String(Content::Fixed(_)) | Self::Builder(Content::Fixed(_)) | Self::Scalar(true)
        )
    }
}

pub(super) struct TextProbe<'a, 't> {
    pub java: &'a Java<'t>,
    pub types: &'a Hierarchy,
}

impl<'t> TextProbe<'_, 't> {
    pub fn inspect(&self, node: Node<'t>, evidence: &mut Vec<Node<'t>>, fuel: u8) -> JavaValue {
        self.value(unwrap(node), evidence, fuel)
            .unwrap_or(JavaValue::Unknown)
    }

    fn value(&self, node: Node<'t>, evidence: &mut Vec<Node<'t>>, fuel: u8) -> Option<JavaValue> {
        let fuel = fuel.checked_sub(1)?;
        Some(match node.kind() {
            "string_literal" => JavaValue::String(Content::Fixed(
                jdk::literal(self.java, node).map(str::to_owned),
            )),
            "character_literal"
            | "true"
            | "false"
            | "null_literal"
            | "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
            | "decimal_floating_point_literal"
            | "hex_floating_point_literal" => JavaValue::Scalar(true),
            "identifier" => self.identifier(node, evidence, fuel)?,
            "cast_expression" => {
                let child = node.child_by_field_name("value")?;
                let typ = node.child_by_field_name("type")?;
                let value = self.inspect(child, evidence, fuel);
                if self.type_is(typ, "java.lang.String") {
                    match value {
                        JavaValue::String(_) => value,
                        value if value.fixed() => JavaValue::String(Content::Fixed(None)),
                        _ => JavaValue::String(Content::Runtime),
                    }
                } else if self.builder_type(typ) && matches!(value, JavaValue::Builder(_)) {
                    value
                } else {
                    JavaValue::Scalar(value.fixed())
                }
            }
            "binary_expression" if self.java.field(node, "operator") == Some("+") => {
                let left = self.inspect(node.child_by_field_name("left")?, evidence, fuel);
                let right = self.inspect(node.child_by_field_name("right")?, evidence, fuel);
                concatenate(left, right)
            }
            "ternary_expression" => {
                let first = self.inspect(node.child_by_field_name("consequence")?, evidence, fuel);
                let second = self.inspect(node.child_by_field_name("alternative")?, evidence, fuel);
                match (first, second) {
                    (JavaValue::String(a), JavaValue::String(b)) => {
                        JavaValue::String(match (a, b) {
                            (Content::Fixed(a), Content::Fixed(b)) => {
                                Content::Fixed((a == b).then_some(a).flatten())
                            }
                            (Content::Constructed, _) | (_, Content::Constructed) => {
                                Content::Constructed
                            }
                            _ => Content::Runtime,
                        })
                    }
                    (a, b) if a.fixed() && b.fixed() => JavaValue::Scalar(true),
                    _ => JavaValue::Unknown,
                }
            }
            "object_creation_expression" => {
                let typ = node.child_by_field_name("type")?;
                if !self.builder_type(typ) {
                    return None;
                }
                let mut args = arguments(node)?;
                let content = match args.next() {
                    None => Content::Fixed(Some(String::new())),
                    Some(value) => match self.inspect(value, evidence, fuel) {
                        JavaValue::String(content) => content,
                        JavaValue::Scalar(_) => Content::Fixed(Some(String::new())),
                        _ => return None,
                    },
                };
                if args.next().is_some() {
                    return None;
                }
                JavaValue::Builder(content)
            }
            "method_invocation" => self.call(node, evidence, fuel)?,
            "unary_expression"
                if children(node).all(|part| self.inspect(part, evidence, fuel).fixed()) =>
            {
                JavaValue::Scalar(true)
            }
            _ => return None,
        })
    }

    fn identifier(
        &self,
        node: Node<'t>,
        evidence: &mut Vec<Node<'t>>,
        fuel: u8,
    ) -> Option<JavaValue> {
        let name = self.java.text(node);
        let (binding, typ) = bindings::visible_value(self.java, node, name)?;
        let string = self.type_is(typ, "java.lang.String");
        let builder = self.builder_type(typ);
        let declaration = binding.parent()?;
        let parameter = declaration.kind() == "formal_parameter";
        if binding.kind() == "identifier" && (!parameter || !string) {
            return string.then_some(JavaValue::String(Content::Runtime));
        }
        if declaration.kind() == "field_declaration" {
            if !string {
                return None;
            }
            let final_field =
                super::super::modifiers(declaration).any(|token| token.kind() == "final");
            let initial = binding.child_by_field_name("value");
            if final_field {
                if let Some(value) = initial {
                    let origin = self.inspect(value, evidence, fuel);
                    if let JavaValue::String(content) = origin {
                        evidence.push(binding);
                        return Some(JavaValue::String(content));
                    }
                }
            }
            return Some(JavaValue::String(Content::Runtime));
        }
        let inferred = self.java.text(typ) == "var";
        let initial = binding.child_by_field_name("value");
        let mut origin = if parameter {
            JavaValue::String(Content::Runtime)
        } else if builder {
            return self.builder_value(node, evidence, fuel);
        } else {
            initial
                .map(|value| self.inspect(value, evidence, fuel))
                .unwrap_or(JavaValue::Unknown)
        };
        if inferred && matches!(origin, JavaValue::Builder(_)) {
            return self.builder_value(node, evidence, fuel);
        }
        if binding.kind() == "resource" {
            return None;
        }
        let changes = direct_changes(self.java, node, declaration, name)?;
        for (statement, change) in changes {
            if change.kind() == "assignment_expression" {
                let right = self.inspect(change.child_by_field_name("right")?, evidence, fuel);
                origin = match self.java.field(change, "operator")? {
                    "=" => right,
                    "+=" if string => concatenate(origin, right),
                    _ => return None,
                };
                evidence.push(statement);
            }
        }
        evidence.push(binding);
        match origin {
            JavaValue::Unknown if string => Some(JavaValue::String(Content::Runtime)),
            JavaValue::String(_) if string || inferred => Some(origin),
            JavaValue::Scalar(_) => Some(origin),
            _ => None,
        }
    }

    fn builder_value(
        &self,
        reference: Node<'t>,
        evidence: &mut Vec<Node<'t>>,
        mut fuel: u8,
    ) -> Option<JavaValue> {
        let mut alias = reference;
        let mut block = None;
        let (declaration, mut content, root_name) = loop {
            fuel = fuel.checked_sub(1)?;
            let name = self.java.text(alias);
            let (binding, typ) = bindings::visible_value(self.java, alias, name)?;
            if !self.builder_type(typ) && !matches!(self.java.text(typ), "var" | "CharSequence") {
                return None;
            }
            let declaration = binding
                .parent()
                .filter(|node| node.kind() == "local_variable_declaration")?;
            let scope = declaration.parent().filter(|node| node.kind() == "block")?;
            if block.is_some_and(|prior| scope != prior) {
                return None;
            }
            block = Some(scope);
            let value = unwrap(binding.child_by_field_name("value")?);
            if value.kind() == "identifier" {
                alias = value;
                continue;
            }
            let JavaValue::Builder(content) = self.inspect(value, evidence, fuel) else {
                return None;
            };
            break (declaration, content, name);
        };

        let block = block?;
        let statement = std::iter::successors(Some(reference), Node::parent)
            .find(|node| node.parent() == Some(block))?;
        let mut names = vec![root_name];
        evidence.push(declaration);
        for next in
            std::iter::successors(declaration.next_named_sibling(), Node::next_named_sibling)
                .take_while(|node| *node != statement)
        {
            let is_alias = |node: Node<'_>| {
                node.kind() == "identifier" && names.contains(&self.java.text(node))
            };
            if !descendants(next).any(is_alias) {
                continue;
            }
            if next.kind() == "local_variable_declaration" {
                let mut declarators =
                    children(next).filter(|node| node.kind() == "variable_declarator");
                if let Some(binding) = declarators.next() {
                    if declarators.next().is_none()
                        && binding
                            .child_by_field_name("value")
                            .map(unwrap)
                            .is_some_and(is_alias)
                    {
                        names.push(self.java.field(binding, "name")?);
                        evidence.push(binding);
                        continue;
                    }
                }
            }
            let operation = children(next).find(|part| !part.is_extra())?;
            if next.kind() != "expression_statement" || operation.kind() != "method_invocation" {
                return None;
            }
            if self.java.field(operation, "name") == Some("append") {
                let mut stage = operation;
                let mut appended_values = Vec::new();
                loop {
                    if self.java.field(stage, "name") != Some("append") {
                        return None;
                    }
                    let mut args = arguments(stage)?;
                    let arg = args.next()?;
                    if args.next().is_some() || descendants(arg).any(is_alias) {
                        return None;
                    }
                    appended_values.push(arg);
                    stage = unwrap(stage.child_by_field_name("object")?);
                    if is_alias(stage) {
                        break;
                    }
                    if stage.kind() != "method_invocation" {
                        return None;
                    }
                }
                for arg in appended_values.into_iter().rev() {
                    content = appended(content, self.inspect(arg, evidence, fuel));
                }
                evidence.push(next);
                continue;
            }
            if !operation
                .child_by_field_name("object")
                .is_some_and(is_alias)
            {
                return None;
            }
            let mut args = arguments(operation)?;
            let argument = args.next();
            if args.next().is_some() || argument.is_some_and(|arg| descendants(arg).any(is_alias)) {
                return None;
            }
            match (self.java.field(operation, "name")?, argument) {
                ("setLength", Some(value)) if self.java.text(value) == "0" => {
                    content = Content::Fixed(Some(String::new()));
                }
                ("toString", None) => continue,
                _ => return None,
            }
            evidence.push(next);
        }
        if !names.contains(&self.java.text(reference))
            || descendants(statement).any(|node| {
                node.kind() == "identifier"
                    && node.end_byte() <= reference.start_byte()
                    && names.contains(&self.java.text(node))
            })
        {
            return None;
        }
        Some(JavaValue::Builder(content))
    }

    fn call(&self, call: Node<'t>, evidence: &mut Vec<Node<'t>>, fuel: u8) -> Option<JavaValue> {
        let method = self.java.field(call, "name")?;
        let receiver = call.child_by_field_name("object")?;
        let mut args: Vec<_> = arguments(call)?.collect();
        if matches!(method, "format" | "valueOf")
            && jdk::standard_receiver(self.java, self.types, receiver, "java.lang.String")
        {
            if method == "valueOf" && args.len() == 1 {
                return Some(JavaValue::String(
                    if self.inspect(args[0], evidence, fuel).fixed() {
                        Content::Fixed(None)
                    } else {
                        Content::Runtime
                    },
                ));
            }
            if method == "format" && !args.is_empty() {
                let mut content = self.inspect(args.remove(0), evidence, fuel);
                if !matches!(content, JavaValue::String(_))
                    && !args.is_empty()
                    && self.is_locale_argument(arguments(call)?.next()?)
                {
                    content = self.inspect(args.remove(0), evidence, fuel);
                }
                return self.formatted(content, &args, evidence, fuel);
            }
            return None;
        }
        if !matches!(method, "append" | "toString" | "formatted" | "concat") {
            return None;
        }
        match (
            self.inspect(receiver, evidence, fuel),
            method,
            args.as_slice(),
        ) {
            (JavaValue::Builder(content), "toString", []) => Some(JavaValue::String(content)),
            (JavaValue::Builder(content), "append", [value]) => Some(JavaValue::Builder(appended(
                content,
                self.inspect(*value, evidence, fuel),
            ))),
            (value @ JavaValue::String(_), "formatted", _) => {
                self.formatted(value, &args, evidence, fuel)
            }
            (left @ JavaValue::String(_), "concat", [right]) => {
                Some(concatenate(left, self.inspect(*right, evidence, fuel)))
            }
            _ => None,
        }
    }

    fn formatted(
        &self,
        template: JavaValue,
        operands: &[Node<'t>],
        evidence: &mut Vec<Node<'t>>,
        fuel: u8,
    ) -> Option<JavaValue> {
        let JavaValue::String(template) = template else {
            return None;
        };
        let explicit_array = match operands {
            [array] if unwrap(*array).kind() == "array_creation_expression" => {
                let array = unwrap(*array);
                let typ = array.child_by_field_name("type")?;
                if !self.type_is(typ, "java.lang.Object")
                    || children(array)
                        .filter(|node| matches!(node.kind(), "dimensions" | "dimensions_expr"))
                        .any(|node| self.java.text(node) != "[]")
                {
                    return None;
                }
                array.child_by_field_name("value").map(|values| {
                    children(values)
                        .filter(|node| !node.is_extra())
                        .collect::<Vec<_>>()
                })
            }
            _ => None,
        };
        let operands = explicit_array.as_deref().unwrap_or(operands);
        let result = if let Content::Fixed(Some(template)) = template {
            let positions = format_positions(&template)?;
            if positions.iter().any(|position| *position >= operands.len()) {
                return None;
            }
            if positions
                .into_iter()
                .any(|position| !self.inspect(operands[position], evidence, fuel).fixed())
            {
                Content::Constructed
            } else {
                Content::Fixed(None)
            }
        } else {
            template
        };
        Some(JavaValue::String(result))
    }

    fn is_locale_argument(&self, node: Node<'t>) -> bool {
        match node.kind() {
            "identifier" => bindings::visible_value(self.java, node, self.java.text(node))
                .is_some_and(|(_, typ)| self.type_is(typ, "java.util.Locale")),
            "field_access" => node.child_by_field_name("object").is_some_and(|object| {
                jdk::standard_receiver(self.java, self.types, object, "java.util.Locale")
            }),
            "null_literal" => true,
            _ => false,
        }
    }

    fn type_is(&self, typ: Node<'t>, name: &str) -> bool {
        jdk::type_name_is(self.java, self.types, typ, name)
    }

    fn builder_type(&self, typ: Node<'t>) -> bool {
        self.type_is(typ, "java.lang.StringBuilder") || self.type_is(typ, "java.lang.StringBuffer")
    }
}

pub(in crate::analyzers::framework_checks::java) fn direct_changes<'t>(
    java: &Java<'t>,
    reference: Node<'t>,
    declaration: Node<'t>,
    name: &str,
) -> Option<Vec<(Node<'t>, Node<'t>)>> {
    let (block, first) = if declaration.kind() == "formal_parameter" {
        let owner = declaration.parent()?.parent()?;
        let block = owner.child_by_field_name("body")?;
        (block, children(block).next())
    } else {
        let block = declaration
            .parent()
            .filter(|node| matches!(node.kind(), "block" | "constructor_body"))?;
        (block, declaration.next_named_sibling())
    };
    let statement = std::iter::successors(Some(reference), Node::parent)
        .find(|node| node.parent() == Some(block))?;
    if declaration.end_byte() > statement.start_byte() {
        return None;
    }
    let id = |node: Node<'_>| node.kind() == "identifier" && java.text(node) == name;
    let mut out = Vec::new();
    for next in
        std::iter::successors(first, Node::next_named_sibling).take_while(|node| *node != statement)
    {
        let expression = (next.kind() == "expression_statement")
            .then(|| children(next).find(|part| !part.is_extra()))
            .flatten();
        let direct = expression.filter(|expr| {
            (expr.kind() == "assignment_expression"
                && expr.child_by_field_name("left").is_some_and(id))
                || (expr.kind() == "method_invocation"
                    && expr.child_by_field_name("object").is_some_and(id))
        });
        if let Some(operation) = direct {
            out.push((next, operation));
        } else if descendants(next).any(|part| {
            (part.kind() == "assignment_expression"
                && part.child_by_field_name("left").is_some_and(id))
                || part.kind() == "update_expression" && children(part).any(id)
        }) {
            return None;
        } else if descendants(next).any(id) {
            // Other uses can escape or mutate a builder. String locals are immutable.
            out.push((next, next));
        }
    }
    let earlier_arguments = std::iter::successors(Some(reference), Node::parent)
        .take_while(|node| *node != statement)
        .filter(|node| node.kind() == "argument_list")
        .flat_map(children)
        .filter(|node| node.end_byte() <= reference.start_byte())
        .map(unwrap)
        .filter(|node| {
            node.kind() == "assignment_expression"
                && node.child_by_field_name("left").is_some_and(id)
        })
        .collect::<Vec<_>>();
    for part in descendants(statement).filter(|node| node.end_byte() <= reference.start_byte()) {
        let assigns = part.kind() == "assignment_expression"
            && part.child_by_field_name("left").is_some_and(id);
        let updates = part.kind() == "update_expression" && children(part).any(id);
        if assigns && earlier_arguments.contains(&part) {
            out.push((part, part));
        } else if assigns || updates {
            return None;
        }
    }
    Some(out)
}

fn appended(content: Content, value: JavaValue) -> Content {
    if matches!(content, Content::Fixed(_)) && value.fixed() {
        Content::Fixed(match (content, value) {
            (Content::Fixed(Some(mut first)), JavaValue::String(Content::Fixed(Some(second)))) => {
                first.push_str(&second);
                Some(first)
            }
            _ => None,
        })
    } else {
        Content::Constructed
    }
}

fn concatenate(left: JavaValue, right: JavaValue) -> JavaValue {
    if !matches!(left, JavaValue::String(_)) && !matches!(right, JavaValue::String(_)) {
        return JavaValue::Scalar(left.fixed() && right.fixed());
    }
    JavaValue::String(match (left, right) {
        (JavaValue::String(content), right) => appended(content, right),
        (left, JavaValue::String(content))
            if !left.fixed() || !matches!(content, Content::Fixed(_)) =>
        {
            Content::Constructed
        }
        _ => Content::Fixed(None),
    })
}

fn format_positions(mut format: &str) -> Option<Vec<usize>> {
    let mut automatic = 0;
    let mut previous = None;
    let mut positions = Vec::new();
    while let Some(percent) = format.find('%') {
        let rest = &format[percent + 1..];
        let end = rest.find(|ch: char| ch.is_ascii_alphabetic() || ch == '%')?;
        let conversion = rest.as_bytes()[end];
        let mut spec = &rest[..end];
        format = &rest[end + 1..];
        if matches!(conversion, b'%' | b'n') {
            if conversion == b'n' && !spec.is_empty() {
                return None;
            }
            continue;
        }
        if matches!(conversion, b't' | b'T') {
            let suffix = format.as_bytes().first()?;
            if !suffix.is_ascii_alphabetic() {
                return None;
            }
            format = &format[1..];
        } else if !b"bBhHsScCdoxXeEfgGaA".contains(&conversion) {
            return None;
        }
        let explicit = if let Some((index, flags)) = spec.split_once('$') {
            spec = flags;
            Some(index.parse::<usize>().ok()?.checked_sub(1)?)
        } else {
            None
        };
        if !spec
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b"-#+ 0,(.<".contains(&byte))
        {
            return None;
        }
        if b"-#+ ,(<"
            .iter()
            .any(|flag| spec.bytes().filter(|byte| byte == flag).count() > 1)
            || (matches!(conversion, b's' | b'S') && spec.contains('#'))
        {
            return None;
        }
        let position = if spec.contains('<') {
            if explicit.is_some() {
                return None;
            }
            previous?
        } else if let Some(explicit) = explicit {
            explicit
        } else {
            let next = automatic;
            automatic += 1;
            next
        };
        previous = Some(position);
        positions.push(position);
    }
    Some(positions)
}
