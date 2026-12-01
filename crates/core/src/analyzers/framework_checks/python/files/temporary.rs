use tree_sitter::Node;

use super::super::arguments::{argument_at, Argument};
use super::super::{children, location, text, unparenthesized, AgentFinding, Rule};
use super::{is_open_call, literal_mode, local_module, FileChecks, WRITE_READ_ONLY};

pub(in crate::analyzers::framework_checks::python) const READ_UNFLUSHED_TEMPFILE: Rule = Rule {
    id: "python-reads-unflushed-named-tempfile",
    title: "Python reads a named temporary file before flushing its writer",
    message: "Flush this temporary file before reading its contents through a separate handle.",
    reference: "https://docs.python.org/3/library/io.html#io.IOBase.flush",
    ..WRITE_READ_ONLY
};

impl<'tree> FileChecks<'_, 'tree> {
    pub(in crate::analyzers::framework_checks::python) fn read_unflushed_tempfile(
        &self,
        read: Node<'tree>,
    ) -> Option<AgentFinding> {
        let (reader, method) = method_call(read, self.source)?;
        if reader.kind() != "call"
            || !children(read.child_by_field_name("arguments")?).all(|arg| arg.is_extra())
        {
            return None;
        }
        let name = match method {
            "read_bytes" | "read_text" => {
                self.path_constructor(reader)?;
                single_argument(reader)?
            }
            "read" | "readline" | "readlines" => {
                let callee = reader.child_by_field_name("function")?;
                if !is_open_call(&self.bindings.resolve(callee)?.name)
                    || !self.is_read_only(reader, 1)
                    || !simple_open_arguments(reader, self.source)
                {
                    return None;
                }
                let Argument::Value(name) = argument_at(reader, 0, "file", self.source)? else {
                    return None;
                };
                name
            }
            _ => return None,
        };
        let name = unparenthesized(name);
        let name_receiver = name.child_by_field_name("object")?;
        if name.kind() != "attribute"
            || name_receiver.kind() != "identifier"
            || text(name.child_by_field_name("attribute")?, self.source) != "name"
        {
            return None;
        }
        let statement = read_statement(read)?;
        let previous = std::iter::successors(statement.prev_named_sibling(), |node| {
            node.prev_named_sibling()
        })
        .find(|node| !node.is_extra())?;
        if previous.kind() != "expression_statement" {
            return None;
        }
        let write = unparenthesized(children(previous).find(|node| !node.is_extra())?);
        let (writer, "write") = method_call(write, self.source)? else {
            return None;
        };
        if writer.kind() != "identifier"
            || text(writer, self.source) != text(name_receiver, self.source)
            || !single_argument(write).is_some_and(plain_write_value)
        {
            return None;
        }
        let (temporary, _) = self.bindings.call_origin(writer)?;
        if self.bindings.call_origin(name_receiver)?.0 != temporary {
            return None;
        }
        let constructor = self
            .bindings
            .resolve(temporary.child_by_field_name("function")?)?;
        if constructor.name != "tempfile.NamedTemporaryFile"
            || local_module(self.project, self.path, &constructor.name)
            || !matches!(
                argument_at(temporary, 1, "buffering", self.source),
                Some(Argument::Omitted)
            )
        {
            return None;
        }
        if let Argument::Value(mode) = argument_at(temporary, 0, "mode", self.source)? {
            let mode = literal_mode(unparenthesized(mode), self.source)?;
            if !matches!(
                mode.as_str(),
                "w" | "wb" | "wt" | "w+" | "w+b" | "wb+" | "w+t" | "wt+"
            ) {
                return None;
            }
        }
        Some(READ_UNFLUSHED_TEMPFILE.finding(
            location(self.path, name, self.source),
            vec![location(self.path, write, self.source)],
        ))
    }
}

fn method_call<'tree, 'source>(
    call: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    if call.kind() != "call" {
        return None;
    }
    let method = unparenthesized(call.child_by_field_name("function")?);
    (method.kind() == "attribute").then_some((
        unparenthesized(method.child_by_field_name("object")?),
        text(method.child_by_field_name("attribute")?, source),
    ))
}

fn single_argument(call: Node<'_>) -> Option<Node<'_>> {
    let mut args = children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let arg = unparenthesized(args.next()?);
    args.next().is_none().then_some(arg)
}

fn plain_write_value(arg: Node<'_>) -> bool {
    arg.kind() == "identifier"
        || (arg.kind() == "string"
            && children(arg).any(|node| node.kind() == "string_content")
            && children(arg).all(|node| node.kind() != "interpolation"))
}

fn simple_open_arguments(call: Node<'_>, source: &str) -> bool {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut args = children(arguments).filter(|arg| !arg.is_extra());
    args.by_ref().take(2).all(|arg| match arg.kind() {
        "keyword_argument" => arg
            .child_by_field_name("name")
            .is_some_and(|name| matches!(text(name, source), "file" | "mode")),
        "list_splat" | "dictionary_splat" => false,
        _ => true,
    }) && args.next().is_none()
}

fn read_statement(read: Node<'_>) -> Option<Node<'_>> {
    let parent = std::iter::successors(read.parent(), |node| node.parent())
        .find(|node| node.kind() != "parenthesized_expression")?;
    let statement = match parent.kind() {
        "return_statement" | "expression_statement" => parent,
        "assignment"
            if parent.child_by_field_name("left")?.kind() == "identifier"
                && unparenthesized(parent.child_by_field_name("right")?) == read =>
        {
            parent
                .parent()
                .filter(|node| node.kind() == "expression_statement")?
        }
        _ => return None,
    };
    (statement.parent()?.kind() == "block").then_some(statement)
}
