use std::collections::HashMap;
use std::path::Path;

use tree_sitter::Node;

use super::arguments::{argument_at, static_value, Argument};
use super::bindings::Bindings;
use super::calls::local_module;
use super::{
    children, descendants, location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};

mod temporary;

pub(super) use temporary::READ_UNFLUSHED_TEMPFILE;

pub(super) const WRITE_READ_ONLY: Rule = Rule {
    id: "python-write-to-read-only-file",
    category: "correctness",
    subcategories: &["correctness.file-io"],
    title: "Python writes to a read-only file handle",
    message: "This handle was opened in read-only mode. Choose a mode that permits the intended write, or open a separate output file.",
    reference: "https://docs.python.org/3/library/functions.html#open",
};

pub(super) const EXPLICIT_TEXT_ENCODING: Rule = Rule {
    id: "python-open-text-encoding-required",
    title: "Python text file uses the platform default encoding",
    message: "Specify the text encoding required by this repository's file format policy.",
    ..WRITE_READ_ONLY
};

pub(super) const REOPEN_BEFORE_CLOSE: Rule = Rule {
    id: "python-replaces-open-file-handle",
    title: "Python replaces a file handle before closing it",
    message: "The earlier handle is replaced without an observed close in this block. Close it before reuse or use separate with blocks.",
    reference: "https://docs.python.org/3/tutorial/inputoutput.html#reading-and-writing-files",
    ..WRITE_READ_ONLY
};

pub(super) const OPEN_AT_FUNCTION_EXIT: Rule = Rule {
    id: "python-leaves-local-file-open",
    title: "Python leaves a local file handle open when the function exits",
    message: "Use a with block for this local file handle, or close it in a finally block.",
    reference: "https://docs.python.org/3/tutorial/inputoutput.html#reading-and-writing-files",
    ..WRITE_READ_ONLY
};

pub(super) struct FileChecks<'a, 'tree> {
    pub project: &'a Path,
    pub path: &'a str,
    pub source: &'a str,
    pub bindings: &'a Bindings<'a, 'tree>,
}

impl<'tree> FileChecks<'_, 'tree> {
    pub(super) fn write(&self, call: Node<'tree>) -> Option<AgentFinding> {
        let method = unparenthesized(call.child_by_field_name("function")?);
        if method.kind() != "attribute"
            || !matches!(
                text(method.child_by_field_name("attribute")?, self.source),
                "write" | "writelines" | "truncate"
            )
        {
            return None;
        }
        let receiver = unparenthesized(method.child_by_field_name("object")?);
        let (open, aliases) = self.bindings.call_origin(receiver).or_else(|| {
            if let Some((value, assignment)) = self
                .bindings
                .preceding_assignment(receiver, receiver.end_byte())
            {
                return Some((value, vec![assignment]));
            }
            if receiver.kind() != "identifier" {
                return None;
            }
            let (manager, asynchronous) = self.bindings.active_context_binding(receiver)?;
            (!asynchronous).then_some((unparenthesized(manager), Vec::new()))
        })?;
        let opener = self.opener(open)?;
        if !self.is_read_only(open, opener.mode_position) {
            return None;
        }
        let related =
            [open]
                .into_iter()
                .chain(aliases.into_iter().filter(|statement| {
                    statement.start_position().row != open.start_position().row
                }))
                .chain(opener.import)
                .map(|node| location(self.path, node, self.source))
                .collect();
        Some(WRITE_READ_ONLY.finding(location(self.path, method, self.source), related))
    }

    fn text_opener(&self, call: Node<'tree>) -> Option<Opener<'tree>> {
        let opener = self.opener(call)?;
        if let Argument::Value(mode) = self.mode_argument(call, opener.mode_position)? {
            let mode = literal_mode(static_value(self.bindings, mode).0, self.source)?;
            if !is_text_mode(&mode) {
                return None;
            }
        }
        Some(opener)
    }

    pub(super) fn opens_text(&self, call: Node<'tree>) -> bool {
        self.text_opener(call).is_some()
    }

    pub(super) fn text_encoding(&self, call: Node<'tree>) -> Option<AgentFinding> {
        let opener = self.text_opener(call)?;
        if let Argument::Value(encoding) =
            argument_at(call, opener.mode_position + 2, "encoding", self.source)?
        {
            if static_value(self.bindings, encoding).0.kind() != "none" {
                return None;
            }
        }
        let related = opener
            .import
            .into_iter()
            .map(|node| location(self.path, node, self.source))
            .collect();
        Some(EXPLICIT_TEXT_ENCODING.finding(location(self.path, call, self.source), related))
    }

    pub(super) fn lifetimes(&self, suite: Node<'tree>, findings: &mut Vec<AgentFinding>) {
        let mut handles = HashMap::<&str, (Node<'tree>, Option<Node<'tree>>)>::new();
        let function_body = suite.parent().is_some_and(|function| {
            function.kind() == "function_definition"
                && function.child_by_field_name("body") == Some(suite)
        });
        let mut exit = None;
        for statement in children(suite) {
            let terminates = matches!(
                statement.kind(),
                "return_statement" | "raise_statement" | "break_statement" | "continue_statement"
            );
            if terminates && !function_body {
                break;
            }
            let candidate = self.open_assignment(statement);
            if !handles.is_empty() {
                for node in descendants(statement).filter(|node| node.kind() == "identifier") {
                    let name = text(node, self.source);
                    if candidate.is_some_and(|(binding, _, _)| binding == node)
                        || !handles.contains_key(name)
                        || is_local_file_use(node, self.source)
                    {
                        continue;
                    }
                    // A possible close, escape, or reassignment ends the local proof.
                    handles.remove(name);
                }
            }
            if terminates {
                exit = Some(statement);
                break;
            }
            let Some((binding, new, import)) = candidate else {
                continue;
            };
            if let Some((previous, previous_import)) =
                handles.insert(text(binding, self.source), (new, import))
            {
                let related = [Some(previous), previous_import, import]
                    .into_iter()
                    .flatten()
                    .map(|node| location(self.path, node, self.source))
                    .collect();
                findings.push(
                    REOPEN_BEFORE_CLOSE.finding(location(self.path, new, self.source), related),
                );
            }
        }
        if !function_body
            || handles.is_empty()
            || may_access_locals_indirectly(suite, self.bindings)
        {
            return;
        }
        let mut remaining: Vec<_> = handles.into_values().collect();
        remaining.sort_unstable_by_key(|(open, _)| open.start_byte());
        for (open, import) in remaining {
            let related = exit
                .into_iter()
                .chain(import)
                .map(|node| location(self.path, node, self.source))
                .collect();
            findings.push(
                OPEN_AT_FUNCTION_EXIT.finding(location(self.path, open, self.source), related),
            );
        }
    }

    fn open_assignment(
        &self,
        statement: Node<'tree>,
    ) -> Option<(Node<'tree>, Node<'tree>, Option<Node<'tree>>)> {
        if statement.kind() != "expression_statement" {
            return None;
        }
        let assignment = children(statement).find(|node| !node.is_extra())?;
        if assignment.kind() != "assignment" {
            return None;
        }
        let binding = assignment.child_by_field_name("left")?;
        if binding.kind() != "identifier" || self.bindings.redirected(binding) {
            return None;
        }
        let open = unparenthesized(assignment.child_by_field_name("right")?);
        let opener = self.opener(open)?;
        Some((binding, open, opener.import))
    }

    fn opener(&self, call: Node<'tree>) -> Option<Opener<'tree>> {
        if call.kind() != "call" {
            return None;
        }
        let callee = unparenthesized(call.child_by_field_name("function")?);
        if let Some(target) = self.bindings.resolve(callee) {
            return (matches!(
                target.name.as_str(),
                "open" | "builtins.open" | "io.open" | "_io.open"
            ) && !local_module(self.project, self.path, &target.name))
            .then_some(Opener {
                mode_position: 1,
                import: target.import,
            });
        }
        let attribute = callee.child_by_field_name("attribute")?;
        if text(attribute, self.source) != "open" {
            return None;
        }
        let (path, _) = self
            .bindings
            .call_origin(callee.child_by_field_name("object")?)?;
        Some(Opener {
            mode_position: 0,
            import: self.path_constructor(path)?.import,
        })
    }

    fn path_constructor(&self, call: Node<'tree>) -> Option<super::bindings::Target<'tree>> {
        let target = self
            .bindings
            .resolve(call.child_by_field_name("function")?)?;
        (matches!(
            target.name.as_str(),
            "pathlib.Path" | "pathlib.PosixPath" | "pathlib.WindowsPath"
        ) && !local_module(self.project, self.path, &target.name))
        .then_some(target)
    }

    fn mode_argument(&self, call: Node<'tree>, mode_position: usize) -> Option<Argument<'tree>> {
        if mode_position != 0
            && !matches!(
                argument_at(call, 0, "file", self.source),
                Some(Argument::Value(_))
            )
        {
            return None;
        }
        argument_at(call, mode_position, "mode", self.source)
    }

    fn is_read_only(&self, call: Node<'tree>, mode_position: usize) -> bool {
        match self.mode_argument(call, mode_position) {
            Some(Argument::Omitted) => true,
            Some(Argument::Value(value)) => literal_mode(unparenthesized(value), self.source)
                .is_some_and(|mode| matches!(mode.as_str(), "r" | "rb" | "br" | "rt" | "tr")),
            None => false,
        }
    }
}

fn is_text_mode(mode: &str) -> bool {
    mode.chars()
        .all(|part| matches!(part, 'r' | 'w' | 'a' | 'x' | 't' | '+'))
        && mode
            .chars()
            .filter(|part| matches!(part, 'r' | 'w' | 'a' | 'x'))
            .count()
            == 1
        && mode.matches('t').count() <= 1
        && mode.matches('+').count() <= 1
}

struct Opener<'tree> {
    mode_position: usize,
    import: Option<Node<'tree>>,
}

fn literal_mode(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "string" => {
            let mut parts = children(node);
            let opening = text(parts.next()?, source);
            if !opening.starts_with(['\'', '"', 'u', 'U', 'r', 'R']) {
                return None;
            }
            let content = parts.next()?;
            (content.kind() == "string_content").then(|| text(content, source).to_owned())
        }
        "concatenated_string" => children(node)
            .filter(|part| !part.is_extra())
            .map(|part| literal_mode(part, source))
            .collect::<Option<String>>(),
        _ => None,
    }
}

fn is_local_file_use(node: Node<'_>, source: &str) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() == "keyword_argument" && parent.child_by_field_name("name") == Some(node) {
        return true;
    }
    if parent.kind() != "attribute" {
        return false;
    }
    let Some(attribute) = parent.child_by_field_name("attribute") else {
        return false;
    };
    if attribute == node {
        // The property spelling itself is not a reference to the local.
        return true;
    }
    parent.parent().is_some_and(|call| {
        call.kind() == "call"
            && call.child_by_field_name("function") == Some(parent)
            && matches!(
                text(attribute, source),
                "read"
                    | "readline"
                    | "readlines"
                    | "write"
                    | "writelines"
                    | "seek"
                    | "tell"
                    | "flush"
                    | "truncate"
                    | "readable"
                    | "writable"
            )
    })
}

pub(super) fn may_access_locals_indirectly<'tree>(
    suite: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> bool {
    descendants(suite).any(|node| match node.kind() {
        "function_definition" | "class_definition" | "lambda" | "generator_expression" => true,
        "call" => call_may_access_locals(node, bindings),
        _ => false,
    })
}

pub(super) fn call_may_access_locals<'tree>(
    node: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> bool {
    let target = node
        .child_by_field_name("function")
        .and_then(|callee| bindings.resolve_aliases(callee));
    match target.as_ref().map(|target| target.name.as_str()) {
        Some(
            "locals"
            | "builtins.locals"
            | "eval"
            | "builtins.eval"
            | "exec"
            | "builtins.exec"
            | "inspect.currentframe"
            | "sys._getframe",
        ) => true,
        Some("vars" | "builtins.vars") => node
            .child_by_field_name("arguments")
            .is_some_and(|args| children(args).all(|arg| arg.is_extra())),
        _ => false,
    }
}

fn is_django_file_response(target: &str) -> bool {
    matches!(
        target,
        "django.http.FileResponse" | "django.http.response.FileResponse"
    )
}

fn is_open_call(target: &str) -> bool {
    matches!(target, "open" | "builtins.open" | "io.open" | "_io.open")
}

pub(super) fn path_model<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    target: &str,
) -> Option<autoreview_dataflow::lower::python::CallModel> {
    let operands = call.child_by_field_name("arguments")?;
    let (argument, project_return) = if is_open_call(target) {
        let super::arguments::Argument::Value(path) =
            super::arguments::argument_at(call, 0, "file", file.source)?
        else {
            return None;
        };
        (Some(path), true)
    } else if is_django_file_response(target) {
        let stream =
            django_file_origin(file, call, target).and_then(|_| file_response_stream(file, call));
        (stream, false)
    } else {
        return None;
    };
    let bound_arguments = children(operands)
        .filter(|node| !node.is_extra())
        .enumerate()
        .filter_map(|(index, arg)| {
            let value = if arg.kind() == "keyword_argument" {
                arg.child_by_field_name("value")
            } else {
                Some(arg)
            };
            (argument.is_none() || argument != value).then_some(index)
        })
        .collect();
    Some(autoreview_dataflow::lower::python::CallModel {
        bound_arguments,
        result_from_receiver_and_unbound: project_return,
        ..Default::default()
    })
}

fn file_response_stream<'t>(file: &PythonBindings<'_, 't>, call: Node<'t>) -> Option<Node<'t>> {
    match super::arguments::argument_at(call, 0, "streaming_content", file.source)? {
        super::arguments::Argument::Value(stream) => Some(stream),
        _ => None,
    }
}

pub(super) fn django_file_origin<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    target: &str,
) -> Option<(Node<'t>, Vec<Node<'t>>)> {
    if !is_django_file_response(target) {
        return None;
    }
    let stream = file_response_stream(file, call)?;
    let mut open = unparenthesized(stream);
    let mut declarations = Vec::new();
    // Earlier uses might close the stream or let it escape.
    while open.kind() == "identifier" {
        let (origin, declaration) = file
            .bindings
            .private_local_binding(open, call.start_byte())?;
        declarations.push(declaration);
        open = origin;
    }
    if open.kind() != "call" {
        return None;
    }
    let target = file.resolve(open.child_by_field_name("function")?)?;
    if !is_open_call(&target) {
        return None;
    }
    let Argument::Value(path) = argument_at(open, 0, "file", file.source)? else {
        return None;
    };
    if let Argument::Value(mode) = argument_at(open, 1, "mode", file.source)? {
        let mode = super::arguments::static_value(&file.bindings, mode).0;
        if !literal_mode(mode, file.source).is_some_and(|mode| readable_mode(&mode)) {
            return None;
        }
    }
    declarations.extend(super::arguments::static_value(&file.bindings, path).1);
    Some((open, declarations))
}

fn readable_mode(mode: &str) -> bool {
    let mut primary = None;
    let mut representation = false;
    let mut update = false;
    for flag in mode.bytes() {
        match flag {
            b'r' | b'w' | b'x' | b'a' if primary.is_none() => primary = Some(flag),
            b't' | b'b' if !representation => representation = true,
            b'+' if !update => update = true,
            _ => return false,
        }
    }
    primary.is_some_and(|flag| flag == b'r' || update)
}
