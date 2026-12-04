use std::collections::BTreeSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{Rule, children, descendants, location, text};
use super::http::{handler_request, qualified};
use super::package::{
    File, declaration_names, item_declares_nil, local_names, package_alias, package_declares,
    package_declares_nil, unsigned_integer,
};
use super::package_calls::selector;
use super::two_result_call;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-http-request-decompression-unbounded",
    category: "security",
    subcategories: &["resource-limits.decompression"],
    title: "HTTP request decompression copy lacks a decoded byte limit",
    message: "This copy reads decoded request bytes to end of input. Apply a limit after decompression and handle requests that exceed it.",
    reference: "https://pkg.go.dev/io#LimitReader",
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    if !file.source.contains("NewReader") || !file.source.contains("Copy") {
        return Vec::new();
    }
    let Some(imports) = Imports::read(file) else {
        return Vec::new();
    };
    let package_shadows_nil = peers.iter().any(|peer| package_declares_nil(peer));
    let builtin_discard = !peers.iter().any(|peer| writes_discard(peer));
    let package_scratch = !peers.iter().any(|peer| {
        ["make", "byte"]
            .into_iter()
            .any(|name| package_declares(peer, name))
    });
    file.functions()
        .filter(|function| !function.has_error() && imports.unshadowed(*function, &file.source))
        .flat_map(|function| {
            let builtin_nil = !package_shadows_nil && !item_declares_nil(function, &file.source);
            let scratch = package_scratch && !declares_scratch_builtin(function, &file.source);
            imports.check_handler(
                file,
                function,
                Builtins {
                    nil: builtin_nil,
                    discard: builtin_discard,
                    scratch,
                },
            )
        })
        .collect()
}

#[derive(Clone, Copy)]
struct Builtins {
    nil: bool,
    discard: bool,
    scratch: bool,
}

fn declares_scratch_builtin(function: Node<'_>, source: &str) -> bool {
    let names = local_names(function, source);
    ["make", "byte"].into_iter().any(|builtin| {
        names.contains(builtin)
            || declaration_names(function)
                .iter()
                .any(|name| text(*name, source) == builtin)
    })
}

struct Imports<'s> {
    http: &'s str,
    io: &'s str,
    gzip: Option<&'s str>,
    zlib: Option<&'s str>,
    bytes: Option<&'s str>,
}

impl<'s> Imports<'s> {
    fn read(file: &'s File) -> Option<Self> {
        let gzip = package_alias(file, "compress/gzip", "gzip");
        let zlib = package_alias(file, "compress/zlib", "zlib");
        gzip.or(zlib)?;
        Some(Self {
            http: package_alias(file, "net/http", "http")?,
            io: package_alias(file, "io", "io")?,
            gzip,
            zlib,
            bytes: package_alias(file, "bytes", "bytes"),
        })
    }

    fn unshadowed(&self, function: Node<'_>, source: &str) -> bool {
        let locals = local_names(function, source);
        let declarations = declaration_names(function);
        [
            Some(self.http),
            Some(self.io),
            self.gzip,
            self.zlib,
            self.bytes,
        ]
        .into_iter()
        .flatten()
        .all(|alias| {
            !locals.contains(alias) && !declarations.iter().any(|name| text(*name, source) == alias)
        })
    }

    fn check_handler(
        &self,
        file: &File,
        function: Node<'_>,
        builtins: Builtins,
    ) -> Option<AgentFinding> {
        let source = &file.source;
        let request = handler_request(function, source, self.http)?;
        if function.child_by_field_name("result").is_some()
            || function.child_by_field_name("type_parameters").is_some()
            || parts(function.child_by_field_name("parameters")?).any(|parameter| {
                let mut cursor = parameter.walk();
                parameter.kind() != "parameter_declaration"
                    || parameter
                        .children_by_field_name("name", &mut cursor)
                        .count()
                        > 1
            })
        {
            return None;
        }
        let request_name = text(request, source);
        let writer_name = parts(function.child_by_field_name("parameters")?)
            .next()?
            .child_by_field_name("name")
            .map(|name| text(name, source));
        let body = function.child_by_field_name("body")?;
        let list = parts(body).find(|node| node.kind() == "statement_list")?;
        let mut statements = parts(list);
        let mut body_aliases = BTreeSet::new();
        let (decoder, error, initialization) = loop {
            let statement = statements.next()?;
            if let Some(binding) = self.decoder(statement, request_name, &body_aliases, source) {
                if std::iter::successors(statement.prev_named_sibling(), |node| {
                    node.prev_named_sibling()
                })
                .any(|before| uses(before, binding.0, source))
                {
                    return None;
                }
                break binding;
            }
            if let Some((name, value)) = short_binding(statement, source) {
                if selector(value, source) == Some((request_name, "Body"))
                    || value.kind() == "identifier" && body_aliases.contains(text(value, source))
                {
                    body_aliases.insert(name);
                    continue;
                }
            }
            if uses(statement, request_name, source)
                || uses_alias(statement, &body_aliases, source)
                || stops_scan(statement)
            {
                return None;
            }
        };
        let mut readers = BTreeSet::from([decoder]);
        let mut prior = None;
        for statement in statements {
            if let Some(copy) = self.copy(statement, prior, &readers, source, builtins) {
                return Some(RULE.finding(
                    location(&file.path, copy, source),
                    vec![
                        location(&file.path, initialization, source),
                        location(&file.path, request, source),
                    ],
                ));
            }
            if let Some((name, value)) = short_binding(statement, source) {
                if value.kind() == "identifier" && readers.contains(text(value, source)) {
                    readers.insert(name);
                    prior = Some(statement);
                    continue;
                }
            }
            if !defers_close(statement, &readers, source)
                && !error_exit(
                    statement,
                    error,
                    source,
                    builtins.nil,
                    self.http,
                    writer_name,
                )
                && (uses_alias(statement, &readers, source) || stops_scan(statement))
            {
                return None;
            }
            prior = Some(statement);
        }
        None
    }

    fn decoder<'t>(
        &self,
        statement: Node<'t>,
        request: &str,
        body_aliases: &BTreeSet<&str>,
        source: &'s str,
    ) -> Option<(&'s str, &'s str, Node<'t>)> {
        if statement.kind() != "short_var_declaration" {
            return None;
        }
        let (error, call) = two_result_call(statement)?;
        let reader = parts(statement.child_by_field_name("left")?).next()?;
        if reader.kind() != "identifier"
            || error.kind() != "identifier"
            || text(reader, source) == text(error, source)
            || text(reader, source) == request
            || text(error, source) == request
        {
            return None;
        }
        let (alias, "NewReader") = selector(call.child_by_field_name("function")?, source)? else {
            return None;
        };
        if Some(alias) != self.gzip && Some(alias) != self.zlib {
            return None;
        }
        let argument = exactly::<1>(call.child_by_field_name("arguments")?)?[0];
        let is_body = |value: Node<'_>| {
            selector(value, source) == Some((request, "Body"))
                || value.kind() == "identifier" && body_aliases.contains(text(value, source))
        };
        (is_body(argument) || self.compressed_input(argument, source).is_some_and(is_body))
            .then_some((text(reader, source), text(error, source), call))
    }

    fn compressed_input<'t>(&self, call: Node<'t>, source: &str) -> Option<Node<'t>> {
        if call.kind() != "call_expression" {
            return None;
        }
        let (alias, name) = selector(call.child_by_field_name("function")?, source)?;
        let args = call.child_by_field_name("arguments")?;
        let (body, limit) = match name {
            "LimitReader" if alias == self.io => {
                let [body, limit] = exactly(args)?;
                (body, limit)
            }
            "MaxBytesReader" if alias == self.http => {
                let [writer, body, limit] = exactly(args)?;
                if writer.kind() != "identifier" {
                    return None;
                }
                (body, limit)
            }
            _ => return None,
        };
        let limit = i64::try_from(unsigned_integer(limit, source)?).ok()?;
        (limit > 0).then_some(body)
    }

    fn copy<'t>(
        &self,
        statement: Node<'t>,
        previous: Option<Node<'_>>,
        readers: &BTreeSet<&str>,
        source: &str,
        builtins: Builtins,
    ) -> Option<Node<'t>> {
        let call = direct_call(statement)?;
        let (alias, name) = selector(call.child_by_field_name("function")?, source)?;
        if alias != self.io {
            return None;
        }
        let args = call.child_by_field_name("arguments")?;
        let (destination, origin) = match name {
            "Copy" => {
                let [destination, origin] = exactly(args)?;
                (destination, origin)
            }
            "CopyBuffer" => {
                let [destination, origin, buffer] = exactly(args)?;
                if !(builtins.nil && buffer.kind() == "nil"
                    || builtins.scratch && known_scratch(buffer, previous, source))
                {
                    return None;
                }
                (destination, origin)
            }
            _ => return None,
        };
        if origin.kind() != "identifier" || !readers.contains(text(origin, source)) {
            return None;
        }
        (builtins.discard && selector(destination, source) == Some((self.io, "Discard"))
            || stock_buffer(destination, previous, self.bytes, source))
        .then_some(call)
    }
}

fn short_binding<'src, 'tree>(
    statement: Node<'tree>,
    source: &'src str,
) -> Option<(&'src str, Node<'tree>)> {
    if statement.kind() != "short_var_declaration" {
        return None;
    }
    let [name] = exactly(statement.child_by_field_name("left")?)?;
    let [value] = exactly(statement.child_by_field_name("right")?)?;
    (name.kind() == "identifier" && text(name, source) != "_")
        .then_some((text(name, source), value))
}

fn known_scratch(buffer: Node<'_>, previous: Option<Node<'_>>, source: &str) -> bool {
    let check = || {
        let (name, make) = short_binding(previous?, source)?;
        if buffer.kind() != "identifier" || text(buffer, source) != name {
            return None;
        }
        let callee = make.child_by_field_name("function")?;
        let [slice, length] = exactly(make.child_by_field_name("arguments")?)?;
        let [element] = exactly(slice)?;
        (callee.kind() == "identifier"
            && text(callee, source) == "make"
            && slice.kind() == "slice_type"
            && text(element, source) == "byte"
            && unsigned_integer(length, source).is_some_and(|count| (1..=65536).contains(&count)))
        .then_some(())
    };
    check().is_some()
}

fn writes_discard(file: &File) -> bool {
    if !file.source.contains("Discard") {
        return false;
    }
    let Some(io) = package_alias(file, "io", "io") else {
        return false;
    };
    let is_discard = |mut node: Node<'_>| {
        while node.kind() == "parenthesized_expression" {
            let Some([inner]) = exactly(node) else {
                return false;
            };
            node = inner;
        }
        selector(node, &file.source) == Some((io, "Discard"))
    };
    descendants(file.root()).any(|node| match node.kind() {
        "assignment_statement" => node
            .child_by_field_name("left")
            .is_some_and(|left| parts(left).any(is_discard)),
        "unary_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "&")
                && node.child_by_field_name("operand").is_some_and(is_discard)
        }
        _ => false,
    })
}

fn stock_buffer(
    destination: Node<'_>,
    previous: Option<Node<'_>>,
    bytes: Option<&str>,
    source: &str,
) -> bool {
    let check = || {
        if destination.kind() != "unary_expression"
            || destination.child_by_field_name("operator")?.kind() != "&"
        {
            return None;
        }
        let name = destination.child_by_field_name("operand")?;
        let previous = previous?;
        if name.kind() != "identifier" || previous.kind() != "var_declaration" {
            return None;
        }
        let [spec] = exactly(previous)?;
        let ty = spec.child_by_field_name("type")?;
        let mut cursor = spec.walk();
        let mut names = spec.children_by_field_name("name", &mut cursor);
        let binding = names.next()?;
        (names.next().is_none()
            && spec.child_by_field_name("value").is_none()
            && text(binding, source) == text(name, source)
            && qualified(ty, source, bytes?, "Buffer"))
        .then_some(())
    };
    check().is_some()
}

fn direct_call(statement: Node<'_>) -> Option<Node<'_>> {
    let call = match statement.kind() {
        "expression_statement" => exactly::<1>(statement)?[0],
        "assignment_statement" | "short_var_declaration" => {
            let left = statement.child_by_field_name("left")?;
            let destinations = exactly::<2>(left)?;
            if !destinations
                .iter()
                .all(|node| matches!(node.kind(), "identifier" | "blank_identifier"))
                || statement
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() != "=")
            {
                return None;
            }
            exactly::<1>(statement.child_by_field_name("right")?)?[0]
        }
        _ => return None,
    };
    (call.kind() == "call_expression").then_some(call)
}

fn defers_close(statement: Node<'_>, readers: &BTreeSet<&str>, source: &str) -> bool {
    if statement.kind() != "defer_statement" {
        return false;
    }
    let check = || {
        let [call] = exactly(statement)?;
        let callee = call.child_by_field_name("function")?;
        let args = call.child_by_field_name("arguments")?;
        let (receiver, "Close") = selector(callee, source)? else {
            return None;
        };
        (readers.contains(receiver) && parts(args).next().is_none()).then_some(())
    };
    check().is_some()
}

fn error_exit(
    statement: Node<'_>,
    error: &str,
    source: &str,
    builtin_nil: bool,
    http: &str,
    writer: Option<&str>,
) -> bool {
    if !builtin_nil || statement.kind() != "if_statement" {
        return false;
    }
    let check = || {
        let condition = statement.child_by_field_name("condition")?;
        let block = statement.child_by_field_name("consequence")?;
        let [list] = exactly(block)?;
        let mut statements = parts(list);
        let first = statements.next()?;
        let ret = if first.kind() == "return_statement" {
            first
        } else {
            let call = direct_call(first)?;
            let (alias, "Error") = selector(call.child_by_field_name("function")?, source)? else {
                return None;
            };
            let [response, message, status] = exactly(call.child_by_field_name("arguments")?)?;
            let explicit_error = unsigned_integer(status, source)
                .is_some_and(|status| (400..=599).contains(&status))
                || matches!(
                    selector(status, source),
                    Some((package, "StatusBadRequest" | "StatusUnsupportedMediaType" | "StatusRequestEntityTooLarge"))
                        if package == http
                );
            if alias != http
                || response.kind() != "identifier"
                || Some(text(response, source)) != writer
                || !matches!(
                    message.kind(),
                    "interpreted_string_literal" | "raw_string_literal"
                )
                || !explicit_error
            {
                return None;
            }
            statements.next()?
        };
        (statement.child_by_field_name("initializer").is_none()
            && statement.child_by_field_name("alternative").is_none()
            && condition.child_by_field_name("operator")?.kind() == "!="
            && text(condition.child_by_field_name("left")?, source) == error
            && condition.child_by_field_name("right")?.kind() == "nil"
            && statements.next().is_none()
            && ret.kind() == "return_statement"
            && parts(ret).next().is_none())
        .then_some(())
    };
    check().is_some()
}

fn stops_scan(statement: Node<'_>) -> bool {
    !matches!(
        statement.kind(),
        "expression_statement"
            | "assignment_statement"
            | "short_var_declaration"
            | "var_declaration"
            | "const_declaration"
            | "type_declaration"
            | "defer_statement"
    )
}

fn uses(node: Node<'_>, name: &str, source: &str) -> bool {
    descendants(node).any(|part| part.kind() == "identifier" && text(part, source) == name)
}

fn uses_alias(node: Node<'_>, aliases: &BTreeSet<&str>, source: &str) -> bool {
    !aliases.is_empty()
        && descendants(node)
            .any(|part| part.kind() == "identifier" && aliases.contains(text(part, source)))
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| part.kind() != "comment")
}

fn exactly<const N: usize>(node: Node<'_>) -> Option<[Node<'_>; N]> {
    let mut children = parts(node);
    let mut items = [node; N];
    for item in &mut items {
        *item = children.next()?;
    }
    children.next().is_none().then_some(items)
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn go_request_decompression_requires_the_same_reader_and_an_unbounded_destination() {
        let source = r#"
package httpcheck
import (
    "bytes"
    "compress/gzip"
    "compress/zlib"
    streams "io"
    "net/http"
)
func compressedCap(w http.ResponseWriter, req *http.Request) { // request
    reader, err := gzip.NewReader(http.MaxBytesReader(w, req.Body, 128)) // origin
    if err != nil { return }
    defer reader.Close()
    _, _ = streams.CopyBuffer(streams.Discard, reader, nil) // finding
}
func stockBuffer(w http.ResponseWriter, req *http.Request) { // stock request
    reader, err := zlib.NewReader(req.Body) // stock origin
    if err != nil { return }
    defer reader.Close()
    var out bytes.Buffer
    _, _ = streams.Copy(&out, reader) // stock finding
}
func decodedCap(w http.ResponseWriter, req *http.Request) {
    reader, err := gzip.NewReader(req.Body)
    if err != nil { return }
    _, _ = streams.Copy(streams.Discard, streams.LimitReader(reader, 128))
}
func shadowedBuffer(w http.ResponseWriter, req *http.Request) {
    nil := []byte{}
    reader, err := gzip.NewReader(req.Body)
    _ = err
    _, _ = streams.CopyBuffer(streams.Discard, reader, nil)
}
func reset(w http.ResponseWriter, req *http.Request) {
    reader, err := gzip.NewReader(req.Body)
    if err != nil { return }
    if reader.Reset(bytes.NewReader([]byte("example"))) != nil { return }
    _, _ = streams.Copy(streams.Discard, reader)
}
func otherBody(w http.ResponseWriter, req *http.Request) {
    req = req.Clone(req.Context())
    reader, err := gzip.NewReader(req.Body)
    if err != nil { return }
    _, _ = streams.Copy(streams.Discard, reader)
}
func opaqueWriter(w http.ResponseWriter, req *http.Request) {
    reader, err := gzip.NewReader(req.Body)
    if err != nil { return }
    _, _ = streams.Copy(w, reader)
}
"#;
        let directory = tempfile::tempdir().unwrap();
        let paths = ["handlers.go".into(), "custom/handlers.go".into()];
        let custom = directory.path().join("custom");
        std::fs::create_dir(&custom).unwrap();
        for path in &paths {
            std::fs::write(directory.path().join(path), source).unwrap();
        }
        std::fs::write(
            custom.join("setup.go"),
            "package httpcheck\nimport stdio \"io\"\nfunc writerSlot() *stdio.Writer { return &stdio.Discard }",
        )
        .unwrap();
        let findings: Vec<_> = run_framework_checks(directory.path(), &paths)
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        let line = |marker| {
            source
                .lines()
                .position(|row| row.ends_with(marker))
                .unwrap() as u32
                + 1
        };
        let mut actual: Vec<_> = findings
            .iter()
            .map(|finding| {
                let evidence = finding.related_locations.as_deref().unwrap();
                assert_eq!(evidence.len(), 2);
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    evidence[0].range.start_line,
                    evidence[1].range.start_line,
                )
            })
            .collect();
        actual.sort_unstable();
        assert_eq!(
            actual,
            [
                (
                    "custom/handlers.go",
                    line("// stock finding"),
                    line("// stock origin"),
                    line("// stock request")
                ),
                (
                    "handlers.go",
                    line("// finding"),
                    line("// origin"),
                    line("// request")
                ),
                (
                    "handlers.go",
                    line("// stock finding"),
                    line("// stock origin"),
                    line("// stock request")
                ),
            ]
        );
    }
}
