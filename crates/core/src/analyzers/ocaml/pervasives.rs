use std::{ffi::OsStr, path::Path};

use tree_sitter::Node;

use super::{parts, read_snapshot_file, text, Hit, Rule, BOOLEAN};

pub(super) const DEPRECATED: Rule = Rule {
    id: "ocaml-deprecated-pervasives",
    subcategory: "correctness.compatibility",
    title: "Pervasives is deprecated for this package's OCaml target",
    reference: "https://ocaml.org/releases/4.08.0",
    ..BOOLEAN
};

pub(super) fn deprecated_reference(node: Node<'_>, source: &str) -> Option<Hit> {
    let mut path = parts(node);
    let module = path.next().filter(|part| {
        matches!(part.kind(), "module_path" | "extended_module_path")
    })?;
    let member = path.next()?;
    let mut names = parts(module);
    let name = names.next()?;
    let standard_member = match member.kind() {
        "value_name" | "parenthesized_operator" => true,
        "type_constructor" => text(member, source) == "fpclass",
        "constructor_name" => matches!(
            text(member, source),
            "FP_normal" | "FP_subnormal" | "FP_zero" | "FP_infinite" | "FP_nan"
        ),
        _ => false,
    };
    (name.kind() == "module_name"
        && text(name, source) == "Pervasives"
        && names.next().is_none()
        && standard_member
        && path.next().is_none())
    .then_some((&DEPRECATED, "Use the corresponding Stdlib member."))
}

fn shadows_standard_module(stem: &OsStr) -> bool {
    stem.to_str().is_some_and(|stem| {
        stem.eq_ignore_ascii_case("pervasives") || stem.eq_ignore_ascii_case("stdlib")
    })
}

pub(super) fn has_modern_compiler(root: &Path, directory: &Path) -> bool {
    let Some(manifest) = sole_package_manifest(root, directory) else {
        return false;
    };
    read_snapshot_file(root, &manifest).is_some_and(|source| requires_modern_compiler(&source))
}

fn sole_package_manifest(root: &Path, directory: &Path) -> Option<std::path::PathBuf> {
    let directory = root.join(directory).canonicalize().ok()?;
    if !directory.starts_with(root) {
        return None;
    }
    let mut manifest = None;
    for entry in directory.read_dir().ok()? {
        let path = entry.ok()?.path();
        match path.extension().and_then(OsStr::to_str) {
            Some("ml" | "mli") if path.file_stem().is_some_and(shadows_standard_module) => {
                return None
            }
            Some("opam") if manifest.is_some() => return None,
            Some("opam") => manifest = Some(path),
            _ => {}
        }
    }
    manifest
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Bare(&'a str),
    Quoted(Option<&'a str>),
    Comparison(&'a str),
    Punctuation(u8),
}

fn requires_modern_compiler(source: &str) -> bool {
    tokenize(source)
        .and_then(|tokens| {
            let dependencies = dependency_list(&tokens)?;
            compiler_constraint(dependencies).map(constraints_require_modern)
        })
        .unwrap_or(false)
}

fn dependency_list<'a, 's>(mut tokens: &'a [Token<'s>]) -> Option<&'a [Token<'s>]> {
    use Token::{Bare, Punctuation as P};

    let mut depends = None;
    while let Some((first, rest)) = tokens.split_first() {
        match (first, rest) {
            (Bare("depends"), [P(b':'), P(b'['), ..]) => {
                let list = &rest[1..];
                let end = group_end(list)?;
                if depends.replace(&list[1..end]).is_some() {
                    return None;
                }
                tokens = &list[end + 1..];
            }
            (Bare("depends"), [P(b':'), ..]) => return None,
            (P(b'[' | b'{' | b'('), _) => tokens = &tokens[group_end(tokens)? + 1..],
            (P(b']' | b'}' | b')'), _) => return None,
            _ => tokens = rest,
        }
    }
    depends
}

fn compiler_constraint<'a, 's>(mut tokens: &'a [Token<'s>]) -> Option<&'a [Token<'s>]> {
    use Token::{Punctuation as P, Quoted};

    let mut compiler = None;
    while let [Quoted(Some(name)), rest @ ..] = tokens {
        let (constraint, rest) = if matches!(rest.first(), Some(P(b'{'))) {
            let end = group_end(rest)?;
            (Some(&rest[1..end]), &rest[end + 1..])
        } else {
            (None, rest)
        };
        if *name == "ocaml" && compiler.replace(constraint?).is_some() {
            return None;
        }
        tokens = rest;
    }
    tokens.is_empty().then_some(compiler).flatten()
}

fn group_end(tokens: &[Token<'_>]) -> Option<usize> {
    use Token::Punctuation as P;

    let mut closers = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        match token {
            P(b'[') => closers.push(b']'),
            P(b'{') => closers.push(b'}'),
            P(b'(') => closers.push(b')'),
            P(close @ (b']' | b'}' | b')')) => {
                if closers.pop() != Some(*close) {
                    return None;
                }
                if closers.is_empty() {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

// Opam distinguishes a version written as 4.08 from 4.08.0.
type Version = (u32, u32, Option<u32>);

fn plain_version(value: &str) -> Option<Version> {
    let mut digits = value.split('.').map(|part| {
        if !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()) {
            part.parse::<u32>().ok()
        } else {
            None
        }
    });
    let major = digits.next()??;
    let minor = digits.next()??;
    let patch = match digits.next() {
        Some(value) => Some(value?),
        None => None,
    };
    digits.next().is_none().then_some((major, minor, patch))
}

fn constraints_require_modern(filter: &[Token<'_>]) -> bool {
    use Token::{Comparison, Punctuation as P, Quoted};

    let mut lower = ((0, 0, None), false);
    let mut upper = None;
    for constraint in filter.split(|token| *token == P(b'&')) {
        let [Comparison(operator), Quoted(Some(version))] = constraint else {
            return false;
        };
        let Some(version) = plain_version(version) else {
            return false;
        };
        if !matches!(*operator, "=" | ">=" | ">" | "<=" | "<") {
            return false;
        }
        if matches!(*operator, "=" | ">=" | ">") {
            lower = lower.max((version, *operator == ">"));
        }
        if matches!(*operator, "=" | "<" | "<=") {
            // For the same version, false sorts first and represents an exclusive bound.
            let bound = (version, *operator != "<");
            upper = Some(upper.map_or(bound, |old| bound.min(old)));
        }
    }
    let (minimum, exclusive) = lower;
    minimum >= (4, 8, None)
        && upper.is_none_or(|(maximum, inclusive)| {
            minimum < maximum || (minimum == maximum && !exclusive && inclusive)
        })
}

fn tokenize(mut input: &str) -> Option<Vec<Token<'_>>> {
    use Token::{Bare, Comparison, Punctuation as P, Quoted};

    let mut tokens = Vec::new();
    while let Some(&byte) = input.as_bytes().first() {
        match byte {
            byte if byte.is_ascii_whitespace() => input = &input[1..],
            b'#' => input = input.find('\n').map_or("", |end| &input[end + 1..]),
            b'(' if input.starts_with("(*") => input = &input[block_comment_end(input)?..],
            b'"' => {
                let delimiter = if input.starts_with("\"\"\"") {
                    "\"\"\""
                } else {
                    "\""
                };
                let body = &input[delimiter.len()..];
                let (end, escaped) = quoted_end(body, delimiter.as_bytes())?;
                tokens.push(Quoted(
                    (!escaped && delimiter.len() == 1).then(|| &body[..end]),
                ));
                input = &body[end + delimiter.len()..];
            }
            byte if is_bare(byte) => {
                let end = input.bytes().take_while(|byte| is_bare(*byte)).count();
                tokens.push(Bare(&input[..end]));
                input = &input[end..];
            }
            b'=' | b'!' | b'<' | b'>' => {
                let end = if byte != b'=' && input.as_bytes().get(1) == Some(&b'=') {
                    2
                } else {
                    1
                };
                tokens.push(Comparison(&input[..end]));
                input = &input[end..];
            }
            b':' | b'[' | b']' | b'{' | b'}' | b'(' | b')' | b'&' | b'|' | b'?' | b'%' | b'~' => {
                tokens.push(P(byte));
                input = &input[1..];
            }
            _ => return None,
        }
    }
    Some(tokens)
}

fn is_bare(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'+')
}

fn quoted_end(body: &str, delimiter: &[u8]) -> Option<(usize, bool)> {
    let mut offset = 0;
    let mut escaped = false;
    let bytes = body.as_bytes();
    while offset < bytes.len() {
        if bytes[offset..].starts_with(delimiter) {
            return Some((offset, escaped));
        }
        if bytes[offset] == b'\\' {
            escaped = true;
            offset += 1;
        }
        offset += 1;
    }
    None
}

fn block_comment_end(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut offset = 2;
    let mut depth = 1;
    while offset + 1 < bytes.len() {
        match &bytes[offset..offset + 2] {
            b"(*" => depth += 1,
            b"*)" => {
                depth -= 1;
                if depth == 0 {
                    return Some(offset + 2);
                }
            }
            _ => {
                offset += 1;
                continue;
            }
        }
        offset += 2;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::requires_modern_compiler;

    #[test]
    fn requires_an_unconditional_compiler_constraint_in_the_depends_field() {
        let cases = [
            (
                r#"depends: ["dune" "ocaml" {>= "4.08"} "alcotest" {with-test}]"#,
                true,
            ),
            (r#"depends: ["ocaml" {= "5.0.0"}]"#, true),
            (r#"depends: ["ocaml" {>= "4.08" & < "5.0"}]"#, true),
            (r#"depends: ["ocaml" {> "4.08" & < "4.08.1"}]"#, true),
            (r#"depends: ["ocaml" {>= "4.08.0" & <= "4.08"}]"#, false),
            (r#"depends: ["ocaml" {>= "4.08" & < "4.08"}]"#, false),
            (r#"depends: ["ocaml" {>= "5.0" & = "4.07"}]"#, false),
            (r#"depends: ["ocaml" {>= "4.07"}]"#, false),
            (r#"depends: ["ocaml" {> "4.07"}]"#, false),
            (r#"depends: ["ocaml" {>= "4.08~beta1"}]"#, false),
            (r#"depends: ["ocaml" {>= "4.08" & with-test}]"#, false),
            (r#"depends: ["ocaml" {>= "4.08" | = "4.07"}]"#, false),
            (
                r#"depends: ["ocaml" {>= "4.08"} | "ocaml-variants"]"#,
                false,
            ),
            (r#"depends: ["ocaml" {>= "5.0"} "ocaml"]"#, false),
            (r#"depopts: ["ocaml" {>= "4.08"}]"#, false),
            (r#"depends: ["ocaml" {> = "4.08"}]"#, false),
            (
                r#"depends: ["ocaml" {>= "4.08"}] depends: ["ocaml"]"#,
                false,
            ),
            (
                r#"description: """example
depends: ["ocaml" {>= "5.0"}]
"""
depends: ["ocaml" {>= "4.07"}]"#,
                false,
            ),
            (
                r#"description: "example
depends: [\"ocaml\" {>= \"5.0\"}]
"
(* fake (* depends: ["ocaml" {>= "5.0"}] *) still a comment *)
depends: ["ocaml" {>= "4.07"}]"#,
                false,
            ),
            (
                r#"description: """unterminated depends: ["ocaml" {>= "5.0"}]"#,
                false,
            ),
        ];
        for (source, expected) in cases {
            assert_eq!(requires_modern_compiler(source), expected, "{source}");
        }
    }
}
