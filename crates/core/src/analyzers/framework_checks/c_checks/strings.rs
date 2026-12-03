use std::collections::{HashMap, HashSet};

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::super::{children, location, text, Rule};

pub(super) const ADDRESS_EQUALITY: Rule = Rule {
    id: "c-string-literal-address-comparison",
    category: "correctness",
    subcategories: &["logic.comparisons"],
    title: "C string literal comparison tests addresses",
    message: "If this should compare text, verify that the pointer refers to a non-null, terminated string and compare its contents with strcmp.",
    reference: "https://www.open-std.org/jtc1/sc22/wg14/www/docs/n1570.pdf",
};

pub(super) const NUMERIC_SCAN: Rule = Rule {
    id: "c-numeric-sscanf-without-range-reporting",
    category: "correctness",
    subcategories: &["error.handling"],
    title: "sscanf cannot report an out-of-range numeric result",
    message: "If the input can exceed the destination's range, use the matching strto conversion and handle end-pointer, range, and conversion errors.",
    reference: "https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/error-handling-err/err34-c/",
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scalar {
    Char,
    SignedChar,
    UnsignedChar,
    Short,
    UnsignedShort,
    Int,
    UnsignedInt,
    Long,
    UnsignedLong,
    LongLong,
    UnsignedLongLong,
    Float,
    Double,
    LongDouble,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Object {
    CharacterSequence,
    Scalar(Scalar),
    Pointer(Scalar),
}

struct Binding<'tree> {
    scope: Node<'tree>,
    declaration_end: usize,
    object: Object,
}

pub(super) struct Checks<'tree, 'source> {
    stdio: bool,
    bindings: HashMap<(usize, &'source str), Option<Binding<'tree>>>,
    comparisons: Vec<Node<'tree>>,
    scans: Vec<Node<'tree>>,
}

impl<'tree, 'source> Checks<'tree, 'source> {
    pub(super) fn new(stdio: bool) -> Self {
        Self {
            stdio,
            bindings: HashMap::new(),
            comparisons: Vec::new(),
            scans: Vec::new(),
        }
    }

    pub(super) fn bind(
        &mut self,
        declaration: Node<'tree>,
        declarator: Node<'tree>,
        name: &'source str,
        source: &str,
    ) {
        let Some(function) = enclosing_function(declaration) else {
            return;
        };
        let scope = declaration_scope(declaration, function);
        let binding =
            scope
                .zip(object_type(declaration, declarator, source))
                .map(|(scope, object)| Binding {
                    scope,
                    declaration_end: declarator.end_byte(),
                    object,
                });
        self.bindings
            .entry((function.start_byte(), name))
            .and_modify(|binding| *binding = None)
            .or_insert(binding);
    }

    pub(super) fn record_comparison(&mut self, node: Node<'tree>) {
        if node
            .child_by_field_name("operator")
            .is_some_and(|operator| matches!(operator.kind(), "==" | "!="))
        {
            self.comparisons.push(node);
        }
    }

    pub(super) fn record_scan(&mut self, node: Node<'tree>) {
        if self.stdio {
            self.scans.push(node);
        }
    }

    pub(super) fn report(
        self,
        path: &str,
        source: &str,
        shadows: &HashSet<&str>,
        macros: &HashSet<&str>,
        findings: &mut Vec<AgentFinding>,
    ) {
        for node in &self.comparisons {
            if comparison_identifier(*node, source).is_some_and(|identifier| {
                self.resolve(identifier, source, macros) == Some(Object::CharacterSequence)
            }) {
                findings.push(ADDRESS_EQUALITY.finding(location(path, *node, source), Vec::new()));
            }
        }
        if shadows.contains("sscanf") {
            return;
        }
        for node in &self.scans {
            if numeric_scan(*node, source).is_some_and(|(identifier, destination)| {
                self.resolve(identifier, source, macros) == Some(destination)
            }) {
                let mut finding = NUMERIC_SCAN.finding(location(path, *node, source), Vec::new());
                finding.severity = Severity::Info;
                findings.push(finding);
            }
        }
    }

    fn resolve(
        &self,
        identifier: Node<'_>,
        source: &str,
        macros: &HashSet<&str>,
    ) -> Option<Object> {
        let name = text(identifier, source);
        if macros.contains(name) {
            return None;
        }
        let function = enclosing_function(identifier)?;
        let binding = self
            .bindings
            .get(&(function.start_byte(), name))?
            .as_ref()?;
        (binding.declaration_end <= identifier.start_byte()
            && binding.scope.start_byte() <= identifier.start_byte()
            && binding.scope.end_byte() >= identifier.end_byte())
        .then_some(binding.object)
    }
}

fn enclosing_function(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        node = node.parent()?;
        if node.kind() == "function_definition" {
            return Some(node);
        }
    }
}

fn declaration_scope<'tree>(
    declaration: Node<'tree>,
    function: Node<'tree>,
) -> Option<Node<'tree>> {
    if declaration.kind() == "parameter_declaration" {
        let list = declaration.parent()?;
        let declarator = function.child_by_field_name("declarator")?;
        return (list == declarator.child_by_field_name("parameters")?)
            .then(|| function.child_by_field_name("body"))
            .flatten();
    }
    if declaration.kind() != "declaration" {
        return None;
    }
    let mut scope = None;
    let mut ancestor = declaration.parent()?;
    while ancestor != function {
        match ancestor.kind() {
            "compound_statement" | "for_statement" if scope.is_none() => scope = Some(ancestor),
            kind if kind.starts_with("preproc_") => return None,
            _ => {}
        }
        ancestor = ancestor.parent()?;
    }
    scope
}

fn object_type(declaration: Node<'_>, declarator: Node<'_>, source: &str) -> Option<Object> {
    let base = declaration.child_by_field_name("type")?;
    if !matches!(base.kind(), "sized_type_specifier" | "primitive_type") {
        return None;
    }
    let scalar = scalar_type(text(base, source))?;
    let declarator = if declarator.kind() == "init_declarator" {
        declarator.child_by_field_name("declarator")?
    } else {
        declarator
    };
    let writable = || !children(declaration).any(|node| node.kind() == "type_qualifier");
    match declarator.kind() {
        "pointer_declarator" | "array_declarator"
            if declarator
                .child_by_field_name("declarator")
                .is_some_and(|name| name.kind() == "identifier") =>
        {
            if scalar == Scalar::Char {
                Some(Object::CharacterSequence)
            } else {
                writable().then_some(Object::Pointer(scalar))
            }
        }
        "identifier" if writable() => Some(Object::Scalar(scalar)),
        _ => None,
    }
}

fn scalar_type(words: &str) -> Option<Scalar> {
    use Scalar::*;

    let mut sign = None;
    let mut short = false;
    let mut longs = 0;
    let mut base = None;
    for word in words.split_ascii_whitespace() {
        match word {
            "signed" | "unsigned" if sign.is_none() => sign = Some(word),
            "short" if !short => short = true,
            "long" if longs < 2 => longs += 1,
            "char" | "int" | "float" | "double" if base.is_none() => base = Some(word),
            _ => return None,
        }
    }
    let unsigned = sign == Some("unsigned");
    match (base.unwrap_or("int"), unsigned, short, longs) {
        ("char", false, false, 0) if sign.is_none() => Some(Char),
        ("char", false, false, 0) => Some(SignedChar),
        ("char", true, false, 0) => Some(UnsignedChar),
        ("int", false, true, 0) => Some(Short),
        ("int", true, true, 0) => Some(UnsignedShort),
        ("int", false, false, 0) => Some(Int),
        ("int", true, false, 0) => Some(UnsignedInt),
        ("int", false, false, 1) => Some(Long),
        ("int", true, false, 1) => Some(UnsignedLong),
        ("int", false, false, 2) => Some(LongLong),
        ("int", true, false, 2) => Some(UnsignedLongLong),
        ("float", false, false, 0) if sign.is_none() => Some(Float),
        ("double", false, false, 0) if sign.is_none() => Some(Double),
        ("double", false, false, 1) if sign.is_none() => Some(LongDouble),
        _ => None,
    }
}

fn strip_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(child) = children(node).find(|child| child.kind() != "comment") else {
            break;
        };
        node = child;
    }
    node
}

fn ordinary_string<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    if node.kind() != "string_literal" {
        return None;
    }
    text(node, source).strip_prefix('"')?.strip_suffix('"')
}

fn comparison_identifier<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let left = strip_parens(node.child_by_field_name("left")?);
    let right = strip_parens(node.child_by_field_name("right")?);
    if left.kind() == "identifier" && ordinary_string(right, source).is_some() {
        Some(left)
    } else if right.kind() == "identifier" && ordinary_string(left, source).is_some() {
        Some(right)
    } else {
        None
    }
}

fn numeric_scan<'tree>(node: Node<'tree>, source: &str) -> Option<(Node<'tree>, Object)> {
    let mut args = children(node.child_by_field_name("arguments")?)
        .filter(|node| node.kind() != "comment")
        .map(strip_parens);
    let (input, format, destination) = (args.next()?, args.next()?, args.next()?);
    if args.next().is_some() {
        return None;
    }
    let address_of = destination.kind() == "pointer_expression"
        && destination.child_by_field_name("operator")?.kind() == "&";
    let identifier = if address_of {
        strip_parens(destination.child_by_field_name("argument")?)
    } else {
        destination
    };
    (identifier.kind() == "identifier").then_some(())?;
    let format = ordinary_string(format, source)?.strip_prefix('%')?;
    let (&conversion, length) = format.as_bytes().split_last()?;
    use Scalar::*;
    let scalar = match (conversion, length) {
        (b'd' | b'i', b"") => Int,
        (b'd' | b'i', b"hh") => SignedChar,
        (b'd' | b'i', b"h") => Short,
        (b'd' | b'i', b"l") => Long,
        (b'd' | b'i', b"ll") => LongLong,
        (b'o' | b'u' | b'x' | b'X', b"") => UnsignedInt,
        (b'o' | b'u' | b'x' | b'X', b"hh") => UnsignedChar,
        (b'o' | b'u' | b'x' | b'X', b"h") => UnsignedShort,
        (b'o' | b'u' | b'x' | b'X', b"l") => UnsignedLong,
        (b'o' | b'u' | b'x' | b'X', b"ll") => UnsignedLongLong,
        (b'a' | b'A' | b'e' | b'E' | b'f' | b'F' | b'g' | b'G', b"") => Float,
        (b'a' | b'A' | b'e' | b'E' | b'f' | b'F' | b'g' | b'G', b"l") => Double,
        (b'a' | b'A' | b'e' | b'E' | b'f' | b'F' | b'g' | b'G', b"L") => LongDouble,
        _ => return None,
    };
    let in_range = ordinary_string(input, source)
        .is_some_and(|value| safe_integer_literal(value, conversion, scalar));
    let object = if address_of {
        Object::Scalar(scalar)
    } else {
        Object::Pointer(scalar)
    };
    (!in_range).then_some((identifier, object))
}

fn safe_integer_literal(value: &str, conversion: u8, scalar: Scalar) -> bool {
    use Scalar::*;

    let value = value.trim_matches(|c: char| c.is_ascii_whitespace());
    let (digits, negative) = match value.as_bytes().first() {
        Some(b'-') => (&value[1..], true),
        Some(b'+') => (&value[1..], false),
        _ => (value, false),
    };
    let hex = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"));
    let (digits, radix) = match conversion {
        b'd' | b'u' => (digits, 10),
        b'i' if hex.is_some() => (hex.unwrap_or_default(), 16),
        b'i' if digits.starts_with('0') => (digits, 8),
        b'i' => (digits, 10),
        b'o' => (digits, 8),
        b'x' | b'X' => (hex.unwrap_or(digits), 16),
        _ => return false,
    };
    let (maximum, signed) = match scalar {
        SignedChar => (127, true),
        UnsignedChar => (255, false),
        Short | Int => (32_767, true),
        UnsignedShort | UnsignedInt => (65_535, false),
        Long => (2_147_483_647, true),
        UnsignedLong => (4_294_967_295, false),
        LongLong => (9_223_372_036_854_775_807, true),
        UnsignedLongLong => (18_446_744_073_709_551_615, false),
        _ => return false,
    };
    // The minimum ranges specified by C apply even without target ABI information.
    (!negative || signed)
        && u64::from_str_radix(digits, radix).is_ok_and(|magnitude| magnitude <= maximum)
}
