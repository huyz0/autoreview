use autoreview_langsupport::{parser_for, Language};
use tree_sitter::Node;

/// Evidence from one rule declaration, in source order. Scope fields retain
/// their source expressions, including nested globs and computed values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatEslintRule {
    pub name: String,
    pub severity: &'static str,
    pub line: usize,
    pub files: Option<String>,
    pub ignores: Option<String>,
    pub base_path: Option<String>,
}

pub(super) fn read_declarations(source: &str, language: Language) -> Vec<FlatEslintRule> {
    let Some(tree) = parser_for(language).and_then(|mut parser| parser.parse(source, None)) else {
        return Vec::new();
    };
    let root = tree.root_node();
    if root.has_error() {
        return Vec::new();
    }
    let mut cursor = root.walk();
    let define_config = root
        .named_children(&mut cursor)
        .any(|node| imports_define_config(node, source));
    let mut declarations = Vec::new();
    for statement in root.named_children(&mut cursor) {
        let Some(value) = exported_value(statement, source) else {
            continue;
        };
        if value.kind() == "call_expression"
            && define_config
            && value
                .child_by_field_name("function")
                .and_then(|node| text(node, source))
                == Some("defineConfig")
        {
            if let Some(args) = value.child_by_field_name("arguments") {
                let mut cursor = args.walk();
                for arg in args.named_children(&mut cursor) {
                    read_blocks(arg, source, 0, &mut declarations);
                }
            }
        } else {
            read_blocks(value, source, 0, &mut declarations);
        }
    }
    declarations
}

fn text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    node.utf8_text(source.as_bytes()).ok()
}

fn key_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let raw = text(node, source)?;
    match node.kind() {
        "property_identifier" | "identifier" => Some(raw),
        "string" if !raw.contains('\\') => raw
            .strip_prefix('\'')
            .and_then(|body| body.strip_suffix('\''))
            .or_else(|| {
                raw.strip_prefix('"')
                    .and_then(|body| body.strip_suffix('"'))
            }),
        _ => None,
    }
}

fn imports_define_config(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "import_statement"
        || node
            .child_by_field_name("source")
            .and_then(|node| key_text(node, source))
            != Some("eslint/config")
    {
        return false;
    }
    let mut cursor = node.walk();
    let Some(clause) = node
        .named_children(&mut cursor)
        .find(|child| child.kind() == "import_clause")
    else {
        return false;
    };
    let mut cursor = clause.walk();
    let Some(imports) = clause
        .named_children(&mut cursor)
        .find(|child| child.kind() == "named_imports")
    else {
        return false;
    };
    let mut cursor = imports.walk();
    let mut specifiers = imports.named_children(&mut cursor);
    specifiers.any(|specifier| {
        specifier.kind() == "import_specifier"
            && specifier.child_by_field_name("alias").is_none()
            && specifier
                .child_by_field_name("name")
                .and_then(|node| key_text(node, source))
                == Some("defineConfig")
    })
}

fn exported_value<'a>(statement: Node<'a>, source: &str) -> Option<Node<'a>> {
    if statement.kind() == "export_statement" {
        return statement.child_by_field_name("value");
    }
    if statement.kind() == "expression_statement" {
        let expr = statement.named_child(0)?;
        if expr.kind() == "assignment_expression"
            && expr
                .child_by_field_name("left")
                .and_then(|node| text(node, source))
                == Some("module.exports")
        {
            return expr.child_by_field_name("right");
        }
    }
    None
}

fn property<'a>(object: Node<'a>, name: &str, source: &str) -> Option<Node<'a>> {
    let mut cursor = object.walk();
    object
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "pair")
        .filter(|pair| {
            pair.child_by_field_name("key")
                .and_then(|key| key_text(key, source))
                == Some(name)
        })
        .last()?
        .child_by_field_name("value")
}

fn read_blocks(node: Node<'_>, source: &str, depth: usize, out: &mut Vec<FlatEslintRule>) {
    if depth >= 16 {
        return;
    }
    let mut cursor = node.walk();
    match node.kind() {
        "array" | "parenthesized_expression" => {
            for child in node.named_children(&mut cursor) {
                read_blocks(child, source, depth + 1, out);
            }
        }
        "object" => {
            let Some(rules) =
                property(node, "rules", source).filter(|rules| rules.kind() == "object")
            else {
                return;
            };
            let scope = |key| {
                property(node, key, source)
                    .and_then(|value| text(value, source))
                    .map(str::to_owned)
            };
            let (files, ignores, base_path) = (scope("files"), scope("ignores"), scope("basePath"));
            let mut cursor = rules.walk();
            for pair in rules
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "pair")
            {
                let Some(key) = pair.child_by_field_name("key") else {
                    continue;
                };
                let Some(name) = key_text(key, source) else {
                    continue;
                };
                let Some(value) = pair.child_by_field_name("value") else {
                    continue;
                };
                let Some(severity) = literal_severity(value, source) else {
                    continue;
                };
                out.push(FlatEslintRule {
                    name: name.to_owned(),
                    severity,
                    line: key.start_position().row + 1,
                    files: files.clone(),
                    ignores: ignores.clone(),
                    base_path: base_path.clone(),
                });
            }
        }
        _ => {}
    }
}

fn literal_severity(node: Node<'_>, source: &str) -> Option<&'static str> {
    let value = if node.kind() == "array" {
        let mut cursor = node.walk();
        // Include punctuation so an elision cannot stand in for the severity.
        let mut children = node.children(&mut cursor).skip(1);
        children.find(|child| child.kind() != "comment")?
    } else {
        node
    };
    match value.kind() {
        "number" => match text(value, source)? {
            "0" => Some("off"),
            "1" => Some("warn"),
            "2" => Some("error"),
            _ => None,
        },
        "string" => match key_text(value, source)? {
            "off" => Some("off"),
            "warn" => Some("warn"),
            "error" => Some("error"),
            _ => None,
        },
        _ => None,
    }
}
