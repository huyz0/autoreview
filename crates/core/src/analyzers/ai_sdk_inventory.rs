mod manifest;

use std::{collections::HashMap, path::Path};

use autoreview_langsupport::{language_for_path, parser_for, Language};
use serde::Serialize;
use tree_sitter::Node;

use super::artifact_policy::read_snapshot_file;
use super::framework_checks::{children, descendants, text, web};

const DETECTOR: &str = "ai-sdk-import-inventory";

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inventory {
    pub observations: Vec<Observation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub declarations: Vec<Declaration>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<Coverage>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub detector_id: &'static str,
    pub ecosystem: &'static str,
    pub family: &'static str,
    pub package: &'static str,
    pub imported_module: String,
    pub path: String,
    pub line: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Declaration {
    pub detector_id: &'static str,
    pub ecosystem: &'static str,
    pub family: &'static str,
    pub package: String,
    pub group: String,
    pub path: String,
    pub line: usize,
}

impl Declaration {
    fn new(
        path: &str,
        ecosystem: &'static str,
        family: &'static str,
        package: String,
        group: String,
        line: usize,
    ) -> Self {
        Self {
            detector_id: "ai-sdk-dependency-inventory",
            ecosystem,
            family,
            package,
            group,
            path: path.to_owned(),
            line,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Coverage {
    pub path: String,
    pub reason: &'static str,
}

// Full package components are required. A bare method or model name cannot
// identify a provider. Wrapper integrations keep their own package identity.
const PYTHON: &[(&str, &str)] = &[
    ("anthropic", "anthropic"),
    ("google.generativeai", "gemini"),
    ("google.genai", "gemini"),
    ("huggingface_hub", "huggingface"),
    ("langchain", "langchain"),
    ("langchain_core", "langchain"),
    ("langchain_anthropic", "langchain"),
    ("langchain_cohere", "langchain"),
    ("langchain_community", "langchain"),
    ("langchain_google_genai", "langchain"),
    ("langchain_mistralai", "langchain"),
    ("langchain_ollama", "langchain"),
    ("langchain_openai", "langchain"),
    ("mistralai", "mistral"),
    ("openai", "openai"),
    ("tensorflow", "tensorflow"),
    ("torch", "pytorch"),
];
const NPM: &[(&str, &str)] = &[
    ("@anthropic-ai/sdk", "anthropic"),
    ("@google/generative-ai", "gemini"),
    ("@google/genai", "gemini"),
    ("@mistralai/mistralai", "mistral"),
    ("openai", "openai"),
    ("promptfoo", "promptfoo"),
    ("ai", "vercel-ai"),
    ("@ai-sdk/anthropic", "vercel-ai"),
    ("@ai-sdk/google", "vercel-ai"),
    ("@ai-sdk/mistral", "vercel-ai"),
    ("@ai-sdk/openai", "vercel-ai"),
    ("@ai-sdk/openai-compatible", "vercel-ai"),
];
const GO: &[(&str, &str)] = &[
    ("github.com/google/generative-ai-go", "gemini"),
    ("google.golang.org/genai", "gemini"),
    ("github.com/sashabaranov/go-openai", "openai"),
    ("github.com/openai/openai-go", "openai"),
];

pub fn inspect(root: &Path, paths: &[String]) -> anyhow::Result<Inventory> {
    let root = root.canonicalize()?;
    let mut result = Inventory::default();
    let mut parsers = HashMap::new();
    for path in paths {
        if let Some(manifest) = manifest::Manifest::from_path(Path::new(path)) {
            match read_snapshot_file(&root, Path::new(path)) {
                None => result.coverage.push(Coverage {
                    path: path.clone(),
                    reason: "read_failed",
                }),
                Some(source) => match manifest.inspect(path, &source) {
                    Some(declarations) => result.declarations.extend(declarations),
                    None => result.coverage.push(Coverage {
                        path: path.clone(),
                        reason: "parse_failed",
                    }),
                },
            }
            continue;
        }
        let Some(language) = language_for_path(Path::new(path)) else {
            continue;
        };
        let (ecosystem, packages, separator) = match language {
            Language::Python => ("python", PYTHON, '.'),
            Language::Go => ("go", GO, '/'),
            Language::JavaScript | Language::TypeScript | Language::Tsx => ("npm", NPM, '/'),
            _ => continue,
        };
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            result.coverage.push(Coverage {
                path: path.clone(),
                reason: "read_failed",
            });
            continue;
        };
        let tree = parsers
            .entry(language)
            .or_insert_with(|| parser_for(language))
            .as_mut()
            .and_then(|parser| parser.parse(&source, None));
        let Some(tree) = tree.filter(|tree| !tree.root_node().has_error()) else {
            result.coverage.push(Coverage {
                path: path.clone(),
                reason: "parse_failed",
            });
            continue;
        };
        for (node, imported_module) in imported_modules(language, tree.root_node(), &source) {
            let Some((package, family)) = packages.iter().copied().find(|(package, _)| {
                imported_module == *package
                    || imported_module
                        .strip_prefix(package)
                        .and_then(|rest| rest.strip_prefix(separator))
                        .is_some_and(|rest| valid_subpath(rest, separator))
            }) else {
                continue;
            };
            result.observations.push(Observation {
                detector_id: DETECTOR,
                ecosystem,
                family,
                package,
                imported_module,
                path: path.clone(),
                line: node.start_position().row + 1,
            });
        }
    }
    result.observations.sort_by(|left, right| {
        (&left.path, left.line, &left.imported_module).cmp(&(
            &right.path,
            right.line,
            &right.imported_module,
        ))
    });
    result.observations.dedup_by(|left, right| {
        left.path == right.path
            && left.line == right.line
            && left.imported_module == right.imported_module
    });
    result.declarations.sort_by(|left, right| {
        (&left.path, left.line, &left.package).cmp(&(&right.path, right.line, &right.package))
    });
    result.declarations.dedup_by(|left, right| {
        left.path == right.path
            && left.line == right.line
            && left.package == right.package
            && left.group == right.group
    });
    result
        .coverage
        .sort_by(|left, right| left.path.cmp(&right.path));
    Ok(result)
}

fn valid_subpath(path: &str, separator: char) -> bool {
    path.split(separator).all(|segment| {
        !segment.is_empty()
            && !matches!(segment, "." | "..")
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    })
}

fn imported_modules<'tree>(
    language: Language,
    root: Node<'tree>,
    source: &str,
) -> Vec<(Node<'tree>, String)> {
    match language {
        Language::Python => descendants(root)
            .filter(|node| matches!(node.kind(), "import_statement" | "import_from_statement"))
            .flat_map(|node| {
                python_imports(node, source)
                    .into_iter()
                    .map(move |name| (node, name))
            })
            .collect(),
        Language::Go => descendants(root)
            .filter(|node| node.kind() == "import_spec")
            .filter_map(|node| {
                let name = exact_string(node.child_by_field_name("path")?, source)?;
                Some((node, name.to_owned()))
            })
            .collect(),
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            web::source_imports(root, source)
                .into_iter()
                .filter_map(|(node, path)| Some((node, exact_string(path, source)?.to_owned())))
                .collect()
        }
        _ => Vec::new(),
    }
}

fn python_imports(node: Node<'_>, source: &str) -> Vec<String> {
    let mut cursor = node.walk();
    let names = node
        .children_by_field_name("name", &mut cursor)
        .filter_map(|name| {
            let name = if name.kind() == "aliased_import" {
                name.child_by_field_name("name")?
            } else {
                name
            };
            dotted_name(name, source)
        });
    match node.kind() {
        "import_statement" => names.collect(),
        "import_from_statement" => {
            let Some(module) = node
                .child_by_field_name("module_name")
                .and_then(|module| dotted_name(module, source))
            else {
                return Vec::new();
            };
            if module == "google" {
                names.map(|name| format!("{module}.{name}")).collect()
            } else {
                vec![module]
            }
        }
        _ => Vec::new(),
    }
}

fn dotted_name(node: Node<'_>, source: &str) -> Option<String> {
    (node.kind() == "dotted_name").then(|| {
        children(node)
            .filter(|part| part.kind() == "identifier")
            .map(|part| text(part, source))
            .collect::<Vec<_>>()
            .join(".")
    })
}

fn exact_string<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    if !matches!(
        node.kind(),
        "string" | "interpreted_string_literal" | "raw_string_literal"
    ) {
        return None;
    }
    let raw = text(node, source);
    let quote = raw.chars().next()?;
    if !matches!(quote, '"' | '\'' | '`') {
        return None;
    }
    let value = raw.strip_prefix(quote)?.strip_suffix(quote)?;
    (!value.contains(['\\', '\n', '\r'])).then_some(value)
}
