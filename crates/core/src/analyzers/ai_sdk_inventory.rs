mod endpoint;
mod manifest;
mod mobile;

use std::{collections::HashMap, path::Path};

use autoreview_langsupport::{language_for_path, parser_for, Language};
use serde::Serialize;
use tree_sitter::{Node, Parser};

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
    pub endpoints: Vec<endpoint::Endpoint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub framework_uses: Vec<mobile::FrameworkUse>,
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
const DOTNET: &[(&str, &str)] = &[("OpenAI", "openai")];
const KOTLIN: &[(&str, &str)] = &[
    ("com.google.ai.client.generativeai", "gemini"),
    ("com.google.genai", "gemini"),
];
const DART: &[(&str, &str)] = &[("package:google_generative_ai", "gemini")];
const SWIFT: &[(&str, &str)] = &[
    ("GoogleGenerativeAI", "gemini"),
    ("CoreML", "apple-core-ml"),
];

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    Native(Language),
    Dart,
    Swift,
}

impl Source {
    fn for_path(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()? {
            "dart" => Some(Self::Dart),
            "swift" => Some(Self::Swift),
            _ => language_for_path(path).map(Self::Native),
        }
    }

    fn parser(self) -> Option<Parser> {
        let language = match self {
            Self::Native(language) => return parser_for(language),
            Self::Dart => tree_sitter_dart::LANGUAGE,
            Self::Swift => tree_sitter_swift::LANGUAGE,
        };
        let mut parser = Parser::new();
        parser.set_language(&language.into()).ok()?;
        Some(parser)
    }
}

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
        let Some(language) = Source::for_path(Path::new(path)) else {
            continue;
        };
        let (ecosystem, packages, separator) = match language {
            Source::Native(Language::CSharp) => ("dotnet", DOTNET, '.'),
            Source::Native(Language::Kotlin) => ("kotlin", KOTLIN, '.'),
            Source::Native(Language::Python) => ("python", PYTHON, '.'),
            Source::Native(Language::Go) => ("go", GO, '/'),
            Source::Native(Language::JavaScript | Language::TypeScript | Language::Tsx) => {
                ("npm", NPM, '/')
            }
            Source::Dart => ("dart", DART, '/'),
            Source::Swift => ("swift", SWIFT, '.'),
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
            .or_insert_with(|| language.parser())
            .as_mut()
            .and_then(|parser| parser.parse(&source, None));
        let Some(tree) = tree.filter(|tree| !tree.root_node().has_error()) else {
            result.coverage.push(Coverage {
                path: path.clone(),
                reason: "parse_failed",
            });
            continue;
        };
        if matches!(
            language,
            Source::Native(Language::JavaScript | Language::TypeScript | Language::Tsx)
        ) {
            result
                .endpoints
                .extend(endpoint::inspect(path, tree.root_node(), &source));
        }
        if language == Source::Swift {
            result
                .framework_uses
                .extend(mobile::framework_uses(path, tree.root_node(), &source));
        }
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
    result.endpoints.sort_unstable();
    result.endpoints.dedup();
    result.framework_uses.sort_unstable();
    result.framework_uses.dedup();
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
    language: Source,
    root: Node<'tree>,
    source: &str,
) -> Vec<(Node<'tree>, String)> {
    match language {
        Source::Dart => mobile::dart_imports(root, source),
        Source::Swift => mobile::swift_imports(root, source),
        Source::Native(Language::CSharp) => descendants(root)
            .filter(|node| node.kind() == "using_directive")
            .filter_map(|node| {
                let alias = node.child_by_field_name("name");
                let target =
                    children(node).find(|child| !child.is_extra() && Some(*child) != alias)?;
                Some((node, csharp_namespace(target, source)?))
            })
            .collect(),
        Source::Native(Language::Kotlin) => children(root)
            .filter(|node| node.kind() == "import")
            .filter_map(|node| {
                let target = children(node).find(|child| child.kind() == "qualified_identifier")?;
                let name = children(target)
                    .filter(|part| part.kind() == "identifier")
                    .map(|part| text(part, source).trim_matches('`'))
                    .collect::<Vec<_>>()
                    .join(".");
                Some((node, name))
            })
            .collect(),
        Source::Native(Language::Python) => descendants(root)
            .filter(|node| matches!(node.kind(), "import_statement" | "import_from_statement"))
            .flat_map(|node| {
                python_imports(node, source)
                    .into_iter()
                    .map(move |name| (node, name))
            })
            .collect(),
        Source::Native(Language::Go) => descendants(root)
            .filter(|node| node.kind() == "import_spec")
            .filter_map(|node| {
                let name = exact_string(node.child_by_field_name("path")?, source)?;
                Some((node, name.to_owned()))
            })
            .collect(),
        Source::Native(Language::TypeScript | Language::Tsx | Language::JavaScript) => {
            web::source_imports(root, source)
                .into_iter()
                .filter_map(|(node, path)| Some((node, exact_string(path, source)?.to_owned())))
                .collect()
        }
        _ => Vec::new(),
    }
}

fn csharp_namespace(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" => Some(text(node, source).trim_start_matches('@').to_owned()),
        "qualified_name" => {
            let qualifier = csharp_namespace(node.child_by_field_name("qualifier")?, source)?;
            let member = csharp_namespace(node.child_by_field_name("name")?, source)?;
            Some(format!("{qualifier}.{member}"))
        }
        "alias_qualified_name" if text(node.child_by_field_name("alias")?, source) == "global" => {
            csharp_namespace(node.child_by_field_name("name")?, source)
        }
        _ => None,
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
