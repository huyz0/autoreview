use std::{collections::BTreeMap, path::Path};

use super::super::ai_output_budget::ANTHROPIC;
use super::super::ai_system_instructions::{finding, ANTHROPIC_INSTRUCTION, GEMINI_INSTRUCTION};
use super::ai_output_budget::sdk_initializer;
use super::arguments::{call_arguments, literal_has_content, plain_string, static_value};
use super::{children, descendants, text, unparenthesized, AgentFinding, Node, PythonBindings};

const GEMINI_LEGACY: &[&str] = &["google.generativeai.GenerativeModel"];
const GEMINI_CURRENT: &[&str] = &["google.genai.Client"];

pub(in crate::analyzers::framework_checks) fn inspect(
    project: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if path.ends_with(".pyi")
        || !["anthropic", "generativeai", "genai"]
            .iter()
            .any(|term| source.contains(term))
    {
        return Vec::new();
    }
    let file = PythonBindings::new(root, source, project, path);
    descendants(root)
        .filter(|node| node.kind() == "call")
        .filter_map(|call| {
            let (rule, anchor, supplied) = anthropic_request(&file, call)
                .map(|supplied| (&ANTHROPIC_INSTRUCTION, call, supplied))
                .or_else(|| {
                    gemini_current_request(&file, call)
                        .map(|supplied| (&GEMINI_INSTRUCTION, call, supplied))
                })
                .or_else(|| {
                    gemini_legacy_request(&file, call)
                        .map(|(builder, supplied)| (&GEMINI_INSTRUCTION, builder, supplied))
                })?;
            supplied
                .is_none_or(|value| empty_instruction(&file, value))
                .then(|| finding(rule, path, source, anchor, supplied))
        })
        .collect()
}

fn anthropic_request<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Option<Node<'tree>>> {
    let initializer = sdk_initializer(
        ANTHROPIC.members,
        ANTHROPIC.python_constructors,
        file,
        call,
        true,
    )?;
    let (constructor_args, constructor_options) = call_arguments(file.source, initializer)?;
    if !constructor_args.is_empty() {
        return None;
    }
    if let Some(base) = constructor_options.get("base_url") {
        let value = static_value(&file.bindings, *base).0;
        if value.kind() != "none"
            && plain_string(value, file.source)?.trim_end_matches('/')
                != "https://api.anthropic.com"
        {
            return None;
        }
    }
    let (positional, keywords) = arguments_with_literal_unpack(file, call)?;
    positional
        .is_empty()
        .then(|| keywords.get("system").copied())
}

fn gemini_current_request<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Option<Node<'tree>>> {
    sdk_initializer(
        &["models", "generate_content"],
        GEMINI_CURRENT,
        file,
        call,
        true,
    )
    .or_else(|| {
        sdk_initializer(
            &["aio", "models", "generate_content"],
            GEMINI_CURRENT,
            file,
            call,
            true,
        )
    })?;
    let (positional, keywords) = arguments_with_literal_unpack(file, call)?;
    if !positional.is_empty() {
        return None;
    }
    let Some(config) = keywords.get("config").copied() else {
        return Some(None);
    };
    if config.kind() == "none" {
        return Some(None);
    }
    let config = private_literal_dictionary(file, config)?;
    let entries = literal_dictionary(file, config)?;
    if entries.contains_key("cached_content") || entries.contains_key("cachedContent") {
        return None;
    }
    if entries.contains_key("systemInstruction") {
        return None;
    }
    Some(entries.get("system_instruction").copied())
}

fn gemini_legacy_request<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let builder = sdk_initializer(&["generate_content"], GEMINI_LEGACY, file, call, true)?;
    let (positional, keywords) = arguments_with_literal_unpack(file, builder)?;
    if positional.len() > 8 {
        return None;
    }
    let position = positional.get(5).copied();
    let keyword = keywords.get("system_instruction").copied();
    if position.is_some() && keyword.is_some() {
        return None;
    }
    Some((builder, position.or(keyword)))
}

type Arguments<'source, 'tree> = (Vec<Node<'tree>>, BTreeMap<&'source str, Node<'tree>>);

fn arguments_with_literal_unpack<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    call: Node<'tree>,
) -> Option<Arguments<'source, 'tree>> {
    if let Some(facts) = call_arguments(file.source, call) {
        return Some(facts);
    }
    let arguments = call.child_by_field_name("arguments")?;
    if arguments.kind() != "argument_list" || arguments.has_error() {
        return None;
    }
    let mut positional = Vec::new();
    let mut options = BTreeMap::new();
    let mut named_started = false;
    for argument in children(arguments).filter(|node| !node.is_extra()) {
        match argument.kind() {
            "dictionary_splat" => {
                named_started = true;
                let reference = children(argument).find(|node| !node.is_extra())?;
                let dictionary = private_literal_dictionary(file, reference)?;
                for (key, value) in literal_dictionary(file, dictionary)? {
                    if options.insert(key, value).is_some() {
                        return None;
                    }
                }
            }
            "keyword_argument" => {
                named_started = true;
                let key = text(argument.child_by_field_name("name")?, file.source);
                if options
                    .insert(key, argument.child_by_field_name("value")?)
                    .is_some()
                {
                    return None;
                }
            }
            "list_splat" => return None,
            _ if !named_started => positional.push(argument),
            _ => return None,
        }
    }
    Some((positional, options))
}

fn literal_dictionary<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    dictionary: Node<'tree>,
) -> Option<BTreeMap<&'source str, Node<'tree>>> {
    let mut literal = BTreeMap::new();
    for entry in children(dictionary).filter(|node| !node.is_extra()) {
        if entry.kind() != "pair" {
            return None;
        }
        let key = plain_string(entry.child_by_field_name("key")?, file.source)?;
        if literal
            .insert(key, entry.child_by_field_name("value")?)
            .is_some()
        {
            return None;
        }
    }
    Some(literal)
}

fn private_literal_dictionary<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> Option<Node<'tree>> {
    let value = unparenthesized(value);
    if value.kind() == "dictionary" {
        return Some(value);
    }
    if value.kind() != "identifier" || file.bindings.has_alias_member_write(value) {
        return None;
    }
    let (initializer, declaration) = file.bindings.value_with_module_scope(value)?;
    let initializer = unparenthesized(initializer);
    if initializer.kind() != "dictionary" {
        return None;
    }
    let name = text(value, file.source);
    let scope = std::iter::successors(value.parent(), |node| node.parent())
        .find(|node| matches!(node.kind(), "function_definition" | "module"))?;
    if !scope.byte_range().contains(&declaration.start_byte())
        || descendants(scope).any(|reference| {
            reference.kind() == "identifier"
                && reference != value
                && !declaration.byte_range().contains(&reference.start_byte())
                && text(reference, file.source) == name
        })
    {
        return None;
    }
    Some(initializer)
}

fn empty_instruction<'tree>(file: &PythonBindings<'_, 'tree>, value: Node<'tree>) -> bool {
    let direct = unparenthesized(value);
    let scalar = static_value(&file.bindings, direct).0;
    scalar.kind() == "none"
        || (direct.kind() == "list" && children(direct).all(|item| item.is_extra()))
        || literal_has_content(scalar, file.source) == Some(false)
        || plain_string(scalar, file.source).is_some_and(|value| value.trim().is_empty())
}
