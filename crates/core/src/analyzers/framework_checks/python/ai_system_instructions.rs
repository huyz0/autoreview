use std::{collections::BTreeMap, path::Path};

use super::super::ai_output_budget::{ANTHROPIC, OPENAI};
use super::super::ai_system_instructions::{ANTHROPIC_INSTRUCTION, GEMINI_INSTRUCTION, finding};
use super::ai_output_budget::sdk_initializer;
use super::arguments::{call_arguments, literal_has_content, plain_string, static_value};
use super::{
    AgentFinding, Node, PythonBindings, Rule, children, descendants, location, text,
    unparenthesized,
};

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

pub(super) fn arguments_with_literal_unpack<'source, 'tree>(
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

pub(super) fn literal_dictionary<'source, 'tree>(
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

pub(super) fn private_literal_dictionary<'tree>(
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

pub(in crate::analyzers::framework_checks) fn inspect_openai_chat_system_roles(
    project: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
    rule: &Rule,
) -> Vec<AgentFinding> {
    if path.ends_with(".pyi")
        || root.has_error()
        || !source.contains("openai")
        || !source.contains("completions")
    {
        return Vec::new();
    }
    let file = PythonBindings::new(root, source, project, path);
    descendants(root)
        .filter(|node| node.kind() == "call")
        .filter_map(|call| {
            let mut evidence = missing_openai_chat_instruction(&file, call)?;
            let mut site = location(path, call, source);
            site.snippet = "OpenAI Chat Completions request".into();
            evidence.sort_unstable_by_key(|node| node.start_byte());
            evidence.dedup_by_key(|node| node.start_position().row);
            let related = evidence
                .into_iter()
                .filter(|node| node.start_position().row != call.start_position().row)
                .map(|node| {
                    let mut site = location(path, node, source);
                    site.snippet = "Chat SDK or message declaration".into();
                    site
                })
                .collect();
            Some(rule.finding(site, related))
        })
        .collect()
}

fn missing_openai_chat_instruction<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Vec<Node<'tree>>> {
    let initializer =
        sdk_initializer(OPENAI.members, OPENAI.python_constructors, file, call, true)?;
    let (positionals, constructor) = call_arguments(file.source, initializer)?;
    if !positionals.is_empty() || constructor.contains_key("http_client") {
        return None;
    }
    if let Some(base) = constructor.get("base_url") {
        let base = static_value(&file.bindings, *base).0;
        if base.kind() != "none"
            && plain_string(base, file.source)?.trim_end_matches('/') != "https://api.openai.com/v1"
        {
            return None;
        }
    }

    let (arguments, options) = arguments_with_literal_unpack(file, call)?;
    // Extra request-body fields may replace the serialized messages.
    if !arguments.is_empty() || !options.contains_key("model") || options.contains_key("extra_body")
    {
        return None;
    }
    let end = call.end_byte();
    let constructor = file
        .bindings
        .resolve_aliases(initializer.child_by_field_name("function")?)?;
    let mut evidence = vec![initializer, constructor.import?];
    for unpack in children(call.child_by_field_name("arguments")?)
        .filter(|node| node.kind() == "dictionary_splat")
    {
        let value = children(unpack).find(|node| !node.is_extra())?;
        private_message_value(file, value, end, &mut evidence)?;
    }
    let messages = private_message_value(file, *options.get("messages")?, end, &mut evidence)?;
    if !matches!(messages.kind(), "list" | "tuple") {
        return None;
    }
    evidence.push(messages);

    let mut user = false;
    for message in children(messages).filter(|node| !node.is_extra()) {
        let message = private_message_value(file, message, end, &mut evidence)?;
        if message.kind() != "dictionary" {
            return None;
        }
        let fields = literal_dictionary(file, message)?;
        let role = static_value(&file.bindings, *fields.get("role")?).0;
        match plain_string(role, file.source)? {
            "user" => {
                fields.get("content")?;
                user = true;
                evidence.push(role);
            }
            "system" | "developer" => {
                let content = *fields.get("content")?;
                if !empty_openai_content(file, content, end, &mut evidence)? {
                    return None;
                }
                evidence.extend([role, content]);
            }
            "assistant" | "tool" | "function" => {}
            _ => return None,
        }
    }
    user.then_some(evidence)
}

fn private_message_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    mut value: Node<'tree>,
    until: usize,
    related: &mut Vec<Node<'tree>>,
) -> Option<Node<'tree>> {
    for _ in 0..8 {
        value = unparenthesized(value);
        if value.kind() != "identifier" {
            return Some(value);
        }
        let (suite, _) = super::bindings::scopes(value).next()?;
        if super::files::may_access_locals_indirectly(suite, &file.bindings) {
            return None;
        }
        let (initializer, declaration) = file.bindings.private_local_binding(value, until)?;
        related.extend([value, declaration]);
        value = initializer;
    }
    None
}

fn empty_openai_content<'tree>(
    file: &PythonBindings<'_, 'tree>,
    content: Node<'tree>,
    until: usize,
    related: &mut Vec<Node<'tree>>,
) -> Option<bool> {
    let scalar = static_value(&file.bindings, content).0;
    if scalar.kind() == "string" {
        return blank_openai_text(file, scalar);
    }
    let content = private_message_value(file, content, until, related)?;
    if !matches!(content.kind(), "list" | "tuple") {
        return None;
    }

    for part in children(content).filter(|part| !part.is_extra()) {
        let part = private_message_value(file, part, until, related)?;
        if part.kind() != "dictionary" {
            return None;
        }
        let fields = literal_dictionary(file, part)?;
        let kind = static_value(&file.bindings, *fields.get("type")?).0;
        if plain_string(kind, file.source)? != "text" {
            return None;
        }
        let text = static_value(&file.bindings, *fields.get("text")?).0;
        if !blank_openai_text(file, text)? {
            return Some(false);
        }
        related.push(text);
    }
    Some(true)
}

fn blank_openai_text(file: &PythonBindings<'_, '_>, value: Node<'_>) -> Option<bool> {
    if let Some(literal) = plain_string(value, file.source) {
        return Some(literal.trim().is_empty());
    }
    let start = text(children(value).next()?, file.source);
    if !start.starts_with(['\'', '"', 'r', 'R', 'u', 'U']) {
        return None;
    }
    (literal_has_content(value, file.source) == Some(false)).then_some(true)
}
