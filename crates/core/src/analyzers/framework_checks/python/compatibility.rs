use std::collections::BTreeSet;

use autoreview_schema::artifact_config::PythonMinimumVersion;
use tree_sitter::Node;

use super::arguments::{argument_at, integer_literal, plain_string, static_value, Argument};
use super::files::FileChecks;
use super::{calls, children, conditions, descendants, location, text, unparenthesized};
use super::{AgentFinding, PythonBindings, Rule};

pub(super) const RULE: Rule = Rule {
    id: "python-standard-library-api-requires-version",
    category: "correctness",
    subcategories: &["correctness.compatibility"],
    title: "Python standard library feature is newer than the configured minimum",
    message: "Use an API available on the minimum Python version, guard this feature, or update the supported minimum.",
    reference: "https://docs.python.org/3/whatsnew/3.7.html",
};

const V36: PythonMinimumVersion = PythonMinimumVersion(3, 6);
const V37: PythonMinimumVersion = PythonMinimumVersion(3, 7);
const RESOURCE_READER: Requirement = Requirement::call("importlib.abc.ResourceReader", V37);
const SOURCE_HASH: Requirement = Requirement::call("importlib.util.source_hash", V37);

struct Requirement {
    api: &'static str,
    keyword: Option<&'static str>,
    version: PythonMinimumVersion,
}

impl Requirement {
    const fn call(api: &'static str, version: PythonMinimumVersion) -> Self {
        Self {
            api,
            keyword: None,
            version,
        }
    }

    const fn keyword(
        api: &'static str,
        keyword: &'static str,
        version: PythonMinimumVersion,
    ) -> Self {
        Self {
            api,
            keyword: Some(keyword),
            version,
        }
    }
}

const CALLS: &[Requirement] = &[
    Requirement::call("ssl.SSLContext.get_ciphers", V36),
    Requirement::keyword("subprocess.Popen", "encoding", V36),
    Requirement::keyword("subprocess.Popen", "errors", V36),
    SOURCE_HASH,
    Requirement::keyword("http.client.HTTPConnection", "blocksize", V37),
    Requirement::keyword("http.client.HTTPSConnection", "blocksize", V37),
    Requirement::call("io.TextIOWrapper.reconfigure", V37),
    Requirement::call("_io.TextIOWrapper.reconfigure", V37),
    Requirement::call("ipaddress.IPv4Network.subnet_of", V37),
    Requirement::call("ipaddress.IPv4Network.supernet_of", V37),
    Requirement::call("ipaddress.IPv6Network.subnet_of", V37),
    Requirement::call("ipaddress.IPv6Network.supernet_of", V37),
    Requirement::keyword("locale.format_string", "monetary", V37),
    Requirement::call("math.remainder", V37),
    Requirement::call("multiprocessing.Process.close", V37),
    Requirement::call("multiprocessing.Process.kill", V37),
    Requirement::call("os.preadv", V37),
    Requirement::call("os.pwritev", V37),
    Requirement::keyword("pdb.set_trace", "header", V37),
];

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    files: &FileChecks<'_, 'tree>,
    root: Node<'tree>,
    minimum: PythonMinimumVersion,
    findings: &mut Vec<AgentFinding>,
) {
    if minimum >= V37 {
        return;
    }
    for node in descendants(root) {
        match node.kind() {
            "call" => {
                let Some(api) = call_api(file, files, node) else {
                    continue;
                };
                if let Some(rule) = CALLS.iter().find(|rule| {
                    rule.api == api
                        && minimum < rule.version
                        && rule
                            .keyword
                            .is_none_or(|keyword| keyword_provided(file, node, keyword))
                }) {
                    findings.extend(finding(file, node, rule, minimum));
                }
            }
            "import_statement" | "import_from_statement" => {
                inspect_import(file, node, minimum, findings);
            }
            "attribute"
                if node
                    .child_by_field_name("attribute")
                    .is_some_and(|name| text(name, file.source) == "ResourceReader")
                    && imported(file, node).as_deref() == Some(RESOURCE_READER.api) =>
            {
                findings.extend(finding(file, node, &RESOURCE_READER, minimum));
            }
            _ => {}
        }
    }
}

pub(super) fn imported<'tree>(
    file: &PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
) -> Option<String> {
    let target = file.bindings.resolve_aliases(expression)?;
    (target.import.is_some() && !calls::local_module(file.project, file.path, &target.name))
        .then_some(target.name)
}

fn call_api<'tree>(
    file: &PythonBindings<'_, 'tree>,
    files: &FileChecks<'_, 'tree>,
    call: Node<'tree>,
) -> Option<String> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    if let Some(api) = imported(file, callee) {
        return Some(api);
    }
    if callee.kind() != "attribute" {
        return None;
    }
    let method = text(callee.child_by_field_name("attribute")?, file.source);
    if !matches!(
        method,
        "get_ciphers" | "reconfigure" | "subnet_of" | "supernet_of" | "close" | "kill"
    ) {
        return None;
    }
    let receiver = callee.child_by_field_name("object")?;
    if file.bindings.has_alias_member_write(receiver) {
        return None;
    }
    let (origin, _) = file.bindings.call_origin(receiver)?;
    if method == "reconfigure" && files.opens_text(origin) {
        return Some("io.TextIOWrapper.reconfigure".into());
    }
    let owner = imported(file, origin.child_by_field_name("function")?)?;
    if method == "get_ciphers" && owner == "ssl.create_default_context" {
        return Some("ssl.SSLContext.get_ciphers".into());
    }
    Some(format!("{owner}.{method}"))
}

fn keyword_provided<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    keyword: &str,
) -> bool {
    match argument_at(call, usize::MAX, keyword, file.source) {
        Some(Argument::Value(_)) => true,
        Some(Argument::Omitted) => false,
        None => unpacked_keywords(file, call).is_some_and(|keys| keys.contains(keyword)),
    }
}

fn unpacked_keywords<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    call: Node<'tree>,
) -> Option<BTreeSet<&'source str>> {
    let args = call.child_by_field_name("arguments")?;
    let mut keys = BTreeSet::new();
    for argument in children(args).filter(|node| !node.is_extra()) {
        match argument.kind() {
            "list_splat" => return None,
            "keyword_argument" => {
                let key = text(argument.child_by_field_name("name")?, file.source);
                if !keys.insert(key) {
                    return None;
                }
            }
            "dictionary_splat" => {
                let value = children(argument).find(|node| !node.is_extra())?;
                let dictionary = file.bindings.private_dictionary(value, call.end_byte())?;
                for entry in children(dictionary).filter(|node| !node.is_extra()) {
                    let key = plain_string(entry.child_by_field_name("key")?, file.source)?;
                    if entry.kind() != "pair" || !keys.insert(key) {
                        return None;
                    }
                }
            }
            _ => {}
        }
    }
    Some(keys)
}

fn inspect_import<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    minimum: PythonMinimumVersion,
    findings: &mut Vec<AgentFinding>,
) {
    let module = node.child_by_field_name("module_name");
    let mut cursor = node.walk();
    for item in node.children_by_field_name("name", &mut cursor) {
        let name = if item.kind() == "aliased_import" {
            let Some(name) = item.child_by_field_name("name") else {
                continue;
            };
            name
        } else {
            item
        };
        let name = text(name, file.source).replace(char::is_whitespace, "");
        let api = match (
            module.map(|module| text(module, file.source)),
            name.as_str(),
        ) {
            (None, "importlib.resources") | (Some("importlib"), "resources") => {
                "importlib.resources"
            }
            (Some("importlib.abc"), "ResourceReader") => RESOURCE_READER.api,
            (Some("importlib.util"), "source_hash") => SOURCE_HASH.api,
            _ => continue,
        };
        if !calls::local_module(file.project, file.path, api) {
            findings.extend(finding(file, item, &Requirement::call(api, V37), minimum));
        }
    }
}

fn finding<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    rule: &Requirement,
    minimum: PythonMinimumVersion,
) -> Option<AgentFinding> {
    if guarded(file, node, rule) {
        return None;
    }
    let feature = match rule.keyword {
        Some(keyword) => format!("The {keyword} argument to {}", rule.api),
        None => rule.api.into(),
    };
    let mut finding = RULE.finding(location(file.path, node, file.source), Vec::new());
    let minimum = String::from(minimum);
    let required = String::from(rule.version);
    finding.message = format!("{feature} requires Python {required} or later. The repository supports Python {minimum}. {}", RULE.message);
    Some(finding)
}

fn guarded<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>, rule: &Requirement) -> bool {
    let mut child = node;
    while let Some(parent) = child.parent() {
        if matches!(
            parent.kind(),
            "function_definition" | "lambda" | "class_definition"
        ) {
            return false;
        }
        if matches!(parent.kind(), "if_statement" | "elif_clause") {
            let taken = if parent.child_by_field_name("consequence") == Some(child) {
                Some(true)
            } else if child.kind() == "else_clause" {
                Some(false)
            } else {
                None
            };
            if let (Some(taken), Some(condition)) = (taken, parent.child_by_field_name("condition"))
            {
                let condition = unparenthesized(condition);
                if version_guard(file, condition, rule.version, taken, 32)
                    || (taken
                        && rule.keyword.is_none()
                        && attribute_guard(file, condition, rule.api, node))
                {
                    return true;
                }
            }
        }
        child = parent;
    }
    false
}

fn version_guard<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    minimum: PythonMinimumVersion,
    taken: bool,
    depth: usize,
) -> bool {
    let Some(remaining) = depth.checked_sub(1) else {
        return false;
    };
    let node = unparenthesized(node);
    if node.kind() == "boolean_operator" {
        let test = |field| {
            node.child_by_field_name(field)
                .is_some_and(|branch| version_guard(file, branch, minimum, taken, remaining))
        };
        let operator = node
            .child_by_field_name("operator")
            .map(|operator| operator.kind());
        return match (operator, taken) {
            (Some("and"), true) | (Some("or"), false) => test("left") || test("right"),
            (Some("or"), true) | (Some("and"), false) => test("left") && test("right"),
            _ => false,
        };
    }
    comparison_minimum(file, node, taken).is_some_and(|version| version >= minimum)
}

fn comparison_minimum<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    taken: bool,
) -> Option<PythonMinimumVersion> {
    let (left, operator, right) = conditions::binary(node)?;
    let (reference, version) = match (taken, operator) {
        (true, ">=" | ">") | (false, "<=" | "<") => (left, right),
        (true, "<=" | "<") | (false, ">=" | ">") => (right, left),
        _ => return None,
    };
    let version = unparenthesized(version);
    if !is_version_reference(file, unparenthesized(reference)) || version.kind() != "tuple" {
        return None;
    }
    let mut numbers = children(version).filter(|part| !part.is_extra());
    let major = u16::try_from(integer_literal(numbers.next()?, file.source)?).ok()?;
    let minor = u16::try_from(integer_literal(numbers.next()?, file.source)?).ok()?;
    numbers
        .all(|part| integer_literal(part, file.source).is_some())
        .then_some(PythonMinimumVersion(major, minor))
}

fn is_version_reference<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> bool {
    if node.kind() != "subscript" {
        return imported(file, node).as_deref() == Some("sys.version_info");
    }
    let mut cursor = node.walk();
    let mut indexes = node.children_by_field_name("subscript", &mut cursor);
    let Some(index) = indexes.next() else {
        return false;
    };
    indexes.next().is_none()
        && index.kind() == "slice"
        && matches!(
            text(index, file.source)
                .split_whitespace()
                .collect::<String>()
                .as_str(),
            ":2" | "0:2"
        )
        && node
            .child_by_field_name("value")
            .is_some_and(|owner| imported(file, owner).as_deref() == Some("sys.version_info"))
}

fn attribute_guard<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    api: &str,
    guarded: Node<'tree>,
) -> bool {
    let Some((owner, feature)) = api.rsplit_once('.') else {
        return false;
    };
    let Some(target) = node
        .child_by_field_name("function")
        .and_then(|target| file.bindings.resolve(target))
    else {
        return false;
    };
    if target.name != "hasattr" || target.import.is_some() {
        return false;
    }
    let (Some(Argument::Value(object)), Some(Argument::Value(attribute))) = (
        argument_at(node, 0, "", file.source),
        argument_at(node, 1, "", file.source),
    ) else {
        return false;
    };
    if plain_string(attribute, file.source) != Some(feature) {
        return false;
    }
    if imported(file, object).as_deref() == Some(owner) {
        return true;
    }
    let Some(receiver) = guarded
        .child_by_field_name("function")
        .map(unparenthesized)
        .and_then(|function| function.child_by_field_name("object"))
    else {
        return false;
    };
    let guard_value = static_value(&file.bindings, object).0;
    let receiver_value = static_value(&file.bindings, receiver).0;
    guard_value == receiver_value
        || imported(file, guard_value)
            .is_some_and(|name| imported(file, receiver_value).as_deref() == Some(name.as_str()))
}
