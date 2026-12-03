use autoreview_schema::artifact_config::PythonMinimumVersion;
use tree_sitter::Node;

use super::arguments::{argument_at, integer_literal, plain_string, Argument};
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
    Requirement::call("importlib.util.source_hash", V37),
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
                let Some(api) = call_api(file, node) else {
                    continue;
                };
                if let Some(rule) = CALLS.iter().find(|rule| {
                    rule.api == api
                        && minimum < rule.version
                        && rule.keyword.is_none_or(|keyword| {
                            matches!(
                                argument_at(node, usize::MAX, keyword, file.source),
                                Some(Argument::Value(_))
                            )
                        })
                }) {
                    findings.extend(finding(file, node, rule, minimum));
                }
            }
            "import_statement" | "import_from_statement" => {
                inspect_import(file, node, minimum, findings);
            }
            _ => {}
        }
    }
}

pub(super) fn imported<'tree>(file: &PythonBindings<'_, 'tree>, expression: Node<'tree>) -> Option<String> {
    let target = file.bindings.resolve_aliases(expression)?;
    (target.import.is_some() && !calls::local_module(file.project, file.path, &target.name))
        .then_some(target.name)
}

fn call_api<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> Option<String> {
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
    let (origin, _) = file
        .bindings
        .call_origin(callee.child_by_field_name("object")?)?;
    let owner = imported(file, origin.child_by_field_name("function")?)?;
    Some(format!("{owner}.{method}"))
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
            (Some("importlib.abc"), "ResourceReader") => "importlib.abc.ResourceReader",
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
        if matches!(parent.kind(), "if_statement" | "elif_clause")
            && parent.child_by_field_name("consequence") == Some(child)
            && parent
                .child_by_field_name("condition")
                .is_some_and(|condition| {
                    let condition = unparenthesized(condition);
                    version_guard(file, condition).is_some_and(|version| version >= rule.version)
                        || (rule.keyword.is_none() && attribute_guard(file, condition, rule.api))
                })
        {
            return true;
        }
        child = parent;
    }
    false
}

fn version_guard<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
) -> Option<PythonMinimumVersion> {
    let (left, operator, right) = conditions::binary(node)?;
    if !matches!(operator, ">=" | ">")
        || imported(file, left).as_deref() != Some("sys.version_info")
        || right.kind() != "tuple"
    {
        return None;
    }
    let mut numbers = children(right).filter(|part| !part.is_extra());
    let major = u16::try_from(integer_literal(numbers.next()?, file.source)?).ok()?;
    let minor = u16::try_from(integer_literal(numbers.next()?, file.source)?).ok()?;
    numbers
        .all(|part| integer_literal(part, file.source).is_some())
        .then_some(PythonMinimumVersion(major, minor))
}

fn attribute_guard<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>, api: &str) -> bool {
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
    imported(file, object).as_deref() == Some(owner)
        && plain_string(attribute, file.source) == Some(feature)
}
