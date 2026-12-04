use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};

use anyhow::{Context, Result};
use autoreview_langsupport::{language_for_path, parser_for, Language};
use autoreview_schema::{
    artifact_config::{OcamlInputSecurityScope, OcamlPortabilityScope},
    AgentFinding, AnalysisCoverageIssue,
};
use tree_sitter::Node;

use super::artifact_policy::{match_policy_paths, read_snapshot_file, source_lines, Rule};
use super::framework_checks::{children, descendants, text};

mod dune;
mod mutex;
mod pervasives;
mod portability;
mod reraise;
mod stdlib_security;
mod stdlib_bindings;
mod source_policy;

const TOOL: &str = "autoreview-ocaml";
const BOOLEAN: Rule = Rule {
    id: "ocaml-comparison-equivalent-to-boolean",
    category: "correctness",
    subcategory: "logic.boolean",
    tool: TOOL,
    title: "Comparison is equivalent to its Boolean operand",
    reference: "https://ocaml.org/manual/5.3/expr.html",
    enabled_by: "OCaml source",
};
const NEGATION: Rule = Rule {
    id: "ocaml-comparison-equivalent-to-negation",
    title: "Comparison is equivalent to negating its Boolean operand",
    ..BOOLEAN
};
const SELF_EQUALITY: Rule = Rule {
    id: "ocaml-integer-self-equality",
    title: "Identical integer operands make this equality always true",
    ..BOOLEAN
};
const SELF_COMPARE: Rule = Rule {
    id: "ocaml-integer-self-compare",
    title: "Comparing an integer expression with itself always returns zero",
    ..BOOLEAN
};
const LIST_EMPTINESS: Rule = Rule {
    id: "ocaml-list-length-used-for-emptiness",
    category: "performance",
    subcategory: "performance.collections",
    title: "List length is computed only to test emptiness",
    reference: "https://ocaml.org/manual/5.3/api/List.html",
    ..BOOLEAN
};
const REDUNDANT_SPRINTF: Rule = Rule {
    id: "ocaml-redundant-sprintf",
    category: "performance",
    subcategory: "performance.string-formatting",
    title: "Printf.sprintf performs no formatting",
    reference: "https://ocaml.org/manual/5.3/api/Stdlib.Printf.html",
    ..BOOLEAN
};
const NAMED_STR_SLICE: Rule = Rule {
    id: "ocaml-string-sub-has-str-helper",
    category: "maintainability",
    subcategory: "maintainability.string-slicing",
    title: "An existing Str library helper expresses this byte slice",
    reference: "https://github.com/ocaml/ocaml/blob/5.3/otherlibs/str/str.ml",
    ..BOOLEAN
};
const FIND_WITHOUT_HANDLER: Rule = Rule {
    id: "ocaml-find-without-not-found-handler",
    category: "maintainability",
    subcategory: "maintainability.error-handling",
    title: "Lookup has no definite local Not_found handler",
    reference: "https://ocaml.org/manual/5.4/api/Hashtbl.html",
    ..BOOLEAN
};
const UNIT_ELSE: Rule = Rule {
    id: "ocaml-useless-unit-else",
    title: "Explicit unit else branch is redundant",
    ..BOOLEAN
};
const UNIT_THEN: Rule = Rule {
    id: "ocaml-if-with-unit-then",
    title: "Only the else branch performs work",
    ..BOOLEAN
};
const SAME_BRANCHES: Rule = Rule {
    id: "ocaml-if-with-identical-branches",
    title: "Both if branches contain the same expression",
    ..BOOLEAN
};
const IDENTITY_LET: Rule = Rule {
    id: "ocaml-let-returns-bound-value",
    subcategory: "language.local-binding",
    title: "Local let immediately returns the bound value",
    ..BOOLEAN
};
const INCREMENT: Rule = Rule {
    id: "ocaml-reference-increment",
    subcategory: "language.reference",
    title: "Reference update increments the same value",
    ..BOOLEAN
};
const DECREMENT: Rule = Rule {
    id: "ocaml-reference-decrement",
    title: "Reference update decrements the same value",
    ..INCREMENT
};

pub(super) const RULES: [&Rule; 22] = [
    &BOOLEAN,
    &NEGATION,
    &SELF_EQUALITY,
    &SELF_COMPARE,
    &LIST_EMPTINESS,
    &REDUNDANT_SPRINTF,
    &NAMED_STR_SLICE,
    &FIND_WITHOUT_HANDLER,
    &mutex::EXCEPTION_UNSAFE,
    &reraise::ALIASED_RAISE,
    &pervasives::DEPRECATED,
    &UNIT_ELSE,
    &UNIT_THEN,
    &SAME_BRANCHES,
    &IDENTITY_LET,
    &INCREMENT,
    &DECREMENT,
    &stdlib_security::TEMP_FILE_REOPEN,
    &stdlib_security::UNRANDOMIZED_HASHTABLE,
    &portability::RULE,
    &source_policy::INPUT_SECURITY,
    &source_policy::STRUCTURAL_EQUALITY,
];

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn is_target(path: &str) -> bool {
    grammar(path).is_some()
}

fn grammar(path: &str) -> Option<Language> {
    language_for_path(Path::new(path))
        .filter(|language| matches!(language, Language::Ocaml | Language::OcamlInterface))
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    run_with_config(root, paths, &[])
}

pub fn run_with_config(
    root: &Path,
    paths: &[String],
    portability_scopes: &[OcamlPortabilityScope],
) -> Result<Review> {
    run_with_policies(root, paths, portability_scopes, &[], &[])
}

pub fn run_with_policies(
    root: &Path,
    paths: &[String],
    portability_scopes: &[OcamlPortabilityScope],
    security_scopes: &[OcamlInputSecurityScope],
    structural_equality_paths: &[String],
) -> Result<Review> {
    let mut files = paths
        .iter()
        .filter_map(|path| grammar(path).map(|language| (path, language)))
        .peekable();
    let mut result = Review::default();
    if files.peek().is_none() {
        return Ok(result);
    }
    let root = root.canonicalize()?;
    let mut implementation = None;
    let mut interface = None;
    let mut compiler_targets = HashMap::new();
    let mut str_targets = HashMap::new();
    let compiled_portability: Vec<_> = portability_scopes
        .iter()
        .map(|scope| (
            match_policy_paths(&scope.paths, &portability::RULE, &mut result.coverage),
            &scope.checks,
        ))
        .collect();
    let compiled_security: Vec<_> = security_scopes
        .iter()
        .map(|scope| (
            match_policy_paths(&scope.paths, &source_policy::INPUT_SECURITY, &mut result.coverage),
            &scope.checks,
        ))
        .collect();
    let structural_equality = match_policy_paths(
        structural_equality_paths,
        &source_policy::STRUCTURAL_EQUALITY,
        &mut result.coverage,
    );
    for (path, language) in files {
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            result.coverage.push(issue(
                path,
                "read_failed",
                None,
                "Could not read OCaml source",
            ));
            continue;
        };
        let cache = if language == Language::Ocaml {
            &mut implementation
        } else {
            &mut interface
        };
        if cache.is_none() {
            *cache = parser_for(language);
        }
        let parser = cache.as_mut().context("could not load the OCaml grammar")?;
        let tree = parser.parse(&source, None);
        if let Some(tree) = tree.filter(|tree| !tree.root_node().has_error()) {
            let target = source.contains("Pervasives")
                && Path::new(path).parent().is_some_and(|directory| {
                    *compiler_targets
                        .entry(directory)
                        .or_insert_with(|| pervasives::has_modern_compiler(&root, directory))
                });
            let stdlib_available = (source.contains("Stdlib.Filename.temp_file")
                || source.contains("Stdlib.Hashtbl.create"))
                && Path::new(path).parent().is_some_and(|dir| {
                    !["stdlib.ml", "stdlib.mli", "Stdlib.ml", "Stdlib.mli"]
                        .iter()
                        .any(|name| root.join(dir).join(name).is_file())
                });
            let (str_linked, slice_modules_shadowed) = if source.contains("String.sub") {
                let directory = Path::new(path).parent().unwrap_or(Path::new(""));
                *str_targets.entry(directory).or_insert_with(|| {
                    let absolute_directory = root.join(directory);
                    let shadowed = [["str", "Str"], ["string", "String"], ["stdlib", "Stdlib"]]
                        .into_iter()
                        .any(|names| stdlib_bindings::sibling_module(&absolute_directory, names));
                    (!shadowed && dune::links_str(&root, directory), shadowed)
                })
            } else {
                (false, false)
            };
            inspect(
                path,
                &source,
                tree.root_node(),
                &mut result.findings,
                SourceContext {
                    pervasives_deprecated: target,
                    stdlib_available,
                    str_linked,
                    slice_modules_shadowed,
                },
            );
            if language == Language::Ocaml && !compiled_portability.is_empty() {
                let checks: BTreeSet<_> = compiled_portability.iter()
                    .filter(|(globs, _)| globs.is_match(path))
                    .flat_map(|(_, checks)| checks.iter().copied())
                    .collect();
                if !checks.is_empty() {
                    result.findings.extend(portability::inspect(&root, path, &source, tree.root_node(), &checks));
                }
            }
            if language == Language::Ocaml {
                let checks = source_policy::Checks {
                    input_security: compiled_security
                        .iter()
                        .filter(|(globs, _)| globs.is_match(path))
                        .flat_map(|(_, checks)| checks.iter().copied())
                        .collect(),
                    structural_equality: structural_equality.is_match(path),
                };
                if checks.structural_equality || !checks.input_security.is_empty() {
                    result.findings.extend(source_policy::inspect(
                        &root, path, &source, tree.root_node(), &checks,
                    ));
                }
            }
        } else {
            result.coverage.push(issue(
                path,
                "parse_failed",
                None,
                "Could not fully parse OCaml source",
            ));
        }
    }
    Ok(result)
}

fn issue(path: &str, reason: &str, line: Option<u32>, detail: &str) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.into()),
        line,
        rule: None,
        detail: format!("{detail} in {path}."),
    }
}

#[derive(Default)]
struct SourceContext {
    pervasives_deprecated: bool,
    stdlib_available: bool,
    str_linked: bool,
    slice_modules_shadowed: bool,
}

fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    findings: &mut Vec<AgentFinding>,
    context: SourceContext,
) {
    let mut reopened = false;
    let mut rebound = HashSet::new();
    let mut compare_rebound = false;
    let mut raise_rebound = false;
    let mut modules_rebound = HashSet::new();
    let mut recursive_values = HashSet::new();
    let mut uses_str = false;
    let mut not_found_rebound = false;
    for node in descendants(root) {
        match node.kind() {
            "open_module" | "include_module" | "local_open_expression" => reopened = true,
            "parenthesized_operator" => {
                rebound.extend(parts(node).map(|operator| text(operator, source)))
            }
            "value_name" | "value_pattern"
                if node
                    .parent()
                    .is_some_and(|parent| parent.kind() != "value_path") =>
            {
                compare_rebound |= text(node, source) == "compare";
                raise_rebound |= text(node, source) == "raise";
            }
            "field_name"
                if node
                    .parent()
                    .and_then(|path| path.parent())
                    .is_some_and(|parent| {
                        parent.kind() == "field_pattern"
                            && parent.child_by_field_name("pattern").is_none()
                    }) =>
            {
                compare_rebound |= text(node, source) == "compare";
                raise_rebound |= text(node, source) == "raise";
            }
            "module_name"
                if node
                    .parent()
                    .is_some_and(|parent| {
                        !matches!(parent.kind(), "module_path" | "extended_module_path")
                    }) =>
            {
                modules_rebound.insert(text(node, source));
            }
            "value_definition" => recursive_values.extend(recursive_bindings(node, source)),
            "constructor_declaration"
                if parts(node).next().is_some_and(|name| {
                    name.kind() == "constructor_name" && text(name, source) == "Not_found"
                }) =>
            {
                not_found_rebound = true
            }
            "value_path"
                if matches!(
                    text(node, source),
                    "Str.regexp"
                        | "Str.regexp_case_fold"
                        | "Str.string_match"
                        | "Str.global_replace"
                        | "Str.split"
                        | "Str.first_chars"
                        | "Str.last_chars"
                        | "Str.string_after"
                ) && !within_extension(node) =>
            {
                uses_str = true;
            }
            _ => {}
        }
    }
    if context.stdlib_available && !reopened && !modules_rebound.contains("Stdlib") {
        stdlib_security::inspect(path, source, root, findings);
    }
    let standard =
        |operators: &[&str]| !reopened && operators.iter().all(|op| !rebound.contains(op));
    let compare = standard(&["=", "==", "!=", "<>"]);
    let structural_equality = standard(&["="]);
    let str_available = (uses_str || context.str_linked)
        && !context.slice_modules_shadowed
        && !modules_rebound.contains("Str");
    let standard_subtraction = standard(&["-"]);
    let update = standard(&[":=", "!", "+", "-"]);
    let integer_operators = ["+", "-", "*"].map(|operator| (operator, standard(&[operator])));
    let standard_pervasives = context.pervasives_deprecated
        && !reopened
        && !modules_rebound.contains("Pervasives")
        && !modules_rebound.contains("Stdlib");
    for node in descendants(root) {
        let hit = match node.kind() {
            "if_expression" => conditional(node, source),
            "let_expression" => identity_let(node, source),
            "value_path" | "constructor_path" | "type_constructor_path"
                if standard_pervasives =>
            {
                pervasives::deprecated_reference(node, source)
            }
            "application_expression" if !reopened => integer_compare(
                node,
                source,
                compare_rebound,
                &modules_rebound,
                &integer_operators,
            )
            .or_else(|| redundant_sprintf(node, source, &modules_rebound))
            .or_else(|| find_without_handler(node, source, &modules_rebound, not_found_rebound))
            .or_else(|| mutex::unprotected_lock(node, source, root, &modules_rebound))
            .or_else(|| {
                (!raise_rebound)
                    .then(|| reraise::aliased_raise(node, source))
                    .flatten()
            })
            .or_else(|| {
                if str_available {
                    named_str_slice(node, source, &modules_rebound, standard_subtraction)
                } else {
                    None
                }
            }),
            "infix_expression" => {
                let self_equality = structural_equality
                    .then(|| integer_equality(node, source, &integer_operators))
                    .flatten();
                let comparison = if compare {
                    boolean_comparison(node, source)
                } else {
                    None
                };
                let emptiness =
                    list_emptiness(node, source, standard, &modules_rebound, &recursive_values);
                self_equality.or(comparison).or(emptiness).or_else(|| {
                    if update {
                        reference_update(node, source)
                    } else {
                        None
                    }
                })
            }
            _ => None,
        };
        if let Some((rule, message)) = hit {
            if within_extension(node) {
                continue;
            }
            let snippet = text(node, source).lines().next().unwrap_or_default();
            findings.push(rule.finding(
                path,
                source_lines(source, &node.byte_range()),
                snippet,
                message.into(),
            ));
        }
    }
}

type Hit = (&'static Rule, &'static str);

fn find_without_handler(
    node: Node<'_>,
    source: &str,
    modules_rebound: &HashSet<&str>,
    not_found_rebound: bool,
) -> Option<Hit> {
    let function = strip_parentheses(node.child_by_field_name("function")?);
    let (module, is_list) = match text(function, source) {
        "List.find" => ("List", true),
        "Hashtbl.find" => ("Hashtbl", false),
        "Stdlib.List.find" => ("Stdlib", true),
        "Stdlib.Hashtbl.find" => ("Stdlib", false),
        _ => return None,
    };
    if modules_rebound.contains(module) {
        return None;
    }
    let mut cursor = node.walk();
    let mut args = node
        .children_by_field_name("argument", &mut cursor)
        .map(strip_parentheses);
    let (first, second) = (args.next()?, args.next()?);
    if [first, second]
        .iter()
        .any(|arg| arg.kind() == "labeled_argument")
        || (is_list
            && matches!(
                first.kind(),
                "number"
                    | "character"
                    | "boolean"
                    | "string"
                    | "quoted_string"
                    | "unit"
                    | "empty_list"
            ))
    {
        return None;
    }
    let mut child = node;
    while let Some(parent) = child.parent() {
        match parent.kind() {
            "fun_expression" | "function_expression" if !immediately_applied(parent, source) => {
                break
            }
            "lazy_expression" | "method_definition" | "functor" | "class_function" => break,
            "let_binding" if parts(parent).any(|part| part.kind() == "parameter") => break,
            "try_expression" | "match_expression"
                if parent.child_by_field_name("expression") == Some(child) =>
            {
                let match_exception = parent.kind() == "match_expression";
                if match_exception && parts(parent).any(|part| part.kind() == "match_operator") {
                    child = parent;
                    continue;
                }
                if parts(parent)
                    .filter(|case| case.kind() == "match_case")
                    .any(|case| {
                        parts(case)
                            .find(|part| part.kind() == "guard")
                            .is_none_or(|guard| {
                                parts(guard).next().is_some_and(|expr| {
                                    let expr = strip_parentheses(expr);
                                    expr.kind() == "boolean" && text(expr, source) == "true"
                                })
                            })
                            && case
                                .child_by_field_name("body")
                                .is_some_and(|body| body.kind() != "refutation_case")
                            && case.child_by_field_name("pattern").is_some_and(|pattern| {
                                catches_not_found(
                                    pattern,
                                    source,
                                    match_exception,
                                    not_found_rebound,
                                    modules_rebound.contains("Stdlib"),
                                    32,
                                )
                            })
                    })
                {
                    return None;
                }
            }
            _ => {}
        }
        child = parent;
    }
    Some((&FIND_WITHOUT_HANDLER,
        "A missing entry can raise Not_found here. Consider handling absence locally if propagation is unintended."))
}

fn immediately_applied(function: Node<'_>, source: &str) -> bool {
    let parameters = if function.kind() == "function_expression" {
        1
    } else {
        let mut count = 0;
        for parameter in parts(function).filter(|part| part.kind() == "parameter") {
            if text(parameter, source).starts_with(['~', '?']) {
                return false;
            }
            count += 1;
        }
        count
    };
    let mut callee = function;
    while let Some(parent) = callee
        .parent()
        .filter(|parent| parent.kind() == "parenthesized_expression")
    {
        callee = parent;
    }
    let Some(call) = callee.parent().filter(|parent| {
        parent.kind() == "application_expression"
            && parent.child_by_field_name("function") == Some(callee)
    }) else {
        return false;
    };
    parameters > 0
        && call
            .children_by_field_name("argument", &mut call.walk())
            .take_while(|argument| argument.kind() != "labeled_argument")
            .count()
            >= parameters
}

fn catches_not_found(
    pattern: Node<'_>,
    source: &str,
    needs_exception_pattern: bool,
    not_found_rebound: bool,
    stdlib_rebound: bool,
    fuel: u8,
) -> bool {
    if fuel == 0 {
        return false;
    }
    let catches = |child, needs_exception_pattern| {
        catches_not_found(
            child,
            source,
            needs_exception_pattern,
            not_found_rebound,
            stdlib_rebound,
            fuel - 1,
        )
    };
    match pattern.kind() {
        "exception_pattern" if needs_exception_pattern => pattern
            .child_by_field_name("pattern")
            .is_some_and(|part| catches(part, false)),
        "parenthesized_pattern" => parts(pattern)
            .next()
            .is_some_and(|part| catches(part, needs_exception_pattern)),
        "alias_pattern" | "typed_pattern" => pattern
            .child_by_field_name("pattern")
            .is_some_and(|part| catches(part, needs_exception_pattern)),
        "or_pattern" => parts(pattern).any(|part| catches(part, needs_exception_pattern)),
        "any_pattern" | "value_pattern" if !needs_exception_pattern => true,
        "constructor_path" if !needs_exception_pattern => match text(pattern, source) {
            "Not_found" => !not_found_rebound,
            "Stdlib.Not_found" => !stdlib_rebound,
            _ => false,
        },
        _ => false,
    }
}

fn named_str_slice(
    node: Node<'_>,
    source: &str,
    modules_rebound: &HashSet<&str>,
    standard_subtraction: bool,
) -> Option<Hit> {
    let trusted_string = |function: Node<'_>, member: &str| {
        let name = text(strip_parentheses(function), source);
        let (module, name) = name.rsplit_once('.').unwrap_or_default();
        name == member
            && match module {
                "String" => !modules_rebound.contains("String"),
                "Stdlib.String" => !modules_rebound.contains("Stdlib"),
                _ => false,
            }
    };
    if !trusted_string(node.child_by_field_name("function")?, "sub") {
        return None;
    }
    let mut cursor = node.walk();
    let mut args = node
        .children_by_field_name("argument", &mut cursor)
        .map(strip_parentheses);
    let (input, start, size) = (args.next()?, args.next()?, args.next()?);
    if args.next().is_some()
        || [input, start, size]
            .iter()
            .any(|arg| arg.kind() == "labeled_argument")
    {
        return None;
    }
    if start.kind() == "number" && text(start, source) == "0" {
        return Some((
            &NAMED_STR_SLICE,
            "Consider Str.first_chars for the same byte prefix.",
        ));
    }
    if !standard_subtraction {
        return None;
    }
    let matches_remaining = |expression: Node<'_>, n: Node<'_>| -> Option<()> {
        if expression.kind() != "infix_expression" || field(expression, "operator", source)? != "-"
        {
            return None;
        }
        let len = strip_parentheses(expression.child_by_field_name("left")?);
        if len.kind() != "application_expression"
            || !trusted_string(len.child_by_field_name("function")?, "length")
        {
            return None;
        }
        let mut cursor = len.walk();
        let mut args = len.children_by_field_name("argument", &mut cursor);
        let repeated = strip_parentheses(args.next()?);
        let offset = strip_parentheses(expression.child_by_field_name("right")?);
        let stable_offset = simple_value(n).is_some()
            || (n.kind() == "number"
                && text(n, source)
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'_'));
        (args.next().is_none()
            && simple_value(input).is_some()
            && simple_value(repeated).is_some()
            && stable_offset
            && n.kind() == offset.kind()
            && !text(input, source).starts_with("__")
            && !text(n, source).starts_with("__")
            && text(input, source) == text(repeated, source)
            && text(n, source) == text(offset, source))
        .then_some(())
    };
    if matches_remaining(size, start).is_some() {
        Some((
            &NAMED_STR_SLICE,
            "Consider Str.string_after for the same byte suffix.",
        ))
    } else if matches_remaining(start, size).is_some() {
        Some((
            &NAMED_STR_SLICE,
            "Consider Str.last_chars for the same trailing bytes.",
        ))
    } else {
        None
    }
}

fn redundant_sprintf(node: Node<'_>, source: &str, modules_rebound: &HashSet<&str>) -> Option<Hit> {
    let function = strip_parentheses(node.child_by_field_name("function")?);
    match text(function, source) {
        "Printf.sprintf" if !modules_rebound.contains("Printf") => {}
        "Stdlib.Printf.sprintf" if !modules_rebound.contains("Stdlib") => {}
        _ => return None,
    }
    let mut cursor = node.walk();
    let mut arguments = node.children_by_field_name("argument", &mut cursor);
    let format = strip_parentheses(arguments.next()?);
    let literal = match format.kind() {
        "string" => {
            let literal = text(format, source).strip_prefix('"')?.strip_suffix('"')?;
            // A numeric escape can introduce a format directive.
            if literal.contains('\\') {
                return None;
            }
            literal
        }
        "quoted_string" => parts(format)
            .next()
            .map_or("", |content| text(content, source)),
        _ => return None,
    };
    match arguments.next() {
        None if !literal.contains('%') => Some((
            &REDUNDANT_SPRINTF,
            "Consider using the string literal directly if only its contents matter.",
        )),
        Some(argument)
            if literal == "%s"
                && argument.kind() != "labeled_argument"
                && arguments.next().is_none() =>
        {
            Some((
                &REDUNDANT_SPRINTF,
                "Consider using the string argument directly if only its contents matter.",
            ))
        }
        _ => None,
    }
}

fn recursive_bindings<'a>(definition: Node<'_>, source: &'a str) -> Vec<&'a str> {
    if !definition
        .children(&mut definition.walk())
        .any(|child| child.kind() == "rec")
    {
        return Vec::new();
    }
    parts(definition)
        .filter(|binding| binding.kind() == "let_binding" && parts(*binding).count() == 2)
        .filter_map(|binding| binding.child_by_field_name("pattern"))
        .filter(|binding| binding.kind() == "value_name")
        .map(|binding| text(binding, source))
        .collect()
}

fn list_emptiness(
    node: Node<'_>,
    source: &str,
    standard: impl Fn(&[&str]) -> bool,
    modules_rebound: &HashSet<&str>,
    recursive_values: &HashSet<&str>,
) -> Option<Hit> {
    let operator = field(node, "operator", source)?;
    if !matches!(operator, "=" | "<>" | ">" | "<" | "<=" | ">=") || !standard(&[operator]) {
        return None;
    }
    let left = strip_parentheses(node.child_by_field_name("left")?);
    let right = strip_parentheses(node.child_by_field_name("right")?);
    let zero = |value: Node<'_>| value.kind() == "number" && text(value, source) == "0";
    let call = if zero(right) && matches!(operator, "=" | "<>" | ">" | "<=") {
        left
    } else if zero(left) && matches!(operator, "=" | "<>" | "<" | ">=") {
        right
    } else {
        return None;
    };
    if call.kind() != "application_expression" {
        return None;
    }
    let callee = strip_parentheses(call.child_by_field_name("function")?);
    match text(callee, source) {
        "List.length" if !modules_rebound.contains("List") => {}
        "Stdlib.List.length" if !modules_rebound.contains("Stdlib") => {}
        _ => return None,
    }
    let mut cursor = call.walk();
    let mut arguments = call.children_by_field_name("argument", &mut cursor);
    let input = arguments.next()?;
    if arguments.next().is_some()
        || descendants(input).any(|part| {
            simple_value(part).is_some_and(|name| recursive_values.contains(text(name, source)))
        })
    {
        return None;
    }
    Some((
        &LIST_EMPTINESS,
        "For finite lists, test emptiness directly to avoid traversing the list.",
    ))
}

type IntegerOperators = [(&'static str, bool); 3];

fn integer_compare(
    node: Node<'_>,
    source: &str,
    compare_rebound: bool,
    modules_rebound: &HashSet<&str>,
    operators: &IntegerOperators,
) -> Option<Hit> {
    let function = strip_parentheses(node.child_by_field_name("function")?);
    if function.kind() != "value_path" {
        return None;
    }
    let statically_integer = match text(function, source) {
        "compare" if !compare_rebound => false,
        "Stdlib.compare" if !modules_rebound.contains("Stdlib") => false,
        "Int.compare" if !modules_rebound.contains("Int") => true,
        "Stdlib.Int.compare" if !modules_rebound.contains("Stdlib") => true,
        _ => return None,
    };
    let mut cursor = node.walk();
    let mut args = node.children_by_field_name("argument", &mut cursor);
    let (left, right) = (args.next()?, args.next()?);
    (args.next().is_none()
        && same_pure_integer(left, right, source, operators, statically_integer, 12))
    .then_some((
        &SELF_COMPARE,
        "Verify which integers this comparison should compare.",
    ))
}

fn integer_equality(node: Node<'_>, source: &str, operators: &IntegerOperators) -> Option<Hit> {
    if field(node, "operator", source)? != "=" {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    same_pure_integer(left, right, source, operators, false, 12).then_some((
        &SELF_EQUALITY,
        "Verify which integers this equality should compare.",
    ))
}

fn same_pure_integer(
    left: Node<'_>,
    right: Node<'_>,
    source: &str,
    operators: &IntegerOperators,
    statically_integer: bool,
    remaining: u8,
) -> bool {
    let (left, right) = (strip_parentheses(left), strip_parentheses(right));
    if remaining == 0 || left.kind() != right.kind() {
        return false;
    }
    let same_text = || text(left, source) == text(right, source);
    match left.kind() {
        "number" => {
            same_text()
                && text(left, source)
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'_')
        }
        "value_path" if statically_integer => {
            simple_value(left).is_some_and(|name| !text(name, source).starts_with("__"))
                && simple_value(right).is_some()
                && same_text()
        }
        "infix_expression" => {
            let operator = field(left, "operator", source);
            operator == field(right, "operator", source)
                && operators
                    .iter()
                    .any(|(known, enabled)| *enabled && Some(*known) == operator)
                && ["left", "right"].into_iter().all(|side| {
                    left.child_by_field_name(side)
                        .zip(right.child_by_field_name(side))
                        .is_some_and(|(a, b)| {
                            same_pure_integer(a, b, source, operators, true, remaining - 1)
                        })
                })
        }
        _ => false,
    }
}

fn application(node: Node<'_>) -> Option<(Node<'_>, Vec<Node<'_>>)> {
    if node.kind() != "application_expression" {
        return None;
    }
    let function = strip_parentheses(node.child_by_field_name("function")?);
    let mut cursor = node.walk();
    let arguments = node
        .children_by_field_name("argument", &mut cursor)
        .map(strip_parentheses)
        .collect();
    Some((function, arguments))
}

fn strip_parentheses(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.child_by_field_name("expression") else {
            break;
        };
        node = inner;
    }
    node
}

fn boolean_comparison(node: Node<'_>, source: &str) -> Option<Hit> {
    let right = node.child_by_field_name("right")?;
    if right.kind() != "boolean" {
        return None;
    }
    match (field(node, "operator", source)?, text(right, source)) {
        ("=" | "==", "true") | ("!=" | "<>", "false") => {
            Some((&BOOLEAN, "Use the Boolean expression directly."))
        }
        ("=" | "==", "false") | ("!=" | "<>", "true") => {
            Some((&NEGATION, "Use the negation of the Boolean expression."))
        }
        _ => None,
    }
}

fn conditional(node: Node<'_>, source: &str) -> Option<Hit> {
    let branch = |kind| {
        parts(node)
            .find(|child| child.kind() == kind)?
            .child_by_field_name("expression")
    };
    let yes = branch("then_clause")?;
    let no = branch("else_clause")?;
    if text(yes, source) == text(no, source) {
        if descendants(yes).any(|part| {
            part.kind() == "value_name"
                && matches!(
                    text(part, source),
                    "__LINE__"
                        | "__LINE_OF__"
                        | "__LOC__"
                        | "__LOC_OF__"
                        | "__POS__"
                        | "__POS_OF__"
                )
        }) {
            return None;
        }
        return Some((&SAME_BRANCHES, "Consider factoring out the shared expression. Preserve evaluation of the condition if it can have effects or fail."));
    }
    match (yes.kind(), no.kind()) {
        (_, "unit") => Some((&UNIT_ELSE, "Omit the explicit else () branch.")),
        ("unit", _) => Some((
            &UNIT_THEN,
            "Consider negating the condition and putting the work in the then branch.",
        )),
        _ => None,
    }
}

fn identity_let(node: Node<'_>, source: &str) -> Option<Hit> {
    let mut expression = parts(node);
    let definition = expression.next()?;
    let body = expression.next()?;
    if expression.next().is_some()
        || definition.kind() != "value_definition"
        || definition.child(0)?.kind() != "let"
    {
        return None;
    }
    let mut cursor = definition.walk();
    if definition
        .children(&mut cursor)
        .any(|child| child.kind() == "rec")
    {
        return None;
    }
    let mut definitions = parts(definition);
    let binding = definitions.next()?;
    if definitions.next().is_some()
        || binding.kind() != "let_binding"
        || parts(binding).count() != 2
    {
        return None;
    }
    let declared = binding.child_by_field_name("pattern")?;
    let used = simple_value(body)?;
    (declared.kind() == "value_name" && text(declared, source) == text(used, source)).then_some((
        &IDENTITY_LET,
        "Consider using the bound expression directly if its type and evaluation are preserved.",
    ))
}

fn reference_update(node: Node<'_>, source: &str) -> Option<Hit> {
    if field(node, "operator", source)? != ":=" {
        return None;
    }
    let target = simple_value(node.child_by_field_name("left")?)?;
    let rhs = node.child_by_field_name("right")?;
    if rhs.kind() != "infix_expression" || field(rhs, "right", source)? != "1" {
        return None;
    }
    let read = rhs.child_by_field_name("left")?;
    if read.kind() != "prefix_expression" || field(read, "operator", source)? != "!" {
        return None;
    }
    let input = simple_value(read.child_by_field_name("expression")?)?;
    if text(input, source) != text(target, source) {
        return None;
    }
    match field(rhs, "operator", source)? {
        "+" => Some((
            &INCREMENT,
            "Consider the standard-library incr on the same reference.",
        )),
        "-" => Some((
            &DECREMENT,
            "Consider the standard-library decr on the same reference.",
        )),
        _ => None,
    }
}

fn simple_value(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "value_path" {
        return None;
    }
    let mut segments = parts(node);
    let name = segments.next()?;
    (name.kind() == "value_name" && segments.next().is_none()).then_some(name)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|child| child.kind() != "comment")
}

fn within_extension(node: Node<'_>) -> bool {
    std::iter::successors(Some(node), Node::parent).any(|ancestor| {
        matches!(
            ancestor.kind(),
            "extension" | "item_extension" | "quoted_extension"
        ) || parts(ancestor).any(|part| part.kind() == "attribute_id")
    })
}

fn field<'source>(node: Node<'_>, name: &str, source: &'source str) -> Option<&'source str> {
    node.child_by_field_name(name)
        .map(|child| text(child, source))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_handlers_cover_only_executed_protected_expressions() {
        let source = r#"let direct p xs = List.find p xs (* expected *)
let wrong t = try Hashtbl.find t 1 with Failure _ -> 0 (* expected *)
let guarded p xs = try List.find p xs with Not_found when false -> 0 (* expected *)
let true_guard p xs = try List.find p xs with Not_found when true -> 0
let handled p xs = try List.find p xs with Not_found -> 0
let handled_all t = try Hashtbl.find t 1 with _ -> 0
let match_handled t = match Hashtbl.find t 1 with v -> v | exception Not_found -> 0
let match_all t = match Hashtbl.find t 1 with v -> v | exception _ -> 0
let match_value t = match Hashtbl.find t 1 with _ -> 0 (* expected *)
let in_arm t = try 0 with Not_found -> Hashtbl.find t 1 (* expected *)
let nested t = try (try Hashtbl.find t 1 with Failure _ -> 0) with Not_found -> 0
let or_case t = try Hashtbl.find t 1 with (Not_found | Failure _) -> 0
let alias_case t = try Hashtbl.find t 1 with (Not_found as e) -> 0
let defer p xs = try (fun () -> List.find p xs) with Not_found -> (fun () -> 0) (* expected *)
let immediate p xs = try (fun () -> List.find p xs) () with Not_found -> 0
let local p xs = try (let f () = List.find p xs in f) with Not_found -> (fun () -> 0) (* expected *)
let delayed p xs = try lazy (List.find p xs) with Not_found -> lazy 0 (* expected *)
let partial p = List.find p
let invalid xs = List.find 1 xs
let opt p xs = List.find_opt p xs
"#;
        let shadow = r#"exception Not_found
let custom t = try Hashtbl.find t 1 with Not_found -> 0 (* expected *)
let standard t = try Hashtbl.find t 1 with Stdlib.Not_found -> 0
"#;
        let module_shadow = r#"module List = struct let find _ _ = 0 end
let local p xs = List.find p xs
let standard p xs = Stdlib.List.find p xs (* expected *)
"#;
        let mut parser = parser_for(Language::Ocaml).unwrap();
        for (name, input) in [
            ("source", source),
            ("shadow", shadow),
            ("module_shadow", module_shadow),
        ] {
            let tree = parser.parse(input, None).unwrap();
            assert!(!tree.root_node().has_error(), "{name}");
            let mut findings = Vec::new();
            inspect(
                "lookup.ml",
                input,
                tree.root_node(),
                &mut findings,
                SourceContext::default(),
            );
            let actual: Vec<_> = findings
                .iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(FIND_WITHOUT_HANDLER.id))
                .map(|hit| hit.location.range.start_line)
                .collect();
            let expected: Vec<_> = input
                .lines()
                .enumerate()
                .filter(|(_, line)| line.ends_with("(* expected *)"))
                .map(|(index, _)| index as u32 + 1)
                .collect();
            assert_eq!(actual, expected, "{name}");
        }
    }

    #[test]
    fn named_str_slices_require_existing_str_and_stable_repeated_operands() {
        let source = r#"let pattern = Str.regexp "x"
let prefix s n = String.sub s 0 n (* expected *)
let after s n = String.sub s n (String.length s - n) (* expected *)
let last s = Stdlib.String.sub s (String.length s - 20) 20 (* expected *)
let different s t n = String.sub s n (String.length t - n)
let offset s n m = String.sub s n (String.length s - m)
let repeated f n = String.sub (f ()) n (String.length (f ()) - n)
let repeated_offset s next = String.sub s (next ()) (String.length s - next ())
"#;
        let no_dependency = r#"let no s n = String.sub s 0 n
(* Str.regexp is mentioned only in this comment. *)
"#;
        let shadow_str = r#"module Str = struct let regexp x = x end
let pattern = Str.regexp "x"
let no s n = String.sub s 0 n
"#;
        let shadow_string = r#"module String = struct let sub _ _ _ = "fake" end
let pattern = Str.regexp "x"
let no s n = String.sub s 0 n
"#;
        let shadow_subtraction = r#"let ( - ) _ _ = 1
let pattern = Str.regexp "x"
let no s n = String.sub s n (String.length s - n)
let prefix s n = String.sub s 0 n (* expected *)
"#;
        let mut parser = parser_for(Language::Ocaml).unwrap();
        for (name, input) in [
            ("source", source),
            ("no_dependency", no_dependency),
            ("shadow_str", shadow_str),
            ("shadow_string", shadow_string),
            ("shadow_subtraction", shadow_subtraction),
        ] {
            let tree = parser.parse(input, None).unwrap();
            assert!(!tree.root_node().has_error(), "{name}");
            let mut findings = Vec::new();
            inspect(
                "slice.ml",
                input,
                tree.root_node(),
                &mut findings,
                SourceContext::default(),
            );
            let actual: Vec<_> = findings
                .into_iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(NAMED_STR_SLICE.id))
                .map(|hit| hit.location.range.start_line)
                .collect();
            let expected: Vec<_> = input
                .lines()
                .enumerate()
                .filter(|(_, line)| line.ends_with("(* expected *)"))
                .map(|(index, _)| index as u32 + 1)
                .collect();
            assert_eq!(actual, expected, "{name}");
        }
    }

    #[test]
    fn redundant_sprintf_requires_an_identity_format_and_standard_printf() {
        let source = r#"let literal = Printf.sprintf "hello" (* expected *)
let empty = Printf.sprintf "" (* expected *)
let tagged = Stdlib.Printf.sprintf {tag|hello|tag} (* expected *)
let one x = Printf.sprintf "%s" x (* expected *)
let effect f = Printf.sprintf {|%s|} (f ()) (* expected *)
let percent = Printf.sprintf "%%"
let escaped = Printf.sprintf "\037d" 1
let raw_percent = Printf.sprintf {|%%|}
let quoted x = Printf.sprintf "%S" x
let padded x = Printf.sprintf "%12s" x
let partial = Printf.sprintf "%s"
let combined x = Printf.sprintf "%s!" x
let other = Format.sprintf "same"
"#;
        let shadow = r#"module Printf = struct let sprintf _ = "different" end
let local = Printf.sprintf "hello"
"#;
        let opened = r#"open Alternate
let local = Printf.sprintf "hello"
"#;
        let mut parser = parser_for(Language::Ocaml).unwrap();
        for (name, input) in [("source", source), ("shadow", shadow), ("opened", opened)] {
            let tree = parser.parse(input, None).unwrap();
            assert!(!tree.root_node().has_error(), "{name}");
            let mut findings = Vec::new();
            inspect(
                "format.ml",
                input,
                tree.root_node(),
                &mut findings,
                SourceContext::default(),
            );
            let actual: Vec<_> = findings
                .into_iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(REDUNDANT_SPRINTF.id))
                .map(|hit| hit.location.range.start_line)
                .collect();
            let expected: Vec<_> = input
                .lines()
                .enumerate()
                .filter(|(_, line)| line.ends_with("(* expected *)"))
                .map(|(index, _)| index as u32 + 1)
                .collect();
            assert_eq!(actual, expected, "{name}");
        }
    }

    #[test]
    fn checks_comparisons_that_only_test_whether_a_list_is_empty() {
        let source = r#"let zero xs = List.length xs = 0 (* expected *)
let nonzero xs = List.length xs > 0 (* expected *)
let reversed xs = 0 < (List.length xs) (* expected *)
let nonpositive xs = Stdlib.List.length xs <= 0 (* expected *)
let different xs = 0 <> List.length xs (* expected *)
let function_elements = List.length [fun x -> x] > 0 (* expected *)
let eval_once make = List.length (make ()) = 0 (* expected *)
let rec cyclic = 1 :: cyclic
let cycle = List.length cyclic > 0
let other_threshold xs = List.length xs > 1
let always xs = List.length xs >= 0
let different_type xs = Array.length xs = 0
let already_bounded xs = List.compare_length_with xs 0 = 0
"#;
        let shadow_module = r#"module List = struct let length _ = 0 end
let custom xs = List.length xs > 0
let canonical xs = Stdlib.List.length xs > 0 (* expected *)
"#;
        let shadow_operator = r#"let ( > ) _ _ = false
let custom xs = List.length xs > 0
let canonical xs = List.length xs = 0 (* expected *)
"#;
        let open_module = r#"open Alternate
let custom xs = List.length xs > 0
"#;
        let directory = tempfile::tempdir().unwrap();
        let fixtures = [
            ("source.ml", source),
            ("shadow_module.ml", shadow_module),
            ("shadow_operator.ml", shadow_operator),
            ("open_module.ml", open_module),
        ];
        for (path, source) in fixtures {
            std::fs::write(directory.path().join(path), source).unwrap();
        }
        let paths: Vec<_> = fixtures
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
        let result = run(directory.path(), &paths).unwrap();
        assert!(result.coverage.is_empty(), "{:?}", result.coverage);
        let mut actual: Vec<_> = result
            .findings
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(LIST_EMPTINESS.id))
            .map(|finding| (finding.location.path, finding.location.range.start_line))
            .collect();
        let mut expected: Vec<_> = fixtures
            .into_iter()
            .flat_map(|(name, text)| {
                text.lines()
                    .enumerate()
                    .filter(|(_, line)| line.ends_with("(* expected *)"))
                    .map(move |(index, _)| (name.to_owned(), index as u32 + 1))
            })
            .collect();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }

    #[test]
    fn compares_only_the_same_pure_integer_with_standard_operators() {
        let supported = r#"let eq a b = a+b = a + b (* equality *)
let cmp a b = compare (a+b) ((a + b)) (* compare *)
let typed a = Int.compare a (a) (* compare *)
let literals = Stdlib.compare 12_345 12_345 (* compare *)
let qualify a = Stdlib.Int.compare a a (* compare *)
let constant = 19 = 19 (* equality *)
let deeper a = (a * 2 - 1) = a * 2 - 1 (* equality *)
let swaps a b = Int.compare (a + b) (b + a)
let floats (x : float) = x = x
let nan = Stdlib.nan = Stdlib.nan
let unknown x = x = x
let effects next = compare (next ()) (next ())
let deref cell = Int.compare !cell !cell
let failures a = compare (1 / a) (1 / a)
let not_three = compare 7 7 7
let location a = Int.compare (__LINE__ + a) (__LINE__ + a)
"#;
        let shadow = r#"let compare a b = if a > b then -1 else 1
module Int = struct let compare _ _ = 1 end
module Stdlib = struct let compare _ _ = 2 end
let ( = ) _ _ = false
let ( + ) _ _ = 7
let bare = compare 1 1
let typed = Int.compare 2 2
let qualified = Stdlib.compare 3 3
let eq a = a + 1 = a + 1
"#;
        let reopened = r#"open Alternate
let bare = compare 1 1
let eq a = a + 1 = a + 1
"#;
        let custom_arithmetic = r#"let ( + ) _ _ = Random.int 100
let maybe_clear a = Int.compare (a + 1) (a + 1)
let maybe_equal a = a + 1 = a + 1
let safe a = Int.compare (a * 2) (a * 2) (* compare *)
"#;
        let parameter_shadow = r#"let check compare = compare 1 1
let still_standard = Int.compare 1 1 (* compare *)
"#;
        let record_shadow = r#"type checker = { compare : int -> int -> int }
let check { compare } = compare 1 1
let still_standard = Int.compare 1 1 (* compare *)
"#;
        let directory = tempfile::tempdir().unwrap();
        let fixtures = [
            ("supported.ml", supported),
            ("shadow.ml", shadow),
            ("reopened.ml", reopened),
            ("custom_arithmetic.ml", custom_arithmetic),
            ("parameter_shadow.ml", parameter_shadow),
            ("record_shadow.ml", record_shadow),
        ];
        for (path, source) in fixtures {
            std::fs::write(directory.path().join(path), source).unwrap();
        }
        let paths: Vec<_> = fixtures
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
        let result = run(directory.path(), &paths).unwrap();
        assert!(result.coverage.is_empty(), "{:?}", result.coverage);
        let mut actual: Vec<_> = result
            .findings
            .into_iter()
            .filter_map(|finding| {
                let rule = finding.source.rule_id?;
                [SELF_EQUALITY.id, SELF_COMPARE.id]
                    .contains(&rule.as_str())
                    .then_some((
                        finding.location.path,
                        finding.location.range.start_line,
                        rule,
                    ))
            })
            .collect();
        let mut expected: Vec<_> = fixtures
            .into_iter()
            .flat_map(|(path, source)| {
                source.lines().enumerate().filter_map(move |(index, line)| {
                    let rule = if line.ends_with("(* equality *)") {
                        SELF_EQUALITY.id
                    } else if line.ends_with("(* compare *)") {
                        SELF_COMPARE.id
                    } else {
                        return None;
                    };
                    Some((path.to_owned(), index as u32 + 1, rule.to_owned()))
                })
            })
            .collect();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }
}
