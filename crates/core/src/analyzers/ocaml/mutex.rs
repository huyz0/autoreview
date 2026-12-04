use std::collections::HashSet;

use tree_sitter::Node;

use super::{
    descendants, parts, simple_value, strip_parentheses, text, within_extension, Hit, Rule, BOOLEAN,
};

pub(super) const EXCEPTION_UNSAFE: Rule = Rule {
    id: "ocaml-mutex-unlock-can-be-skipped",
    subcategory: "concurrency.cleanup",
    title: "An exception can skip the matching Mutex.unlock",
    reference: "https://ocaml.org/manual/5.4/api/Mutex.html",
    ..BOOLEAN
};

pub(super) fn unprotected_lock(
    node: Node<'_>,
    source: &str,
    root: Node<'_>,
    modules_rebound: &HashSet<&str>,
) -> Option<Hit> {
    if modules_rebound.contains("Mutex") || call_name(node, source)? != "Mutex.lock" {
        return None;
    }
    let binding = mutex_argument(node, source)?;
    let mut sequence = node;
    while let Some(parent) = sequence.parent().filter(|node| {
        matches!(
            node.kind(),
            "sequence_expression" | "parenthesized_expression"
        )
    }) {
        sequence = parent;
    }
    let mut pending = vec![sequence];
    let mut after_lock = false;
    let mut may_raise = false;
    while let Some(step) = pending.pop() {
        let step = strip_parentheses(step);
        if step.kind() == "sequence_expression" {
            if parts(step).any(|part| part.kind() == "attribute_id") {
                return None;
            }
            let items: Vec<_> = parts(step).collect();
            pending.extend(items.into_iter().rev());
            continue;
        }
        if !after_lock {
            after_lock = step == node;
            continue;
        }
        if matches!(
            step.kind(),
            "unit" | "fun_expression" | "function_expression" | "lazy_expression"
        ) {
            continue;
        }
        if !matches!(step.kind(), "application_expression" | "if_expression")
            || within_extension(step)
        {
            return None;
        }
        let name = call_name(step, source);
        if name == Some("Mutex.unlock") {
            return (may_raise && mutex_argument(step, source) == Some(binding))
                .then_some((&EXCEPTION_UNSAFE, "An operation before release can raise. Install exception-safe cleanup before running it."));
        }
        if name == Some("Fun.protect") && !modules_rebound.contains("Fun") {
            let (release_binding, work) = finally_and_work(step, source)?;
            let eager_work =
                step_can_raise(strip_parentheses(work), source, root, modules_rebound, 16);
            return (release_binding == binding && (may_raise || eager_work)).then_some((
                &EXCEPTION_UNSAFE,
                "An operation can raise before the mutex finalizer is installed.",
            ));
        }
        if descendants(step)
            .any(|part| part.kind() == "value_path" && text(part, source).starts_with("Mutex."))
        {
            return None;
        }
        may_raise |= step_can_raise(step, source, root, modules_rebound, 16);
    }
    None
}

fn call_name<'a>(call: Node<'_>, source: &'a str) -> Option<&'a str> {
    if call.kind() != "application_expression" {
        return None;
    }
    let function = strip_parentheses(call.child_by_field_name("function")?);
    (function.kind() == "value_path").then(|| text(function, source))
}

fn mutex_argument<'a>(call: Node<'_>, source: &'a str) -> Option<&'a str> {
    let mut cursor = call.walk();
    let mut args = call.children_by_field_name("argument", &mut cursor);
    let name = simple_value(strip_parentheses(args.next()?))?;
    args.next().is_none().then(|| text(name, source))
}

fn finally_and_work<'tree, 'source>(
    call: Node<'tree>,
    source: &'source str,
) -> Option<(&'source str, Node<'tree>)> {
    let mut cursor = call.walk();
    let mut args = call.children_by_field_name("argument", &mut cursor);
    let (first, second) = (args.next()?, args.next()?);
    if args.next().is_some() {
        return None;
    }
    let (finally, work) = if first.kind() == "labeled_argument" {
        (first, second)
    } else {
        (second, first)
    };
    if finally.kind() != "labeled_argument"
        || work.kind() == "labeled_argument"
        || !parts(finally)
            .any(|part| part.kind() == "label_name" && text(part, source) == "finally")
    {
        return None;
    }
    let lambda = strip_parentheses(finally.child_by_field_name("expression")?);
    if lambda.kind() != "fun_expression" {
        return None;
    }
    let mut parameters = parts(lambda).filter(|part| part.kind() == "parameter");
    let parameter = parameters.next()?;
    if parameters.next().is_some() || parameter.child_by_field_name("pattern")?.kind() != "unit" {
        return None;
    }
    let release = strip_parentheses(lambda.child_by_field_name("body")?);
    if call_name(release, source)? != "Mutex.unlock" || within_extension(release) {
        return None;
    }
    Some((mutex_argument(release, source)?, work))
}

fn step_can_raise(
    step: Node<'_>,
    source: &str,
    root: Node<'_>,
    modules_rebound: &HashSet<&str>,
    fuel: u8,
) -> bool {
    if fuel == 0 || within_extension(step) {
        return false;
    }
    let recurse = |value| {
        step_can_raise(
            strip_parentheses(value),
            source,
            root,
            modules_rebound,
            fuel - 1,
        )
    };
    if step.kind() == "if_expression" {
        let Some(condition) = step.child_by_field_name("condition").map(strip_parentheses) else {
            return false;
        };
        if recurse(condition) {
            return true;
        }
        let selected = if condition.kind() == "boolean" {
            Some(if text(condition, source) == "true" {
                "then_clause"
            } else {
                "else_clause"
            })
        } else {
            None
        };
        return parts(step)
            .filter(|clause| matches!(clause.kind(), "then_clause" | "else_clause"))
            .filter(|clause| selected.is_none_or(|branch| clause.kind() == branch))
            .filter_map(|clause| clause.child_by_field_name("expression"))
            .any(recurse);
    }
    let Some(name) = call_name(step, source) else {
        return false;
    };
    let mut cursor = step.walk();
    let args: Vec<_> = step
        .children_by_field_name("argument", &mut cursor)
        .map(strip_parentheses)
        .collect();
    if args.iter().any(|arg| arg.kind() == "labeled_argument") {
        return false;
    }
    let stdlib = !modules_rebound.contains("Stdlib");
    match (name, args.as_slice()) {
        ("ignore", [value]) => recurse(*value),
        ("Stdlib.ignore", [value]) if stdlib => recurse(*value),
        ("Stdlib.raise" | "Stdlib.failwith" | "Stdlib.invalid_arg", [_]) => stdlib,
        ("raise" | "failwith" | "invalid_arg", [_]) => !descendants(root).any(|part| {
            matches!(part.kind(), "value_name" | "value_pattern" | "field_name")
                && text(part, source) == name
                && part
                    .parent()
                    .is_some_and(|parent| parent.kind() != "value_path")
        }),
        ("List.find", [_, _]) => !modules_rebound.contains("List"),
        ("Hashtbl.find", [_, _]) => !modules_rebound.contains("Hashtbl"),
        ("Array.get", [_, _]) => !modules_rebound.contains("Array"),
        ("String.sub", [_, _, _]) => !modules_rebound.contains("String"),
        ("Stdlib.List.find" | "Stdlib.Hashtbl.find" | "Stdlib.Array.get", [_, _])
        | ("Stdlib.String.sub", [_, _, _]) => stdlib,
        (_, [argument]) if argument.kind() == "unit" => !name.contains('.'),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{inspect, parser_for, Language};
    use super::EXCEPTION_UNSAFE;

    #[test]
    fn checks_direct_mutex_release_after_potentially_raising_work() {
        let source = r#"let callback mutex work =
  Mutex.lock mutex; (* expected *)
  work ();
  Mutex.unlock mutex
let explicit mutex ok =
  Mutex.lock mutex; (* expected *)
  ignore (if ok then () else failwith "work failed");
  Mutex.unlock mutex
let lookup mutex tbl =
  Mutex.lock mutex; (* expected *)
  ignore (Hashtbl.find tbl 1);
  Mutex.unlock mutex
let late mutex work =
  Mutex.lock mutex; (* expected *)
  work ();
  Fun.protect ~finally:(fun () -> Mutex.unlock mutex) (fun () -> ())
let protected mutex work =
  Mutex.lock mutex;
  Fun.protect ~finally:(fun () -> Mutex.unlock mutex) work
let eager mutex make_work =
  Mutex.lock mutex; (* expected *)
  Fun.protect ~finally:(fun () -> Mutex.unlock mutex) (make_work ())
let structured mutex work = Mutex.protect mutex work
let immediate mutex = Mutex.lock mutex; Mutex.unlock mutex
let inert mutex = Mutex.lock mutex; ignore (1 + 1); Mutex.unlock mutex
let unreachable mutex = Mutex.lock mutex; (if false then failwith "unused"); Mutex.unlock mutex
let different mutex other work = Mutex.lock mutex; work (); Mutex.unlock other
let already_released mutex work = Mutex.lock mutex; Mutex.unlock mutex; work ()
let closure mutex work =
  Mutex.lock mutex; ignore (fun () -> work ()); Mutex.unlock mutex
let caught mutex work =
  Mutex.lock mutex; (try work () with _ -> ()); Mutex.unlock mutex
let inner mutex work =
  Mutex.lock mutex;
  (let mutex = Mutex.create () in work (); Mutex.unlock mutex)
"#;
        let shadow = r#"module Mutex = struct let lock _ = () let unlock _ = () end
let custom mutex work = Mutex.lock mutex; work (); Mutex.unlock mutex
"#;
        let mut parser = parser_for(Language::Ocaml).unwrap();
        for (name, input) in [("source", source), ("shadow", shadow)] {
            let tree = parser.parse(input, None).unwrap();
            assert!(!tree.root_node().has_error(), "{name}");
            let mut findings = Vec::new();
            inspect(
                "mutex.ml",
                input,
                tree.root_node(),
                &mut findings,
                super::super::SourceContext::default(),
            );
            let actual: Vec<_> = findings
                .iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(EXCEPTION_UNSAFE.id))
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
}
