use std::path::Path;

use tree_sitter::Node;

use super::arguments::{argument_at, Argument};
use super::bindings::{scopes, Bindings, Scope, Target};
use super::conditions::in_unreachable_suite;
use super::{jinja, location, text, unparenthesized, AgentFinding, Rule};

pub(super) const BLOCKING_SLEEP: Rule = Rule {
    id: "python-blocking-sleep-in-async",
    category: "performance",
    subcategories: &["performance.blocking-async"],
    title: "Synchronous sleep blocks an async Python function",
    message: "This call to time.sleep blocks the event loop. Use await asyncio.sleep(...) to let other tasks run during the wait.",
    reference: "https://docs.python.org/3/library/asyncio-task.html#asyncio.sleep",
};

pub(super) const DISCARDED_PROCESS_STATUS: Rule = Rule {
    id: "python-subprocess-call-status-discarded",
    category: "correctness",
    subcategories: &["correctness.error-handling"],
    title: "Python subprocess exit status is discarded",
    message: "subprocess.call returns the process exit status. Handle that status or use subprocess.run(..., check=True) when failure should raise.",
    reference: "https://docs.python.org/3/library/subprocess.html#subprocess.call",
};

pub(super) const TEMPFILE_NAME_RACE: Rule = Rule {
    id: "python-tempfile-mktemp",
    category: "security",
    subcategories: &["filesystem.temporary-files"],
    title: "Python chooses a temporary filename before creating the file",
    message: "tempfile.mktemp returns only a path. Use tempfile.NamedTemporaryFile or tempfile.mkstemp to create the file atomically.",
    reference: "https://docs.python.org/3/library/tempfile.html#tempfile.mktemp",
};

pub(super) const DEBUGGER: Rule = Rule {
    id: "python-debugger-entrypoint",
    category: "correctness",
    subcategories: &["correctness.debugging"],
    title: "Python code enters an interactive debugger",
    message: "This debugger entry point can pause execution. Remove leftover instrumentation before shipping, or keep it behind an explicit debugging option.",
    reference: "https://docs.python.org/3/library/pdb.html",
};

pub(super) const INTERACTIVE_EXIT: Rule = Rule {
    id: "python-interactive-exit-in-program",
    category: "correctness",
    subcategories: &["correctness.error-handling"],
    title: "Python program uses an interactive shell exit helper",
    message: "The site module installs this helper for interactive sessions. Use sys.exit when a program needs to exit with a status.",
    reference: "https://docs.python.org/3/library/constants.html#constants-added-by-the-site-module",
};

pub(super) const DISCARDED_EXECUTOR_RESULT: Rule = Rule {
    id: "python-executor-map-result-discarded",
    category: "correctness",
    subcategories: &["correctness.error-handling"],
    title: "Python executor map iterator is discarded",
    message: "Worker exceptions surface when results are retrieved. Consume this executor.map iterator to observe failures.",
    reference: "https://docs.python.org/3/library/concurrent.futures.html#concurrent.futures.Executor.map",
};

pub(super) fn inspect<'tree>(
    project: &Path,
    path: &str,
    source: &str,
    call: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> Option<AgentFinding> {
    if path.ends_with(".pyi") {
        return None;
    }
    let callee = unparenthesized(call.child_by_field_name("function")?);
    if let Some(finding) = discarded_executor_result(project, path, source, call, callee, bindings)
    {
        return Some(finding);
    }
    let target = bindings.resolve(callee);
    if let Some(related) = pdb_method_evidence(call, callee, source, bindings, target.as_ref()) {
        if local_module(project, path, "pdb.Pdb") {
            return None;
        }
        return Some(
            DEBUGGER.finding(
                location(path, callee, source),
                related
                    .into_iter()
                    .map(|node| location(path, node, source))
                    .collect(),
            ),
        );
    }
    let target = target?;
    let rule = match target.name.as_str() {
        "time.sleep" if runs_in_async_body(call) => &BLOCKING_SLEEP,
        "subprocess.call" if discarded(call) => &DISCARDED_PROCESS_STATUS,
        "tempfile.mktemp" => &TEMPFILE_NAME_RACE,
        "breakpoint"
        | "builtins.breakpoint"
        | "pdb.set_trace"
        | "pdb.run"
        | "pdb.runeval"
        | "pdb.runcall"
        | "pdb.post_mortem"
        | "pdb.pm" => &DEBUGGER,
        "exit" | "quit" | "builtins.exit" | "builtins.quit" => &INTERACTIVE_EXIT,
        _ => return jinja::inspect(project, path, source, call, bindings, target),
    };
    if (matches!(
        rule.id,
        "python-debugger-entrypoint" | "python-interactive-exit-in-program"
    ) && in_unreachable_suite(call))
        || local_module(project, path, &target.name)
    {
        return None;
    }
    Some(
        rule.finding(
            location(path, callee, source),
            target
                .import
                .map(|import| location(path, import, source))
                .into_iter()
                .collect(),
        ),
    )
}

fn discarded_executor_result<'tree>(
    project: &Path,
    path: &str,
    source: &str,
    call: Node<'tree>,
    callee: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> Option<AgentFinding> {
    if callee.kind() != "attribute"
        || text(callee.child_by_field_name("attribute")?, source) != "map"
        || !discarded(call)
    {
        return None;
    }
    let receiver = unparenthesized(callee.child_by_field_name("object")?);
    let (initializer, declarations) = bindings
        .call_origin(receiver)
        .or_else(|| lexical_executor_origin(receiver, call, bindings, source))?;
    let target = bindings
        .resolve_aliases_with_member_writes(initializer.child_by_field_name("function")?, |_| {
            false
        })?;
    if !matches!(
        target.name.as_str(),
        "concurrent.futures.ThreadPoolExecutor"
            | "concurrent.futures.thread.ThreadPoolExecutor"
            | "concurrent.futures.ProcessPoolExecutor"
            | "concurrent.futures.process.ProcessPoolExecutor"
            | "concurrent.futures.InterpreterPoolExecutor"
            | "concurrent.futures.interpreter.InterpreterPoolExecutor"
    ) || target.import.is_none()
        || local_module(project, path, &target.name)
    {
        return None;
    }
    let related = declarations
        .into_iter()
        .chain(target.import)
        .map(|node| location(path, node, source))
        .collect();
    Some(DISCARDED_EXECUTOR_RESULT.finding(location(path, callee, source), related))
}

fn lexical_executor_origin<'tree>(
    receiver: Node<'tree>,
    call: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
    source: &str,
) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
    if receiver.kind() != "identifier" {
        return None;
    }
    let (manager, false) = bindings.active_context_binding(receiver)? else {
        return None;
    };
    let assignment = manager
        .parent()
        .filter(|node| node.kind() == "as_pattern")?;
    let clause = assignment.parent()?.parent()?;
    let body = clause.parent()?.child_by_field_name("body")?;
    let initializer = unparenthesized(manager);
    let statement = std::iter::successors(call.parent(), Node::parent)
        .find(|parent| parent.kind() != "parenthesized_expression")?;
    if initializer.kind() != "call"
        || statement.parent()? != body
        || super::children(clause)
            .filter(|node| !node.is_extra())
            .count()
            != 1
    {
        return None;
    }
    let name = text(receiver, source);
    let referenced_before_call = super::descendants(body)
        .take_while(|node| node.start_byte() < statement.start_byte())
        .any(|node| node.kind() == "identifier" && text(node, source) == name);
    if referenced_before_call || super::files::may_access_locals_indirectly(body, bindings) {
        return None;
    }
    Some((initializer, vec![assignment]))
}

fn discarded(call: Node<'_>) -> bool {
    std::iter::successors(call.parent(), Node::parent)
        .find(|parent| parent.kind() != "parenthesized_expression")
        .is_some_and(|parent| parent.kind() == "expression_statement")
}

fn runs_in_async_body(call: Node<'_>) -> bool {
    for (_, scope) in scopes(call) {
        match scope {
            Scope::Function(function) => {
                return is_async(function);
            }
            Scope::Lambda | Scope::Generator => return false,
            _ => {}
        }
    }
    false
}

pub(super) fn is_async(function: Node<'_>) -> bool {
    function.child(0).is_some_and(|part| part.kind() == "async")
}

fn pdb_method_evidence<'tree>(
    call: Node<'tree>,
    callee: Node<'tree>,
    source: &str,
    bindings: &Bindings<'_, 'tree>,
    target: Option<&Target<'tree>>,
) -> Option<Vec<Node<'tree>>> {
    let method = callee
        .child_by_field_name("attribute")
        .map(|attribute| text(attribute, source));
    let may_be_unbound = target.map_or_else(
        || callee.kind() == "identifier" || method.is_some_and(is_pdb_entry_method),
        |target| is_unbound_pdb_method(&target.name),
    );
    if let Some(target) = may_be_unbound
        .then(|| pdb_callable_target(callee, call, bindings))
        .flatten()
        .filter(|target| is_unbound_pdb_method(&target.name))
    {
        let Argument::Value(instance) = argument_at(call, 0, "self", source)? else {
            return None;
        };
        let mut related = pdb_instance_evidence(instance, call, bindings)?;
        let import = target.import?;
        if !related.contains(&import) {
            related.push(import);
        }
        return Some(related);
    }

    if !method.is_some_and(is_pdb_entry_method) {
        return None;
    }
    pdb_instance_evidence(callee.child_by_field_name("object")?, call, bindings)
}

fn is_pdb_entry_method(name: &str) -> bool {
    matches!(name, "set_trace" | "run" | "runeval" | "runcall")
}

fn is_unbound_pdb_method(name: &str) -> bool {
    name.strip_prefix("pdb.Pdb.")
        .is_some_and(is_pdb_entry_method)
}

fn pdb_instance_evidence<'tree>(
    value: Node<'tree>,
    call: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> Option<Vec<Node<'tree>>> {
    let mut value = unparenthesized(value);
    let mut related = Vec::new();
    for _ in 0..8 {
        if value.kind() == "call" {
            let class = value.child_by_field_name("function")?;
            let target = pdb_callable_target(class, call, bindings)?;
            if target.name != "pdb.Pdb" {
                return None;
            }
            related.push(target.import?);
            return Some(related);
        }
        let (initializer, declaration) = private_pdb_binding(value, call, bindings)?;
        related.push(declaration);
        value = unparenthesized(initializer);
    }
    None
}

fn pdb_callable_target<'tree>(
    expression: Node<'tree>,
    call: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> Option<Target<'tree>> {
    let target = bindings.resolve_aliases_with_member_writes(expression, |_| false)?;
    if target.name != "pdb.Pdb" && !is_unbound_pdb_method(&target.name) {
        return None;
    }
    let mut expression = unparenthesized(expression);
    for _ in 0..8 {
        while expression.kind() == "attribute" {
            expression = unparenthesized(expression.child_by_field_name("object")?);
        }
        if bindings.resolve(expression).is_some() {
            return Some(target);
        }
        let (initializer, _) = private_pdb_binding(expression, call, bindings)?;
        expression = unparenthesized(initializer);
    }
    None
}

fn private_pdb_binding<'tree>(
    value: Node<'tree>,
    call: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    if value.kind() != "identifier" || bindings.has_alias_member_write(value) {
        return None;
    }
    let (initializer, declaration) = bindings.private_local_binding(value, call.end_byte())?;
    let block = enclosing_block(call)?;
    (enclosing_block(declaration) == Some(block)
        && !super::files::may_access_locals_indirectly(block, bindings))
    .then_some((initializer, declaration))
}

fn enclosing_block(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), Node::parent).find(|parent| parent.kind() == "block")
}

pub(super) fn local_module(project: &Path, path: &str, qualified: &str) -> bool {
    let (module, _) = qualified.split_once('.').unwrap_or_default();
    if !matches!(
        module,
        "_io"
            | "_pickle"
            | "anthropic"
            | "asyncio"
            | "boto3"
            | "concurrent"
            | "contextlib"
            | "cryptography"
            | "Crypto"
            | "Cryptodome"
            | "dill"
            | "distributed"
            | "django"
            | "flask"
            | "flask_mail"
            | "ftplib"
            | "functools"
            | "google"
            | "hashlib"
            | "html"
            | "http"
            | "huggingface_hub"
            | "importlib"
            | "io"
            | "ipaddress"
            | "jinja2"
            | "json"
            | "jsonpickle"
            | "jwt"
            | "logging"
            | "locale"
            | "math"
            | "multiprocessing"
            | "mysql"
            | "MySQLdb"
            | "openai"
            | "OpenSSL"
            | "os"
            | "paramiko"
            | "pathlib"
            | "pdb"
            | "pickle"
            | "psycopg"
            | "psycopg2"
            | "pymssql"
            | "pyramid"
            | "pymysql"
            | "pytest"
            | "pytest_snapshot"
            | "requests"
            | "rest_framework"
            | "shelve"
            | "socket"
            | "sqlalchemy"
            | "ssl"
            | "subprocess"
            | "sys"
            | "tempfile"
            | "transformers"
            | "unittest"
            | "urllib"
            | "urllib3"
            | "webob"
            | "yaml"
    ) {
        return false;
    }
    let file = project.join(path);
    let src = project.join("src");
    let candidates = [file.parent().unwrap_or(project), project, src.as_path()];
    let module_file = format!("{module}.py");
    candidates.iter().any(|directory| {
        directory.join(&module_file).is_file()
            || directory.join(module).join("__init__.py").is_file()
    })
}
