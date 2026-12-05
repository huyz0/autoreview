use tree_sitter::Node;

use super::{
    File, Rule, call_arguments, function_for, lambda_call, local_call_binding, navigation, next,
    previous,
};
use crate::analyzers::framework_checks::kotlin_syntax::local_val;

pub(in crate::analyzers::framework_checks) const WRONG_SCHEDULER: Rule = Rule {
    id: "kotlin-coroutine-test-advances-different-scheduler",
    category: "correctness",
    subcategories: &["tests.determinism"],
    title: "Coroutine test advances a different scheduler from the worker",
    message: "The job is queued on its own test scheduler. Advancing this separate scheduler cannot complete that job. Construct both with the same test scheduler.",
    reference: "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-test/kotlinx.coroutines.test/-test-coroutine-scheduler/",
};

pub(super) fn inspect<'t>(file: &File<'_>, advance: Node<'t>) -> Option<[Node<'t>; 3]> {
    function_for(advance)?;
    let (member, args) = call_arguments(advance)?;
    let (owner, method) = navigation(member)?;
    if file.string(method) != "advanceUntilIdle" || !args.is_empty() {
        return None;
    }
    let job_site = previous(advance)?;
    let scope_site = previous(job_site)?;
    let check = next(advance)?;
    let (scope, worker) = worker_scope(file, scope_site)?;
    let scheduler = previous(scope_site)?;
    let separate = previous(scheduler)?;
    let scheduler = fresh_scheduler(file, scheduler)?;
    let separate = fresh_scheduler(file, separate)?;
    if !file.same_identifier(worker, scheduler) || !file.same_identifier(owner, separate) {
        return None;
    }
    confirmed_job(file, job_site, check, scope)?;
    Some([scope_site, job_site, check])
}

fn fresh_scheduler<'t>(file: &File<'_>, declaration: Node<'t>) -> Option<Node<'t>> {
    let (name, _, constructor) = local_call_binding(declaration)?;
    let (callee, args) = call_arguments(constructor)?;
    (file.resolve(callee)? == "kotlinx.coroutines.test.TestCoroutineScheduler" && args.is_empty())
        .then_some(name)
}

fn worker_scope<'t>(file: &File<'_>, declaration: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    let (name, _, scope) = local_call_binding(declaration)?;
    let (callee, args) = call_arguments(scope)?;
    let [dispatcher] = args.as_slice() else {
        return None;
    };
    if file.resolve(callee)? != "kotlinx.coroutines.CoroutineScope" {
        return None;
    }
    let (callee, args) = call_arguments(*dispatcher)?;
    let [scheduler] = args.as_slice() else {
        return None;
    };
    (file.resolve(callee)? == "kotlinx.coroutines.test.StandardTestDispatcher")
        .then_some((name, *scheduler))
}

fn confirmed_job(
    file: &File<'_>,
    declaration: Node<'_>,
    check: Node<'_>,
    scope: Node<'_>,
) -> Option<()> {
    let (job, _, launch) = local_val(declaration)?;
    let (callee, _) = lambda_call(launch)?;
    let (owner, method) = navigation(callee)?;
    if !file.same_identifier(owner, scope) || file.resolve(method)? != "kotlinx.coroutines.launch" {
        return None;
    }
    let (callee, args) = call_arguments(check)?;
    let [tested] = args.as_slice() else {
        return None;
    };
    let (receiver, state) = navigation(*tested)?;
    (file.resolve(callee)? == "kotlin.check"
        && file.same_identifier(receiver, job)
        && file.string(state) == "isCompleted")
        .then_some(())
}
