mod coroutine_test;
mod flow;

use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;
pub(super) use coroutine_test::WRONG_SCHEDULER;
pub(super) use flow::{COMPLETION_EMISSION, STARTUP, UPDATE};

use super::{
    adjacent_statement, descendants,
    kotlin_syntax::{
        call_arguments, call_parts, declared_name, explicit_imports, imported_name,
        local_call_binding, local_val, named_declarations, same_identifier, statements,
    },
    only_statement, text, Rule,
};

pub(super) const TIMEOUT: Rule = Rule {
    id: "kotlin-timeout-resource-ownership-gap",
    category: "correctness",
    subcategories: &["resource.lifecycle"],
    title: "Timeout can abandon an acquired resource before cleanup begins",
    message: "The timeout can cancel the operation after the file is opened but before the result reaches its caller. Acquire and use the stream within the timeout, or establish cleanup outside it before returning the acquired stream.",
    reference: "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines/with-timeout.html",
};

pub(super) const STATE_FLOW: Rule = Rule {
    id: "kotlin-stateflow-republishes-mutated-list",
    category: "correctness",
    subcategories: &["collections.mutation"],
    title: "StateFlow can skip emission after its list is mutated in place",
    message: "The flow already holds this list. Assigning the same list after mutation can suppress emission. Update a copy and publish it as a new snapshot.",
    reference: "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines.flow/-state-flow/",
};

pub(super) const CALLBACK_FLOW: Rule = Rule {
    id: "kotlin-callback-flow-cleans-up-different-listener-owner",
    category: "correctness",
    subcategories: &["resource.lifecycle"],
    title: "callbackFlow cleanup removes the listener from a different owner",
    message: "The awaitClose callback removes the listener from another PropertyChangeSupport instance. Remove it from the same instance used for registration.",
    reference: "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines.flow/callback-flow.html",
};

const SUPPORT: &str = "java.beans.PropertyChangeSupport";
const MUTABLE_FLOW: &str = "kotlinx.coroutines.flow.MutableStateFlow";

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let timeout = source.contains("withTimeout") && source.contains("java.nio.file.Files");
    let state = source.contains("MutableStateFlow") && source.contains("value");
    let callback = source.contains("callbackFlow") && source.contains("PropertyChangeSupport");
    let ownership = ["MutableSharedFlow", "kotlinx.coroutines.flow.update", "onCompletion"]
        .iter()
        .any(|api| source.contains(api));
    let test_scheduler = source.contains("TestCoroutineScheduler") && source.contains("advanceUntilIdle");
    if root.has_error() || ![timeout, state, callback, ownership, test_scheduler].into_iter().any(|applicable| applicable) {
        return Vec::new();
    }
    let file = File {
        source,
        imports: explicit_imports(root, source),
        declarations: named_declarations(root, source),
    };
    descendants(root)
        .filter_map(|node| {
            let (rule, anchor, related) = match node.kind() {
                "property_declaration" if timeout => {
                    let (anchor, related) = file.timeout(node)?;
                    (&TIMEOUT, anchor, related)
                }
                "assignment" if state => {
                    let related = file.republished_list(node)?;
                    (&STATE_FLOW, node, related)
                }
                "call_expression" => file.call_finding(node, ownership, test_scheduler, callback)?,
                _ => return None,
            };
            Some(rule.finding_at(path, source, anchor, related))
        })
        .collect()
}

struct File<'s> {
    source: &'s str,
    imports: Vec<(&'s str, &'s str)>,
    declarations: HashSet<&'s str>,
}

impl<'s> File<'s> {
    fn call_finding<'t>(
        &self,
        node: Node<'t>,
        ownership: bool,
        test_scheduler: bool,
        callback: bool,
    ) -> Option<(&'static Rule, Node<'t>, [Node<'t>; 3])> {
        if let Some(found) = ownership.then(|| flow::inspect(self, node)).flatten() {
            return Some(found);
        }
        if let Some(related) = test_scheduler.then(|| coroutine_test::inspect(self, node)).flatten() {
            return Some((&WRONG_SCHEDULER, node, related));
        }
        let (anchor, related) = callback.then(|| self.callback(node)).flatten()?;
        Some((&CALLBACK_FLOW, anchor, related))
    }

    fn timeout<'t>(&self, declaration: Node<'t>) -> Option<(Node<'t>, [Node<'t>; 3])> {
        function_for(declaration)?;
        let (variable, _, call) = local_call_binding(declaration)?;
        let (callee, block) = lambda_call(call)?;
        let (name, args) = call_arguments(callee)?;
        let [duration] = args.as_slice() else {
            return None;
        };
        if self.resolve(name)? != "kotlinx.coroutines.withTimeout"
            || duration.kind() != "number_literal"
            || !self
                .string(*duration)
                .trim_end_matches('L')
                .parse::<i64>()
                .is_ok_and(|millis| millis > 0)
        {
            return None;
        }
        let acquired = only_statement(block)?;
        let (factory, args) = self.member_call(acquired)?;
        let (owner, method) = navigation(factory)?;
        if self.resolve(owner)? != "java.nio.file.Files"
            || !matches!(self.string(method), "newInputStream" | "newOutputStream")
            || args.len() != 1
        {
            return None;
        }
        let cleanup = self.stream_cleanup(next(declaration)?, variable)?;
        Some((call, [name, acquired, cleanup]))
    }

    fn stream_cleanup<'t>(&self, statement: Node<'t>, variable: Node<'t>) -> Option<Node<'t>> {
        let call = if statement.kind() == "return_expression" {
            only_statement(statement)?
        } else {
            statement
        };
        let callee = if let Some((name, args)) = call_arguments(call) {
            let (_, method) = navigation(name)?;
            (self.string(method) == "close" && args.is_empty()).then_some(name)?
        } else {
            let (name, _) = lambda_call(call)?;
            let (_, method) = navigation(name)?;
            (self.resolve(method)? == "kotlin.io.use").then_some(name)?
        };
        let (receiver, _) = navigation(callee)?;
        self.same_identifier(receiver, variable).then_some(call)
    }

    fn republished_list<'t>(&self, assignment: Node<'t>) -> Option<[Node<'t>; 3]> {
        let function = function_for(assignment)?;
        if assignment.child_by_field_name("operator")?.kind() != "=" {
            return None;
        }
        let (flow, property) = navigation(assignment.child_by_field_name("left")?)?;
        let saved = assignment.child_by_field_name("right")?;
        let mutation = previous(assignment)?;
        let (member, args) = self.member_call(mutation)?;
        let (changed, method) = navigation(member)?;
        let (local, _, read) = local_val(previous(mutation)?)?;
        let (read_flow, read_property) = navigation(read)?;
        if self.string(property) != "value"
            || self.string(read_property) != "value"
            || !self.same_identifier(flow, read_flow)
            || !self.same_identifier(saved, local)
            || !self.same_identifier(changed, local)
            || !self.collection_edit(method, &args)
        {
            return None;
        }
        let ty = self.flow_list_parameter(function, assignment, flow)?;
        Some([read, mutation, ty])
    }

    fn flow_list_parameter<'t>(
        &self,
        function: Node<'t>,
        position: Node<'t>,
        flow: Node<'t>,
    ) -> Option<Node<'t>> {
        let is_shadowed = std::iter::successors(previous(position), |node| previous(*node))
            .flat_map(descendants)
            .filter_map(declared_name)
            .any(|name| self.same_identifier(name, flow));
        if is_shadowed {
            return None;
        }
        let args = statements(function).find(|node| node.kind() == "function_value_parameters")?;
        let parameter = statements(args).find(|parameter| {
            declared_name(*parameter).is_some_and(|name| self.same_identifier(name, flow))
        })?;
        let declared = statements(parameter).find(|part| part.kind() == "user_type")?;
        let (name, list) = self.generic_name(declared)?;
        let (list_name, _) = self.generic_name(list)?;
        (name == MUTABLE_FLOW && list_name == "kotlin.collections.MutableList").then_some(declared)
    }

    fn generic_name<'t>(&self, ty: Node<'t>) -> Option<(&'s str, Node<'t>)> {
        if ty.kind() != "user_type" {
            return None;
        }
        let arguments = statements(ty)
            .last()
            .filter(|node| node.kind() == "type_arguments")?;
        let name = self
            .source
            .get(ty.start_byte()..arguments.start_byte())?
            .trim_end();
        let projection = only_statement(arguments)?;
        Some((
            imported_name(name, &self.imports, &self.declarations)?,
            only_statement(projection)?,
        ))
    }

    fn collection_edit(&self, method: Node<'_>, args: &[Node<'_>]) -> bool {
        match (self.string(method), args) {
            ("clear", []) => true,
            ("add" | "remove", [value]) => match value.kind() {
                "number_literal" | "character_literal" => true,
                "string_literal" => statements(*value).all(|part| part.kind() == "string_content"),
                _ => false,
            },
            _ => false,
        }
    }

    fn callback<'t>(&self, call: Node<'t>) -> Option<(Node<'t>, [Node<'t>; 3])> {
        let (factory, body) = lambda_call(call)?;
        if self.resolve(factory)? != "kotlinx.coroutines.flow.callbackFlow" {
            return None;
        }
        let mut body = statements(body);
        let first = body.next()?;
        let second = body.next()?;
        let register = body.next()?;
        let cleanup = body.next()?;
        if body.next().is_some() {
            return None;
        }
        let first = self.listener_owner(first)?;
        let second = self.listener_owner(second)?;
        let (function, body) = lambda_call(cleanup)?;
        if self.resolve(function)? != "kotlinx.coroutines.channels.awaitClose" {
            return None;
        }
        let remove = only_statement(body)?;
        let (owner, listener) = self.listener_call(register, "addPropertyChangeListener")?;
        let (target, removed) = self.listener_call(remove, "removePropertyChangeListener")?;
        let different = (self.same_identifier(owner, first)
            && self.same_identifier(target, second))
            || (self.same_identifier(owner, second) && self.same_identifier(target, first));
        (different
            && self.same_identifier(listener, removed)
            && !self.same_identifier(first, second))
        .then_some((remove, [register, first, second]))
    }

    fn listener_owner<'t>(&self, declaration: Node<'t>) -> Option<Node<'t>> {
        let (name, _, factory) = local_call_binding(declaration)?;
        let (callee, args) = call_arguments(factory)?;
        (self.resolve(callee)? == SUPPORT && args.len() == 1).then_some(name)
    }

    fn listener_call<'t>(&self, call: Node<'t>, method: &str) -> Option<(Node<'t>, Node<'t>)> {
        let (callee, args) = self.member_call(call)?;
        let (owner, called) = navigation(callee)?;
        let [listener] = args.as_slice() else {
            return None;
        };
        (self.string(called) == method).then_some((owner, *listener))
    }

    fn member_call<'t>(&self, call: Node<'t>) -> Option<(Node<'t>, Vec<Node<'t>>)> {
        let (callee, args) = call_arguments(call)?;
        navigation(callee)?;
        Some((callee, args))
    }

    fn resolve(&self, written: Node<'_>) -> Option<&'s str> {
        imported_name(self.string(written), &self.imports, &self.declarations)
    }

    fn string(&self, node: Node<'_>) -> &'s str {
        text(node, self.source)
    }

    fn same_identifier(&self, left: Node<'_>, right: Node<'_>) -> bool {
        same_identifier(self.source, left, right)
    }
}

fn function_for(node: Node<'_>) -> Option<Node<'_>> {
    let block = node.parent().filter(|node| node.kind() == "block")?;
    block
        .parent()?
        .parent()
        .filter(|node| node.kind() == "function_declaration")
}

fn navigation(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    (node.kind() == "navigation_expression" && node.child(1)?.kind() == ".")
        .then_some((node.named_child(0)?, node.named_child(1)?))
}

fn lambda_call(call: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let (callee, lambda) = call_parts(call)?;
    let body = only_statement(lambda)?;
    (lambda.kind() == "annotated_lambda" && body.kind() == "lambda_literal")
        .then_some((callee, body))
}

fn previous(node: Node<'_>) -> Option<Node<'_>> {
    adjacent_statement(node, Node::prev_named_sibling)
}

fn next(node: Node<'_>) -> Option<Node<'_>> {
    adjacent_statement(node, Node::next_named_sibling)
}
