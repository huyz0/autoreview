mod body;
mod browser_automation;
mod delivery;
mod files;
mod headers;
mod jwt_claims;
mod lambda;
mod libxml;
mod loading;
mod node_filesystem;
mod node_vm;
mod notevil;
mod redirects;
mod third_party_vm;

use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::evaluation::{self, Environment};
use super::web::express::{inline_route, registered_handler};
use super::web::node_calls::{property, string_literal, BindingWrites, NodeCalls};
use super::web::node_vm::{has_hint as has_vm_hint, MODULES as VM_MODULES};
use super::web::{first_argument, is_function, string_flow};
use super::{descendants, location, text, Rule};

const SQL: Rule = Rule {
    id: "express-request-to-pg-query-text",
    category: "security",
    subcategories: &["injection.sql"],
    title: "Request data enters node-postgres query text",
    message: "Keep query text fixed and pass request data through node-postgres bind parameters.",
    reference: "https://node-postgres.com/features/queries",
};
const SHELL: Rule = Rule {
    id: "express-request-to-node-exec",
    subcategories: &["injection.command"],
    title: "Node passes request input to a shell command",
    message:
        "Use a fixed executable and pass validated arguments separately through a shell-free API.",
    reference:
        "https://nodejs.org/api/child_process.html#child_processexeccommand-options-callback",
    ..SQL
};
const URL: Rule = Rule {
    id: "express-request-to-axios-destination",
    subcategories: &["network.outbound-destination"],
    title: "Express request selects an Axios destination",
    message: "Use a fixed destination or validate the fully parsed destination against a closed allowlist.",
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
    ..SQL
};
const RENDER: Rule = Rule {
    id: "express-request-to-render-view",
    subcategories: &["web.template-selection"],
    title: "Express request selects the view passed to render",
    message: "Use a fixed view name or map accepted request values to a closed set of view names.",
    reference: "https://expressjs.com/en/5x/api/response/#resrender",
    ..SQL
};
pub(super) fn rules() -> impl Iterator<Item = &'static Rule> {
    [
        &SQL,
        &SHELL,
        &URL,
        &RENDER,
        &redirects::RULE,
        &loading::RULE,
        &notevil::RULE,
        &third_party_vm::SANDBOX,
        &third_party_vm::VM2,
        &redirects::nestjs::RULE,
        &body::RULE,
        &files::RULE,
        &node_filesystem::RULE,
        &libxml::REQUEST_RULE,
        &libxml::VM_RULE,
        &node_vm::EXPRESS_RULE,
        &jwt_claims::RULE,
        &lambda::VM_RULE,
        &lambda::EVAL_RULE,
        &browser_automation::PLAYWRIGHT_RULE,
        &browser_automation::PUPPETEER_RULE,
        &browser_automation::PHANTOM_RULE,
        &browser_automation::callback_fetch::RULE,
        &browser_automation::cdp::CODE_RULE,
        &browser_automation::cdp::PRINT_RULE,
        &browser_automation::CONTENT_RULE,
        &browser_automation::DESTINATION_RULE,
    ]
    .into_iter()
    .chain(headers::POLICIES.iter().map(|(_, rule, _)| *rule))
}

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let express = source.contains("express");
    let notevil_audit = source.contains("notevil");
    let nest_redirect = source.contains("@nestjs/common") && source.contains("Redirect");
    let xml = libxml::has_package_hint(source);
    let vm_xml = xml && libxml::vm_hint(source);
    let vm = has_vm_hint(source);
    let lambda = source.contains("handler");
    let lambda_vm = lambda && vm;
    let lambda_eval = lambda && evaluation::has_hint(source, Environment::Node);
    let automation = browser_automation::has_hint(source);
    let lambda_automation = lambda && automation;
    if !(express
        || nest_redirect
        || notevil_audit
        || vm_xml
        || lambda_vm
        || lambda_eval
        || lambda_automation)
    {
        return Vec::new();
    }
    let render = source.contains("render");
    let redirect = source.contains("redirect");
    let deliveries = ["send", "write", "end", "json"]
        .into_iter()
        .any(|method| source.contains(method));
    let lower = source.to_ascii_lowercase();
    let headers =
        lower.contains("access-control-allow-origin") || lower.contains("x-frame-options");
    let filesystem = node_filesystem::has_module_hint(source);
    let other_sinks = ["pg", "axios", "child_process"]
        .iter()
        .any(|name| source.contains(name));
    let bound = BoundChecks {
        responses: render || redirect || deliveries || headers,
        filesystem,
        xml,
        vm,
        automation,
        jwt_claims: express && source.contains("jsonwebtoken") && source.contains("decode"),
        module_loading: source.contains("require"),
        third_party_vm: third_party_vm::has_hint(source),
    };
    if !(nest_redirect
        || notevil_audit
        || vm_xml
        || lambda_vm
        || lambda_eval
        || lambda_automation
        || bound.any()
        || other_sinks)
    {
        return Vec::new();
    }
    let review = Review {
        path,
        source,
        calls: NodeCalls::new(root, source),
    };
    let mut findings = if vm_xml {
        libxml::inspect_vm(&review, root)
    } else {
        Vec::new()
    };
    if nest_redirect {
        findings.extend(redirects::nestjs::inspect(&review, root));
    }
    if notevil_audit {
        findings.extend(notevil::inspect(&review, root));
    }
    if lambda_vm || lambda_eval || lambda_automation {
        findings.extend(lambda::inspect(
            &review,
            root,
            lambda_vm,
            lambda_eval,
            lambda_automation,
        ));
    }
    if !express {
        return findings;
    }
    if other_sinks {
        findings.extend(
            descendants(root)
                .filter_map(|call| {
                    inline_route(call, &review.calls, source).map(|route| route.handler)
                })
                .flat_map(|handler| review.inspect_handler(handler)),
        );
    }
    if bound.any() {
        findings.extend(review.inspect_bound_routes(root, bound));
    }
    findings
}

#[derive(Clone, Copy)]
struct BoundChecks {
    responses: bool,
    filesystem: bool,
    xml: bool,
    vm: bool,
    automation: bool,
    jwt_claims: bool,
    module_loading: bool,
    third_party_vm: bool,
}

impl BoundChecks {
    fn any(self) -> bool {
        self.responses
            || self.filesystem
            || self.xml
            || self.vm
            || self.automation
            || self.jwt_claims
            || self.module_loading
            || self.third_party_vm
    }
}

struct Review<'t, 's> {
    source: &'s str,
    path: &'s str,
    calls: NodeCalls<'t, 's>,
}

impl<'t> Review<'t, '_> {
    fn inspect_handler(&self, handler: Node<'t>) -> Vec<AgentFinding> {
        let Some((request, body)) =
            request_parameter(handler).zip(handler.child_by_field_name("body"))
        else {
            return Vec::new();
        };
        let name = text(request, self.source);
        if descendants(body).any(|node| self.reassigns_request(node, name)) {
            return Vec::new();
        }
        descendants(body)
            .filter_map(|sink| self.inspect_sink(handler, sink, name))
            .collect()
    }

    fn inspect_sink(
        &self,
        handler: Node<'t>,
        sink: Node<'t>,
        request: &str,
    ) -> Option<AgentFinding> {
        if sink.kind() != "call_expression" || enclosing_function(sink) != Some(handler) {
            return None;
        }
        let (rule, cwe) = self.sink(sink)?;
        let argument = self.sink_argument(rule, sink)?;
        if rule.id == URL.id && self.has_fixed_url_guard(sink, argument) {
            return None;
        }
        let origin = string_flow::origin(&self.calls, argument, 16, &|value, _| {
            self.request_source(value, request, handler)
        })?;
        Some(self.finding(sink, rule, cwe, std::iter::once(origin)))
    }

    fn finding(
        &self,
        sink: Node<'t>,
        rule: &Rule,
        cwe: &str,
        related: impl IntoIterator<Item = Node<'t>>,
    ) -> AgentFinding {
        let mut finding = rule.finding(
            location(self.path, sink, self.source),
            related
                .into_iter()
                .map(|node| location(self.path, node, self.source))
                .collect(),
        );
        finding
            .meta
            .get_or_insert_with(Default::default)
            .insert("cwe".into(), serde_json::json!([cwe]));
        finding
    }

    fn inspect_bound_routes(&self, root: Node<'t>, checks: BoundChecks) -> Vec<AgentFinding> {
        let mut modules = Vec::new();
        if checks.filesystem {
            modules.extend_from_slice(node_filesystem::MODULES);
        }
        if checks.xml {
            modules.extend_from_slice(libxml::PACKAGES);
        }
        if checks.vm {
            modules.extend_from_slice(VM_MODULES);
        }
        if checks.automation {
            modules.extend_from_slice(browser_automation::MODULES);
        }
        if checks.jwt_claims {
            modules.extend_from_slice(jwt_claims::MODULES);
        }
        if checks.third_party_vm {
            modules.extend_from_slice(third_party_vm::MODULES);
        }
        let writes = BindingWrites::new(root, &self.calls, &modules);
        let commonjs = checks
            .module_loading
            .then(|| loading::commonjs_context(self, root, &writes))
            .flatten();
        let mut handlers = BTreeMap::new();
        for registration in descendants(root) {
            if let Some(handler) =
                registered_handler(registration, &self.calls, &writes, self.source)
            {
                let (_, registrations) = handlers
                    .entry(handler.start_byte())
                    .or_insert_with(|| (handler, Vec::new()));
                if handler.kind() == "function_declaration" {
                    registrations.push(registration);
                } else if let Some(path) = first_argument(registration) {
                    registrations.push(path);
                    if let Some(callee) = registration.child_by_field_name("function") {
                        if callee.end_position().row < path.start_position().row {
                            registrations.push(callee);
                        }
                    }
                }
            }
        }
        handlers
            .into_values()
            .flat_map(|(handler, registrations)| {
                self.inspect_bound_handler(
                    handler,
                    &registrations,
                    &writes,
                    checks,
                    commonjs.as_ref(),
                )
            })
            .collect()
    }

    fn inspect_bound_handler(
        &self,
        handler: Node<'t>,
        registrations: &[Node<'t>],
        writes: &BindingWrites<'_>,
        checks: BoundChecks,
        commonjs: Option<&super::web::ambient::Ambient<'_, 't, '_>>,
    ) -> Vec<AgentFinding> {
        let Some((pattern, body)) = parameter(handler, 0).zip(handler.child_by_field_name("body"))
        else {
            return Vec::new();
        };
        let response = parameter(handler, 1).filter(|response| {
            (checks.responses || checks.jwt_claims)
                && self.calls.unique_binding(*response) == Some(*response)
                && !writes.reassigned(*response)
        });
        if response.is_none()
            && !checks.filesystem
            && !checks.xml
            && !checks.vm
            && !checks.automation
            && !checks.jwt_claims
            && commonjs.is_none()
            && !checks.third_party_vm
        {
            return Vec::new();
        }
        let request = match pattern.kind() {
            "identifier"
                if self.calls.unique_binding(pattern) == Some(pattern)
                    && !writes.member_changed(pattern, request_collection) =>
            {
                RequestInputs::Object(pattern)
            }
            "object_pattern" => RequestInputs::Destructured(self.request_bindings(pattern, writes)),
            _ => return Vec::new(),
        };
        let initializer = |value| self.calls.stable_initializer(value, writes);
        let source = |value, _| self.bound_request_source(value, &request, writes);
        let cdp = checks.automation && self.source.contains("chrome-remote-interface");
        let mut findings = if checks.jwt_claims {
            jwt_claims::inspect(
                self,
                handler,
                body,
                &request,
                response,
                registrations,
                writes,
            )
        } else {
            Vec::new()
        };
        for sink in descendants(body)
            .filter(|sink| matches!(sink.kind(), "call_expression" | "new_expression"))
        {
            let scope = enclosing_function(sink);
            let in_handler = scope == Some(handler);
            if checks.automation
                && sink.kind() == "call_expression"
                && (in_handler
                    || cdp
                        && scope.is_some_and(|callback| {
                            browser_automation::cdp::in_callback(self, callback, handler, writes)
                        }))
            {
                findings.extend(browser_automation::finding(
                    self,
                    sink,
                    registrations,
                    writes,
                    |part| delivery::request_source(self, part, &request, writes),
                ));
            }
            if !in_handler {
                continue;
            }
            if checks.vm {
                findings.extend(node_vm::express_finding(
                    self,
                    sink,
                    &request,
                    registrations,
                    writes,
                ));
            }
            if checks.third_party_vm {
                findings.extend(third_party_vm::finding(
                    self,
                    sink,
                    &request,
                    registrations,
                    writes,
                ));
            }
            if sink.kind() != "call_expression" {
                continue;
            }
            if checks.filesystem {
                findings.extend(node_filesystem::finding(
                    self,
                    sink,
                    &request,
                    registrations,
                    writes,
                ));
            }
            if checks.xml {
                findings.extend(libxml::request_finding(
                    self,
                    sink,
                    &request,
                    registrations,
                    writes,
                ));
            }
            if let Some(commonjs) = commonjs {
                findings.extend(loading::finding(
                    self,
                    commonjs,
                    sink,
                    &request,
                    registrations,
                    writes,
                ));
            }
            let Some(response) = response else {
                continue;
            };
            findings.extend(
                self.bound_response_arguments(sink, response, writes)
                    .into_iter()
                    .filter_map(move |(site, argument, rule, cwe)| {
                        if self.has_fixed_value_guard(sink, argument, &initializer, &|literal| {
                            headers::trusted_guard_value(rule, literal)
                        }) || self.replaces_header_before_sending(sink, response, rule, writes)
                        {
                            return None;
                        }
                        let origin = string_flow::origin_with_initializer(
                            argument,
                            16,
                            &initializer,
                            &source,
                        )?;
                        let related = std::iter::once(origin)
                            .chain((site != sink).then_some(sink))
                            .chain(registrations.iter().copied());
                        Some(self.finding(site, rule, cwe, related))
                    })
                    .chain(redirects::finding(
                        self,
                        sink,
                        response,
                        &request,
                        registrations,
                        writes,
                    ))
                    .chain(body::finding(
                        self,
                        sink,
                        response,
                        &request,
                        registrations,
                        writes,
                    ))
                    .chain(files::finding(
                        self,
                        sink,
                        response,
                        &request,
                        registrations,
                        writes,
                    )),
            );
        }
        findings
    }

    fn bound_response_arguments(
        &self,
        call: Node<'t>,
        response: Node<'t>,
        writes: &BindingWrites<'_>,
    ) -> Vec<(Node<'t>, Node<'t>, &'static Rule, &'static str)> {
        let Some((receiver, Some(method))) = call
            .child_by_field_name("function")
            .and_then(|callee| self.access(callee))
        else {
            return Vec::new();
        };
        if !matches!(
            method,
            "render" | "set" | "header" | "setHeader" | "writeHead"
        ) || self.calls.unique_binding(receiver) != Some(response)
            || writes.member_changed(response, |member| member == method)
        {
            return Vec::new();
        }
        if method == "render" {
            return first_argument(call)
                .map(|arg| (call, arg, &RENDER, "CWE-706"))
                .into_iter()
                .collect();
        }
        headers::candidates(&self.calls, writes, call, method, self.source)
    }

    fn replaces_header_before_sending(
        &self,
        sink: Node<'t>,
        response: Node<'t>,
        rule: &Rule,
        writes: &BindingWrites<'_>,
    ) -> bool {
        let Some(header) = headers::policy_name(rule) else {
            return false;
        };
        let Some((_, Some("set" | "header" | "setHeader"))) = sink
            .child_by_field_name("function")
            .and_then(|callee| self.access(callee))
        else {
            return false;
        };
        let Some(statement) = sink
            .parent()
            .filter(|node| node.kind() == "expression_statement")
        else {
            return false;
        };
        if statement
            .parent()
            .is_none_or(|block| block.kind() != "statement_block")
        {
            return false;
        }
        let Some(next) =
            std::iter::successors(statement.next_named_sibling(), Node::next_named_sibling)
                .find(|sibling| sibling.kind() != "comment")
                .filter(|sibling| sibling.kind() == "expression_statement")
                .and_then(|sibling| string_flow::meaningful_children(sibling).next())
                .filter(|call| call.kind() == "call_expression")
        else {
            return false;
        };
        let Some((receiver, Some(method))) = next
            .child_by_field_name("function")
            .and_then(|callee| self.access(callee))
        else {
            return false;
        };
        if self.calls.unique_binding(receiver) != Some(response)
            || writes.member_changed(response, |member| member == method)
        {
            return false;
        }
        let Some(arguments) = next.child_by_field_name("arguments") else {
            return false;
        };
        let args: Vec<_> = string_flow::meaningful_children(arguments).collect();
        match (method, args.as_slice()) {
            ("removeHeader", [name]) => string_literal(*name, self.source)
                .is_some_and(|name| name.eq_ignore_ascii_case(header)),
            ("set" | "header" | "setHeader", [name, value]) => {
                string_literal(*name, self.source)
                    .is_some_and(|name| name.eq_ignore_ascii_case(header))
                    && string_literal(*value, self.source).is_some()
            }
            ("writeHead", [status, object])
                if status.kind() == "number"
                    && object.kind() == "object"
                    && text(*status, self.source)
                        .parse::<u16>()
                        .is_ok_and(|code| (200..=599).contains(&code)) =>
            {
                headers::inert_literal_object(*object, self.source)
                    && headers::candidates(&self.calls, writes, next, method, self.source)
                        .iter()
                        .any(|(_, _, policy, _)| policy.id == rule.id)
            }
            _ => false,
        }
    }

    fn request_bindings(&self, pattern: Node<'t>, writes: &BindingWrites<'_>) -> Vec<Node<'t>> {
        string_flow::meaningful_children(pattern)
            .filter_map(|part| {
                let (name, binding) = match part.kind() {
                    "shorthand_property_identifier_pattern" => (text(part, self.source), part),
                    "pair_pattern" => (
                        text(part.child_by_field_name("key")?, self.source),
                        part.child_by_field_name("value")?,
                    ),
                    _ => return None,
                };
                (request_collection(name)
                    && self.calls.unique_binding(binding) == Some(binding)
                    && !writes.member_changed(binding, |_| true))
                .then_some(binding)
            })
            .collect()
    }

    fn bound_request_source(
        &self,
        original: Node<'t>,
        request: &RequestInputs<'t>,
        writes: &BindingWrites<'_>,
    ) -> Option<Node<'t>> {
        if let RequestInputs::Object(binding) = request {
            if original.kind() == "call_expression" {
                let (receiver, Some(method @ ("get" | "header"))) =
                    self.access(original.child_by_field_name("function")?)?
                else {
                    return None;
                };
                let mut arguments =
                    string_flow::meaningful_children(original.child_by_field_name("arguments")?);
                if self.calls.unique_binding(receiver) == Some(*binding)
                    && !writes.member_changed(*binding, |member| member == method)
                    && string_literal(arguments.next()?, self.source).is_some()
                    && arguments.next().is_none()
                {
                    return Some(original);
                }
                return None;
            }
        }
        let mut value = original;
        loop {
            match request {
                RequestInputs::Object(binding) => {
                    let (object, property) = self.access(value)?;
                    if self.calls.unique_binding(object) == Some(*binding) {
                        return property.is_some_and(request_collection).then_some(original);
                    }
                    value = object;
                }
                RequestInputs::Destructured(bindings) => {
                    if self
                        .calls
                        .unique_binding(value)
                        .is_some_and(|binding| bindings.contains(&binding))
                    {
                        return Some(original);
                    }
                    value = self.access(value)?.0;
                }
            }
        }
    }

    fn access(&self, node: Node<'t>) -> Option<(Node<'t>, Option<&str>)> {
        match node.kind() {
            "member_expression" => self
                .calls
                .member(node)
                .map(|(object, member)| (object, Some(member))),
            "subscript_expression" => Some((
                node.child_by_field_name("object")?,
                string_literal(node.child_by_field_name("index")?, self.source),
            )),
            _ => None,
        }
    }

    fn sink_argument(&self, rule: &Rule, call: Node<'t>) -> Option<Node<'t>> {
        let first = first_argument(call)?;
        if rule.id == SQL.id {
            if let Some(config) = self.calls.options_object(first, call) {
                return property(config, "text", self.source).map(|(_, value)| value);
            }
        }
        Some(first)
    }

    fn sink(&self, call: Node<'t>) -> Option<(&'static Rule, &'static str)> {
        const MODULES: &[&str] = &["node:child_process", "child_process", "axios"];
        if let Some(api) = self.calls.resolve(call, MODULES) {
            return match api {
                ("node:child_process" | "child_process", "exec") => Some((&SHELL, "CWE-78")),
                ("axios", "get" | "post") => Some((&URL, "CWE-918")),
                _ => None,
            };
        }
        let (receiver, "query") = self.calls.member(call.child_by_field_name("function")?)? else {
            return None;
        };
        let constructor = self.calls.const_initializer(receiver).unwrap_or(receiver);
        if constructor.kind() != "new_expression" {
            return None;
        }
        matches!(
            self.calls.resolve(constructor, &["pg"]),
            Some(("pg", "Client" | "Pool"))
        )
        .then_some((&SQL, "CWE-89"))
    }

    fn request_source(&self, node: Node<'t>, request: &str, handler: Node<'t>) -> Option<Node<'t>> {
        let (collection, _) = self.calls.member(node)?;
        let (receiver, name) = self.calls.member(collection)?;
        if matches!(name, "query" | "params" | "body")
            && receiver.kind() == "identifier"
            && text(receiver, self.source) == request
            && self.calls.binding_scope(receiver) == Some(handler)
            && enclosing_function(node) == Some(handler)
        {
            Some(node)
        } else {
            None
        }
    }

    fn reassigns_request(&self, node: Node<'t>, request: &str) -> bool {
        if !matches!(
            node.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        ) {
            return false;
        }
        let Some(mut target) = node.child_by_field_name("left") else {
            return false;
        };
        while let Some((receiver, _)) = self.calls.member(target) {
            target = receiver;
        }
        target.kind() == "identifier" && text(target, self.source) == request
    }

    fn has_fixed_value_guard(
        &self,
        sink: Node<'t>,
        argument: Node<'t>,
        initializer: &impl Fn(Node<'t>) -> Option<Node<'t>>,
        allowed: &impl Fn(&str) -> bool,
    ) -> bool {
        let Some(binding) = self.calls.unique_binding(argument) else {
            return false;
        };
        initializer(argument).is_some()
            && preceding_statement(sink)
                .and_then(rejection_guard)
                .is_some_and(|(condition, reject)| {
                    reject.kind() == "return_statement"
                        && self.rejects_unlisted_values(condition, binding, allowed, 12)
                })
    }

    fn rejects_unlisted_values(
        &self,
        node: Node<'t>,
        binding: Node<'t>,
        allowed: &impl Fn(&str) -> bool,
        fuel: usize,
    ) -> bool {
        let Some(fuel) = fuel.checked_sub(1) else {
            return false;
        };
        if node.kind() == "parenthesized_expression" {
            return string_flow::meaningful_children(node)
                .next()
                .is_some_and(|child| self.rejects_unlisted_values(child, binding, allowed, fuel));
        }
        let Some((operator, left, right)) = node
            .child_by_field_name("operator")
            .zip(node.child_by_field_name("left"))
            .zip(node.child_by_field_name("right"))
            .map(|((operator, left), right)| (operator, left, right))
        else {
            return false;
        };
        match operator.kind() {
            "&&" => {
                self.rejects_unlisted_values(left, binding, allowed, fuel)
                    && self.rejects_unlisted_values(right, binding, allowed, fuel)
            }
            "!==" => {
                (self.calls.unique_binding(left) == Some(binding)
                    && string_literal(right, self.source).is_some_and(allowed))
                    || (self.calls.unique_binding(right) == Some(binding)
                        && string_literal(left, self.source).is_some_and(allowed))
            }
            _ => false,
        }
    }

    fn has_fixed_url_guard(&self, sink: Node<'t>, argument: Node<'t>) -> bool {
        if self.calls.const_initializer(argument).is_none() {
            return false;
        }
        let Some(previous) = preceding_statement(sink) else {
            return false;
        };
        let Some((condition, reject)) = rejection_guard(previous) else {
            return false;
        };
        if condition.kind() != "binary_expression"
            || condition
                .child_by_field_name("operator")
                .is_none_or(|operator| operator.kind() != "!==")
        {
            return false;
        }
        let same_value = condition.child_by_field_name("left").is_some_and(|name| {
            name.kind() == "identifier"
                && text(name, self.source) == text(argument, self.source)
                && self.calls.const_initializer(name) == self.calls.const_initializer(argument)
        });
        let fixed_https = condition
            .child_by_field_name("right")
            .and_then(|literal| string_literal(literal, self.source))
            .is_some_and(|url| url.starts_with("https://") && url.len() > "https://".len());
        same_value && fixed_https && reject.kind() == "return_statement"
    }
}

enum RequestInputs<'t> {
    Object(Node<'t>),
    Destructured(Vec<Node<'t>>),
}

fn request_collection(name: &str) -> bool {
    matches!(name, "query" | "params" | "body" | "cookies" | "headers")
}

fn request_parameter(handler: Node<'_>) -> Option<Node<'_>> {
    let request = parameter(handler, 0)?;
    (request.kind() == "identifier").then_some(request)
}

fn parameter(handler: Node<'_>, position: usize) -> Option<Node<'_>> {
    let param = if let Some(solo) = handler.child_by_field_name("parameter") {
        (position == 0).then_some(solo)?
    } else {
        string_flow::meaningful_children(handler.child_by_field_name("parameters")?)
            .nth(position)?
    };
    if param.kind() == "required_parameter" {
        param.child_by_field_name("pattern")
    } else {
        Some(param)
    }
}

fn enclosing_function(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), |part| part.parent()).find(|part| {
        is_function(*part)
            || matches!(
                part.kind(),
                "generator_function" | "generator_function_declaration"
            )
    })
}

fn preceding_statement(sink: Node<'_>) -> Option<Node<'_>> {
    let stmt = std::iter::successors(sink.parent(), |part| part.parent())
        .take_while(|part| !is_function(*part))
        .find(|part| {
            part.parent()
                .is_some_and(|parent| parent.kind() == "statement_block")
        })?;
    std::iter::successors(stmt.prev_named_sibling(), |part| part.prev_named_sibling())
        .find(|part| part.kind() != "comment")
}

fn rejection_guard(statement: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if statement.kind() != "if_statement" || statement.child_by_field_name("alternative").is_some()
    {
        return None;
    }
    let condition = statement.child_by_field_name("condition")?;
    let comparison = string_flow::meaningful_children(condition).next()?;
    let mut reject = statement.child_by_field_name("consequence")?;
    if reject.kind() == "statement_block" {
        let mut children = string_flow::meaningful_children(reject);
        reject = children.next()?;
        (children.next().is_none()).then_some(())?;
    }
    Some((comparison, reject))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn express_render_requires_the_registered_response_binding() {
        let source = r#"import express from 'express';
import type { Request, Response } from 'express';
const app = express();
const replacement = { render: (_view: unknown) => {} };
function view(req: Request, response: Response) {
    return response.render(req.headers['x-view']);
}
app.head('/one', view);
app.get('/two', view);
app.get('/inline', ({cookies}: Request, res: Response) => res.render(cookies.view));
app.get('/data', (req, res) => res.render('home', {label: req.query.view}));
app.get('/shadow', (req, res) => { { const res = replacement; res.render(req.query.view); } });
app.get('/write', (req, res) => { res['render'] = replacement.render; res.render(req.query.view); });
"#;
        let tree = parser_for(Language::TypeScript)
            .unwrap()
            .parse(source, None)
            .unwrap();
        let hits: Vec<_> = inspect("entry.ts", source, tree.root_node())
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RENDER.id))
            .collect();
        assert_eq!(
            hits.iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            [6, 10]
        );
        assert_eq!(
            hits[0]
                .related_locations
                .as_ref()
                .unwrap()
                .iter()
                .map(|site| site.range.start_line)
                .collect::<Vec<_>>(),
            [6, 8, 9]
        );
    }
}
