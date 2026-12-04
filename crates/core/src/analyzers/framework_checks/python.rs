mod ai_attribution;
mod ai_output_budget;
mod ai_refusal;
mod ai_system_instructions;
mod ai_safety_settings;
pub(super) use ai_safety_settings::inspect as inspect_ai_safety_settings;
pub(super) use ai_system_instructions::{
    inspect as inspect_sdk_system_instructions, inspect_openai_chat_system_roles,
};
pub(super) use ai_attribution::inspect as inspect_sdk_attribution;
mod arguments;
mod attrs_defaults;
mod bindings;
mod boto3;
mod cache;
mod callable_usage;
mod calls;
mod compatibility;
mod conditions;
mod cors;
mod credentials;
mod sdk_credentials;
mod crypto;
mod crypto_policy;
pub(super) use crypto::digest_224_sites;
pub(super) use crypto_policy::{policy_setting as crypto_policy_setting, run as run_crypto_policies};
mod dask;
mod database;
mod defaults;
mod django;
mod django_compatibility;
mod django_csrf_exempt;
pub(super) use django_csrf_exempt::run as run_django_csrf_session_policy;
mod django_fields;
mod django_foreign_key;
mod django_forms;
mod django_mark_safe;
mod django_mail;
mod django_model_save;
mod django_orm;
mod django_passwords;
mod django_response_cookies;
pub(super) use django_response_cookies::run as run_django_response_cookie_policy;
mod django_settings;
mod django_templates;
mod django_trusted_output;
mod django_urls;
mod django_view_import_identity;
mod duplicates;
mod dynamodb;
mod file_permission_facts;
mod files;
mod flask;
mod hashids;
mod iteration;
mod jinja;
mod jwt;
mod language_correctness;
mod mail;
mod objects;
mod outbound;
mod path_literals;
mod pyramid;

pub use pyramid::{run_pyramid_cookie_policy, run_pyramid_csrf_policy};
pub(in crate::analyzers) use pyramid::{COOKIE_POLICY, CSRF_POLICY};
mod pymongo;
mod private_path_permissions;
pub(super) use private_path_permissions::{
    RULE as PRIVATE_PATH_PERMISSIONS, SETTING as PRIVATE_PATH_PERMISSIONS_SETTING,
    run as run_private_path_permissions,
};
mod pytest_snapshot;
mod redirects;
mod requirements;
mod responses;
mod routes;
mod shared_temp_path;
mod socket_close;
mod sqlalchemy_query;
mod strings;
mod subprocess_argv;
mod transport;
mod unused_result;

use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
    path::Path,
};

use autoreview_schema::Location;

use autoreview_dataflow::lower::python::{CallModel, StatementEffect};
use autoreview_langsupport::Language;
use tree_sitter::Node;

use self::bindings::{scopes, Scope};
use super::{children, descendants, location, text, AgentFinding, Rule};

const COMPARISON_REFERENCE: &str = "https://docs.python.org/3/reference/expressions.html#is-not";

pub(in crate::analyzers) struct PythonBindings<'file, 'tree> {
    bindings: bindings::Bindings<'file, 'tree>,
    source: &'file str,
    project: &'file Path,
    path: &'file str,
    django_models: RefCell<HashMap<String, Option<Location>>>,
    django_foreign_keys: RefCell<django_foreign_key::ImportedRelations>,
    sqlalchemy_legacy: OnceCell<Option<Location>>,
    flask_direct_routes: OnceCell<routes::DirectRoutes<'tree>>,
    flask_literal_endpoints: OnceCell<routes::LiteralEndpoints<'tree>>,
    flask_server_ports: RefCell<HashMap<usize, Option<flask::url_origin::ServerPort>>>,
}

pub(in crate::analyzers) use outbound::OutboundSelection;
pub(in crate::analyzers) const REQUESTS_OUTBOUND_ORIGIN: &str = outbound::REQUEST_ORIGIN;
pub(in crate::analyzers) const URLLIB_OUTBOUND_ORIGIN: &str = outbound::URLLIB_ORIGIN;
pub(in crate::analyzers) const PYTHON_OUTBOUND_PATH: &str = outbound::OUTBOUND_PATH;
pub(in crate::analyzers) const FLASK_HTML_RESPONSE: &str = routes::HTML_RESPONSE_BODY;
pub(in crate::analyzers) const FLASK_REDIRECT_LOCATION: &str = redirects::FLASK_LOCATION;
pub(in crate::analyzers) const FLASK_GENERATED_ORIGIN: &str = flask::url_origin::GENERATED_ORIGIN;
pub(in crate::analyzers) const FLASK_MAIL_LINK_ORIGIN: &str = mail::LINK_ORIGIN;
pub(in crate::analyzers) const FLASK_MAIL_HOST_HEADER: &str = mail::HOST_HEADER;
pub(in crate::analyzers) const DJANGO_REDIRECT_LOCATION: &str = redirects::DJANGO_LOCATION;
pub(in crate::analyzers) const DYNAMIC_STRING_SOURCE: &str = strings::DYNAMIC;
pub(in crate::analyzers) use django::ViewRegistration as DjangoViewRegistration;

impl<'file, 'tree> PythonBindings<'file, 'tree> {
    pub(in crate::analyzers) fn new(
        root: Node<'tree>,
        source: &'file str,
        project: &'file Path,
        path: &'file str,
    ) -> Self {
        Self {
            bindings: bindings::Bindings::new(root, source),
            source,
            project,
            path,
            django_models: RefCell::default(),
            django_foreign_keys: RefCell::default(),
            sqlalchemy_legacy: OnceCell::new(),
            flask_direct_routes: OnceCell::new(),
            flask_literal_endpoints: OnceCell::new(),
            flask_server_ports: RefCell::default(),
        }
    }

    pub(in crate::analyzers) fn resolve(&self, callee: Node<'tree>) -> Option<String> {
        if let Some((target, _)) = django_orm::member_call(self, callee) {
            return Some(target.into());
        }
        let target = self
            .bindings
            .resolve(callee)
            .map(|target| target.name)
            .or_else(|| {
                let target = self.bindings.resolve_aliases(callee)?;
                (target.import.is_some()
                    && matches!(
                        target.name.as_str(),
                        "flask.send_file"
                            | "flask.helpers.send_file"
                            | "flask.send_from_directory"
                            | "flask.helpers.send_from_directory"
                            | "werkzeug.security.safe_join"
                            | "werkzeug.utils.safe_join"
                    ))
                .then_some(target.name)
            })
            .or_else(|| self.asyncio_loop_call(callee))
            .or_else(|| database::member_call(self, callee))
            .or_else(|| database::context_target(self, callee).map(str::to_owned))
            .or_else(|| strings::format_target(self, callee).map(str::to_owned))
            .or_else(|| dynamodb::member_call(self, callee))
            .or_else(|| jinja::member_call(self, callee))?;
        if calls::local_module(self.project, self.path, &target) {
            return None;
        }
        if matches!(
            target.as_str(),
            "werkzeug.security.safe_join" | "werkzeug.utils.safe_join"
        ) && routes::safe_join_has_fixed_directory(self, callee)
        {
            return Some("werkzeug.safe_join.fixed_directory".into());
        }
        Some(target)
    }

    pub(in crate::analyzers) fn model_call(
        &self,
        call: Node<'tree>,
        target: &str,
        event_name: Option<&str>,
    ) -> CallModel {
        if target == "sqlalchemy.text_clause.bindparams" {
            // Bindings are data. The resulting TextClause keeps its original SQL text.
            return CallModel {
                bound_arguments: call
                    .child_by_field_name("arguments")
                    .into_iter()
                    .flat_map(children)
                    .filter(|arg| !arg.is_extra())
                    .enumerate()
                    .map(|(index, _)| index)
                    .collect(),
                result_from_receiver_and_unbound: true,
                ..CallModel::default()
            };
        }
        if let Some(index) = self.subprocess_literal_head(call, target) {
            return CallModel {
                literal_first_sequence_arguments: vec![index],
                ..CallModel::default()
            };
        }
        responses::django_response_model(self, call, target)
            .or_else(|| pyramid::response_model(self, call, target))
            .or_else(|| files::path_model(self, call, target))
            .or_else(|| strings::format_model(self, call, target))
            .or_else(|| database::query_model(self, call, target))
            .unwrap_or_else(|| dynamodb::model_call(self, call, target, event_name))
    }

    fn subprocess_literal_head(&self, call: Node<'tree>, target: &str) -> Option<usize> {
        if !matches!(
            target,
            "subprocess.Popen"
                | "subprocess.run"
                | "subprocess.call"
                | "subprocess.check_call"
                | "subprocess.check_output"
        ) {
            return None;
        }
        let (positionals, keywords) = arguments::call_arguments(self.source, call)?;
        if unparenthesized(*keywords.get("shell")?).kind() != "true" {
            return None;
        }
        let argument = match positionals.as_slice() {
            [argument] if keywords.len() == 1 => *argument,
            [] if keywords.len() == 2 => *keywords.get("args")?,
            _ => return None,
        };
        if unparenthesized(argument).kind() != "identifier" {
            return None;
        }
        // A private local sequence keeps the same first item until this call.
        let sequence = self
            .bindings
            .private_expression(argument, call.start_byte())?;
        if !matches!(sequence.kind(), "list" | "tuple") {
            return None;
        }
        let first = children(sequence).find(|node| !node.is_extra())?;
        arguments::plain_string(first, self.source)?;
        children(call.child_by_field_name("arguments")?)
            .filter(|node| !node.is_extra())
            .position(|node| {
                node == argument || node.child_by_field_name("value") == Some(argument)
            })
    }

    fn asyncio_loop_call(&self, callee: Node<'tree>) -> Option<String> {
        let method = text(callee.child_by_field_name("attribute")?, self.source);
        if !matches!(
            method,
            "subprocess_shell" | "subprocess_exec" | "run_in_executor"
        ) {
            return None;
        }
        let receiver = callee.child_by_field_name("object")?;
        let (initializer, _) = self.bindings.call_origin(receiver)?;
        let target = self
            .bindings
            .resolve(initializer.child_by_field_name("function")?)?;
        let resolved_loop = matches!(
            target.name.as_str(),
            "asyncio.get_event_loop"
                | "asyncio.new_event_loop"
                | "asyncio.get_running_loop"
                | "asyncio.events.get_event_loop"
                | "asyncio.events.new_event_loop"
                | "asyncio.events.get_running_loop"
                | "asyncio.SelectorEventLoop"
                | "asyncio.ProactorEventLoop"
        );
        if !resolved_loop {
            return None;
        }
        if method == "run_in_executor" {
            let call = callee.parent().filter(|node| node.kind() == "call")?;
            let arguments::Argument::Value(function) =
                arguments::argument_at(call, 1, "func", self.source)?
            else {
                return None;
            };
            let target = self.resolve(function)?;
            let builtin = target.strip_prefix("builtins.").unwrap_or(&target);
            return matches!(builtin, "eval" | "exec")
                .then(|| format!("asyncio.loop.run_in_executor.{builtin}"));
        }
        Some(format!("asyncio.loop.{method}"))
    }

    pub(in crate::analyzers) fn sqlalchemy_legacy_evidence(
        &self,
        callee: Node<'tree>,
        target: &str,
    ) -> Option<Location> {
        database::legacy_call_evidence(self, callee, target)
    }

    pub(in crate::analyzers) fn legacy_sqlalchemy_requirement(root: &Path, path: &Path) -> bool {
        database::requirement_line(root, path).is_some_and(|(_, legacy)| legacy)
    }

    pub(in crate::analyzers) fn django_file_origin(
        &self,
        call: Node<'tree>,
        target: &str,
    ) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
        files::django_file_origin(self, call, target)
    }

    pub(in crate::analyzers) fn django_sql_model(&self, callee: Node<'tree>) -> Option<Location> {
        django_orm::member_call(self, callee)?.1
    }

    pub(in crate::analyzers) fn flask_route_parameters(
        &self,
        function: Node<'tree>,
    ) -> Vec<(&'file str, Node<'tree>)> {
        routes::flask_parameters(self, function)
    }

    pub(in crate::analyzers) fn is_module_function(&self, function: Node<'tree>) -> bool {
        self.bindings.is_module_function(function)
    }

    pub(in crate::analyzers) fn outbound_effects(
        &self,
        call: Node<'tree>,
        selection: OutboundSelection,
    ) -> Vec<StatementEffect<'tree>> {
        outbound::effects(self, call, selection)
    }

    pub(in crate::analyzers) fn flask_view_registration(
        &self,
        function: Node<'tree>,
    ) -> Option<Node<'tree>> {
        routes::flask_view_registration(self, function)
    }

    pub(in crate::analyzers) fn flask_generated_origin_apps(
        &self,
        function: Node<'tree>,
    ) -> Vec<Node<'tree>> {
        routes::generated_origin_apps(self, function)
    }

    pub(in crate::analyzers) fn flask_requesting_apps(
        &self,
        function: Node<'tree>,
    ) -> Vec<Node<'tree>> {
        routes::requesting_apps(self, function)
    }

    pub(in crate::analyzers) fn flask_requesting_registration(
        &self,
        function: Node<'tree>,
        factory: Node<'tree>,
    ) -> Option<Node<'tree>> {
        routes::requesting_registration(self, function, factory)
    }

    pub(in crate::analyzers) fn flask_mail_sinks(
        &self,
        call: Node<'tree>,
        apps: &[Node<'tree>],
    ) -> Vec<StatementEffect<'tree>> {
        mail::effects(self, call, apps)
    }

    pub(in crate::analyzers) fn flask_mail_reads_host_header(
        &self,
        expression: Node<'tree>,
    ) -> bool {
        mail::reads_host_header(self, expression)
    }

    pub(in crate::analyzers) fn flask_generated_origin(
        &self,
        expression: Node<'tree>,
        apps: &[Node<'tree>],
    ) -> bool {
        flask::url_origin::request_origin_registration(self, expression, apps).is_some()
    }

    pub(in crate::analyzers) fn flask_generated_origin_evidence(
        &self,
        operand: Node<'tree>,
        apps: &[Node<'tree>],
    ) -> Option<(Node<'tree>, &[Node<'tree>])> {
        let call = arguments::static_value(&self.bindings, operand).0;
        let registration = flask::url_origin::request_origin_registration(self, call, apps)?;
        Some((call, registration))
    }

    pub(in crate::analyzers) fn flask_response_sinks(
        &self,
        statement: Node<'tree>,
        function: Node<'tree>,
    ) -> Vec<StatementEffect<'tree>> {
        routes::response_sinks(self, statement, function)
    }

    pub(in crate::analyzers) fn redirect_response_sinks(
        &self,
        statement: Node<'tree>,
        flask: bool,
    ) -> Vec<StatementEffect<'tree>> {
        redirects::effects(self, statement, flask)
    }

    pub(in crate::analyzers) fn proxy_response_sinks(
        &self,
        statement: Node<'tree>,
    ) -> Vec<StatementEffect<'tree>> {
        responses::sinks(self, statement)
    }

    pub(in crate::analyzers) fn expression_source(
        &self,
        node: Node<'tree>,
    ) -> Option<&'static str> {
        strings::dynamic(self, node).then_some(strings::DYNAMIC)
    }

    pub(in crate::analyzers) fn django_views(
        &self,
        module: Node<'tree>,
    ) -> Vec<DjangoViewRegistration<'tree>> {
        django::views(self, module)
    }

    pub(in crate::analyzers) fn django_annotated_requests(
        &self,
        function: Node<'tree>,
    ) -> Vec<(&'file str, Node<'tree>, bool)> {
        django::annotated_requests(self, function)
    }

    pub(in crate::analyzers) fn django_request_input(
        &self,
        expression: Node<'tree>,
        function: Node<'tree>,
        request_names: &[&str],
    ) -> Option<String> {
        django::request_input(self, expression, function, request_names)
    }

    pub(in crate::analyzers) fn pyramid_requests(
        &self,
        function: Node<'tree>,
    ) -> Vec<(&'file str, Node<'tree>)> {
        pyramid::requests(self, function)
    }

    pub(in crate::analyzers) fn pyramid_request_input(
        &self,
        expression: Node<'tree>,
        function: Node<'tree>,
        requests: &[&str],
    ) -> Option<String> {
        pyramid::request_input(self, expression, function, requests)
    }

    pub(in crate::analyzers) fn pyramid_response_write(
        &self,
        statement: Node<'tree>,
        function: Node<'tree>,
        requests: &[&str],
    ) -> Option<StatementEffect<'tree>> {
        pyramid::response_write(self, statement, function, requests)
    }

    fn unchanged_parameter(
        &self,
        expression: Node<'tree>,
        function: Node<'tree>,
    ) -> Option<&'file str> {
        self.unchanged_parameter_with_writes(expression, function, |_| false)
    }

    fn unchanged_parameter_with_writes(
        &self,
        expression: Node<'tree>,
        function: Node<'tree>,
        permits: impl Fn(Node<'tree>) -> bool + Copy,
    ) -> Option<&'file str> {
        let mut node = unparenthesized(expression);
        while let Some((initializer, _)) = self.bindings.value_with_member_writes(node, permits) {
            node = initializer;
        }
        (node.kind() == "identifier"
            && self.bindings.is_parameter_with_member_writes(node, permits)
            && scopes(node)
                .next()
                .is_some_and(|(_, scope)| scope == Scope::Function(function)))
        .then(|| text(node, self.source))
    }
}

pub(in crate::analyzers) use django::{
    imported_view as django_imported_view, parameter_marker as django_parameter_marker,
};
pub(in crate::analyzers) use pyramid::parameter_marker as pyramid_parameter_marker;

pub(in crate::analyzers) fn parameter_name(parameter: Node<'_>) -> Option<Node<'_>> {
    match parameter.kind() {
        "identifier" => Some(parameter),
        "typed_parameter" => children(parameter)
            .next()
            .filter(|name| name.kind() == "identifier"),
        "default_parameter" | "typed_default_parameter" => parameter.child_by_field_name("name"),
        _ => None,
    }
}

const FINALLY_TRANSFER: Rule = Rule {
    id: "python-control-flow-exits-finally",
    category: "correctness",
    subcategories: &["correctness.exception-handling"],
    title: "Control flow leaves a Python finally block",
    message: "Leaving this finally block can discard a pending exception or override a pending return. Move the transfer after cleanup.",
    reference: "https://peps.python.org/pep-0765/",
};

const SELF_IDENTITY: Rule = Rule {
    id: "python-self-identity-comparison",
    category: "correctness",
    subcategories: &["correctness.comparisons"],
    title: "Python identity comparison uses the same name twice",
    message: "Both operands name the same object. Check whether one operand was meant to refer to a different object or sentinel.",
    reference: COMPARISON_REFERENCE,
};

const STRING_IDENTITY: Rule = Rule {
    id: "python-string-identity-comparison",
    title: "Python identity comparison uses a string or bytes literal",
    message: "Identity compares objects. Use equality to compare the contents of a string or bytes value.",
    ..SELF_IDENTITY
};

const NEGATED_IDENTITY: Rule = Rule {
    id: "python-identity-compares-negated-value",
    title: "Python identity comparison applies not to an operand",
    message: "The parenthesized not expression evaluates to a Boolean before the identity comparison. Use is not if you meant to negate the comparison.",
    ..SELF_IDENTITY
};

const ADJACENT_STRINGS: Rule = Rule {
    id: "python-implicit-string-concat-in-collection",
    category: "correctness",
    subcategories: &["correctness.collection-initialization"],
    title: "Adjacent string literals form one collection element",
    message: "Python joins these literals into a single element. Add a comma if they represent separate elements, or group them explicitly if you intend to concatenate them.",
    reference: "https://docs.python.org/3/reference/expressions.html#string-concatenation",
};

const NON_EXCEPTION_RAISE: Rule = Rule {
    id: "python-raise-non-exception-literal",
    category: "correctness",
    subcategories: &["correctness.exception-handling"],
    title: "Python raise uses a non-exception literal",
    message: "This value is not an exception. Raise a BaseException subclass or instance, or use a bare raise to re-raise the active exception.",
    reference: "https://docs.python.org/3/reference/simple_stmts.html#the-raise-statement",
};

const RETURN_OUTSIDE_FUNCTION: Rule = Rule {
    id: "python-return-outside-function",
    category: "correctness",
    subcategories: &["correctness.control-flow"],
    title: "Python return is outside a function body",
    message: "Python rejects return at module scope and in class bodies. Keep this statement inside the function that returns the value.",
    reference: "https://docs.python.org/3/reference/simple_stmts.html#the-return-statement",
};

const UNREACHABLE_AFTER_RETURN: Rule = Rule {
    id: "python-unreachable-after-return",
    title: "Python statement cannot run after this return",
    message: "This statement follows an unconditional return in the same block. Remove it or move it before the return if it should run.",
    ..RETURN_OUTSIDE_FUNCTION
};

pub(super) const RULES: &[&Rule] = &[
    &FINALLY_TRANSFER,
    &SELF_IDENTITY,
    &STRING_IDENTITY,
    &NEGATED_IDENTITY,
    &ADJACENT_STRINGS,
    &NON_EXCEPTION_RAISE,
    &RETURN_OUTSIDE_FUNCTION,
    &UNREACHABLE_AFTER_RETURN,
    &calls::BLOCKING_SLEEP,
    &calls::DISCARDED_PROCESS_STATUS,
    &subprocess_argv::RULE,
    &calls::TEMPFILE_NAME_RACE,
    &calls::DEBUGGER,
    &calls::INTERACTIVE_EXIT,
    &calls::DISCARDED_EXECUTOR_RESULT,
    &cache::ONE_SHOT_CACHE,
    &files::WRITE_READ_ONLY,
    &files::EXPLICIT_TEXT_ENCODING,
    &compatibility::RULE,
    &django_compatibility::RULE,
    &files::REOPEN_BEFORE_CLOSE,
    &files::OPEN_AT_FUNCTION_EXIT,
    &socket_close::RULE,
    &sqlalchemy_query::COUNT_MATERIALIZES_QUERY,
    &sqlalchemy_query::DISCARDS_DELETE_STATEMENT,
    &sqlalchemy_query::DYNAMIC_TEXT_IN_FILTER,
    &sqlalchemy_query::PYTHON_OPERATOR_IN_FILTER,
    &files::READ_UNFLUSHED_TEMPFILE,
    &defaults::MUTATED_DEFAULT,
    &attrs_defaults::RULE,
    &jinja::AUTOESCAPE_DISABLED,
    &flask::IMPORT_TIME_SERVER,
    &flask::RELEASE_COMPATIBILITY,
    &flask::STRICT_JSON_WRONG_MEDIA,
    &flask::DEBUG_ENABLED,
    &flask::SECRET_KEY,
    &flask::CSRF_DISABLED,
    &flask::COOKIE_FLAGS,
    &flask::WILDCARD_CORS,
    &cors::WILDCARD_ASGI_ORIGINS,
    &routes::DUPLICATE_ENDPOINT,
    &routes::JSON_TEXT,
    &routes::CACHE_IGNORES_QUERY,
    &routes::GET_MUTATES_SESSION,
    &boto3::HARDCODED_CREDENTIAL,
    &crypto::RSA_SIZE,
    &crypto::PYCRYPTODOME_RSA_SIZE,
    &crypto::DSA_SIZE,
    &crypto::EC_SIZE,
    &crypto::WEAK_HASH,
    &crypto::LEGACY_ENCRYPTION,
    &crypto::ECB_ENCRYPTION,
    &crypto::AES_EMPTY_KEY,
    &crypto_policy::AUTHENTICATION,
    &crypto_policy::TLS_CIPHERS,
    &dask::ENCRYPTION_DISABLED,
    &pyramid::SECURE,
    &pyramid::HTTP_ONLY,
    &transport::TLS_VERIFICATION,
    &transport::CLEARTEXT_URL,
    &transport::PLAIN_FTP,
    &transport::SSH_HOST_KEY,
    &transport::LOGGING_LISTENER,
    &transport::OLD_TLS,
    &transport::REQUEST_TIMEOUT,
    &transport::RESPONSE_JSON,
    &transport::RESPONSE_STATUS,
    &iteration::LIST_MUTATION,
    &iteration::DICT_DELETION,
    &callable_usage::UNCALLED_METHOD,
    &callable_usage::UNREFERENCED_INNER,
    &conditions::SELF_COMPARISON,
    &conditions::STRING_CONDITION,
    &conditions::TRUTHINESS_REJECTS_ZERO,
    &duplicates::DICT_KEY,
    &duplicates::SET_ELEMENT,
    &language_correctness::CONDITIONAL_LIST_CONCAT,
    &language_correctness::INHERITED_METHOD_CONFLICT,
    &language_correctness::HASHES_UNHASHABLE_EQUALITY_CLASS,
    &duplicates::OVERWRITTEN_DICT_KEY,
    &duplicates::IDENTICAL_BRANCHES,
    &duplicates::REPEATED_ELIF,
    &credentials::PASSWORD_DEFAULT,
    &pymongo::RULE,
    &jwt::SIGNATURE_DISABLED,
    &jwt::UNSIGNED_TOKEN,
    &jwt::HARDCODED_KEY,
    &jwt::PASSWORD_CLAIM,
    &django_model_save::RULE,
    &django_forms::RAW_POST_AFTER_VALIDATION,
    &django_trusted_output::TRUSTED_HTML,
    &django_mail::REQUEST_HTML,
    &shared_temp_path::RULE,
    &private_path_permissions::RULE,
    &django_response_cookies::COOKIE_SECURITY_POLICY,
    &django_csrf_exempt::RULE,
    &django_passwords::EMPTY_PASSWORD,
    &django_passwords::EMPTY_DEFAULT,
    &django_passwords::UNVALIDATED_POST_PASSWORD,
    &django_fields::BLANK_UNIQUE_CHAR_FIELD,
    &django_fields::BLANK_UNIQUE_TEXT_FIELD,
    &django_fields::REDUNDANT_STRING_NULL,
    &django_fields::NON_TEXT_BLANK_NEEDS_NULL,
    &django_fields::DECIMAL_MONEY_FIELD,
    &django_foreign_key::DIRECT_ID,
    &django_templates::GLOBALS_CONTEXT,
    &django_templates::LOCALS_CONTEXT,
    &django_templates::AUTOESCAPE_DISABLED,
    &django_mark_safe::DYNAMIC_MARK_SAFE,
    &django_settings::BACKEND_AUTOESCAPE_DISABLED,
    &django_settings::HASHIDS_SECRET_KEY,
    &django_settings::DRF_DEFAULT_THROTTLING,
    &ai_output_budget::LOOP_WITHOUT_EXIT,
    &ai_refusal::ANTHROPIC_REFUSAL,
    &ai_refusal::OPENAI_REFUSAL,
    &flask::HASHIDS_SECRET_KEY,
    &pytest_snapshot::PATCHED_PATH,
    &django_urls::DUPLICATE_PATH,
    &django_urls::CONFLICTING_PATH,
    &django_urls::PATH_ALIASES,
    &django_urls::DUPLICATE_NAME,
    &responses::DJANGO_MANUAL_JSON_RESPONSE,
    &django_orm::QUERYSET_LEN_METHOD,
];

pub(super) const DRF_THROTTLE_POLICY_ID: &str = django_settings::DRF_DEFAULT_THROTTLING.id;
pub(super) const DRF_THROTTLE_POLICY_SETTING: &str =
    "artifactChecks.djangoRestFrameworkDefaultThrottling";
pub(super) const DASK_ENCRYPTION_POLICY_ID: &str = dask::ENCRYPTION_DISABLED.id;
pub(super) const DASK_ENCRYPTION_POLICY_SETTING: &str = "artifactChecks.daskSecurityEncryption";
pub(super) const TEXT_ENCODING_POLICY_ID: &str = files::EXPLICIT_TEXT_ENCODING.id;
pub(super) const TEXT_ENCODING_POLICY_SETTING: &str = "artifactChecks.pythonExplicitTextEncoding";
pub(super) const LIBRARY_VERSION_POLICY_ID: &str = compatibility::RULE.id;
pub(super) const DJANGO_MINIMUM_VERSION_POLICY_ID: &str = django_compatibility::RULE.id;
pub(super) const DJANGO_RESPONSE_COOKIE_POLICY_ID: &str = django_response_cookies::COOKIE_SECURITY_POLICY.id;
pub(super) const DJANGO_RESPONSE_COOKIE_POLICY_SETTING: &str = django_response_cookies::POLICY_SETTING;
pub(super) const LIBRARY_VERSION_POLICY_SETTING: &str = "artifactChecks.pythonMinimumVersion";

pub(super) const BASE_METHOD_POLICY_ID: &str = language_correctness::INHERITED_METHOD_CONFLICT.id;
pub(super) const BASE_METHOD_POLICY_SETTING: &str = "artifactChecks.pythonBaseMethodConflicts";

pub(super) fn django_field_policy_setting(id: &str) -> Option<&'static str> {
    django_fields::policy_setting(id)
}

#[cfg(test)]
fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    run_with_config(root, paths, &Default::default(), &mut Default::default())
}

#[cfg(test)]
fn inspect(project: &Path, path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    inspect_with_config(project, path, source, root, &Default::default(), &mut Default::default())
}

pub(super) fn run_with_config(
    root: &Path,
    paths: &[String],
    config: &autoreview_schema::artifact_config::ArtifactChecksConfig,
    sensitive: &mut crate::analyzers::sensitive_excerpts::SensitiveExcerpts,
) -> Vec<AgentFinding> {
    super::run_sources(
        root,
        paths,
        |language| language == Language::Python,
        |path, source, tree, _| inspect_with_config(root, path, source, tree, config, sensitive),
    )
}

fn inspect_with_config(
    project: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
    config: &autoreview_schema::artifact_config::ArtifactChecksConfig,
    sensitive: &mut crate::analyzers::sensitive_excerpts::SensitiveExcerpts,
) -> Vec<AgentFinding> {
    let file = PythonBindings::new(root, source, project, path);
    let bindings = &file.bindings;
    let file_checks = files::FileChecks {
        project,
        path,
        source,
        bindings,
    };
    let executable = !path.ends_with(".pyi");
    let mut local_dict_writes = duplicates::LocalDictWrites::default();
    let inspect_ai_credentials = ["anthropic", "huggingface_hub", "transformers", "genai", "generativeai", "openai", "cohere", "mistralai"]
        .iter().any(|package| source.contains(package));
    let inspect_security_sdks = ["jwt", "cryptography", "Crypto", "hashlib", "pyramid"]
        .into_iter()
        .any(|module| source.contains(module));
    let inspect_asgi_cors = source.contains("CORSMiddleware")
        && (source.contains("fastapi") || source.contains("starlette"));
    let inspect_flask = source.contains("flask");
    let inspect_anthropic = source.contains("anthropic") && source.contains("messages");
    let inspect_ai_refusal = source.contains("json")
        && (inspect_anthropic || source.contains("openai"));
    let inspect_ai_loop = ["openai", "anthropic", "genai", "generativeai"]
        .into_iter()
        .any(|name| source.contains(name));
    let inspect_openai = config.open_ai_chat_completion_budget
        && source.contains("openai")
        && source.contains("completions");
    let inspect_django_model_save = source.contains("django") && source.contains("save");
    let inspect_django_form = source.contains("django")
        && source.contains("is_valid")
        && source.contains("POST");
    let inspect_django_passwords = inspect_django_model_save && source.contains("set_password");
    let inspect_django_user_creation =
        source.contains("django") && source.contains("create_user");
    let money_fields =
        django_fields::money_fields_for_path(path, &config.django_decimal_money_fields);
    let inspect_django_fields = source.contains("django")
        && (source.contains("CharField")
            || config.django_nullable_nontext_blank_fields
            || config.django_string_field_null_policy
            || config.django_nullable_blank_unique_text_fields
            || !money_fields.is_empty());
    let inspect_django_foreign_keys = source.contains("objects") && source.contains("id");
    let inspect_django_templates = source.contains("django")
        && ["globals", "locals", "autoescape", "False"]
            .iter()
            .any(|term| source.contains(term));
    let inspect_django_mark_safe = source.contains("django") && source.contains("mark_safe");
    let inspect_django_mail =
        source.contains("django") && (source.contains("EmailMessage") || source.contains("send_mail"));
    let inspect_django_trusted_output = source.contains("django") && source.contains("format_html");
    let inspect_shared_temp_path = source.contains("/tmp");
    let inspect_django_json = source.contains("HttpResponse") && source.contains("json");
    let inspect_django_queryset_len = source.contains("len");
    let inspect_hashids = source.contains("hashids") && source.contains("SECRET_KEY");
    let inspect_flask_hashids = inspect_flask
        && source.contains("hashids")
        && (source.contains("SECRET_KEY") || source.contains("secret_key"));
    let inspect_snapshot = source.contains("pytest_snapshot") && source.contains("assert_match");
    let inspect_attrs_defaults = source.contains("attr");
    let inspect_tempfile = source.contains("tempfile");
    let inspect_subprocess_argv = source.contains("subprocess") && source.contains("join");
    let inspect_socket_close = source.contains("shutdown") && source.contains("socket");
    let inspect_sqlalchemy = source.contains("sqlalchemy");
    let inspect_pymongo = source.contains("pymongo");
    let inspect_dask = config.dask_security_encryption && source.contains("distributed");
    let inspect_text_encoding = config.python_explicit_text_encoding && source.contains("open");
    let inspect_transport = [
        "ftplib", "logging", "OpenSSL", "paramiko", "requests", "ssl", "telnetlib", "urllib",
    ]
    .into_iter()
    .any(|module| source.contains(module));
    let mut findings = Vec::new();
    if let Some(minimum) = config.python_minimum_version.filter(|_| executable) {
        compatibility::inspect(&file, &file_checks, root, minimum, &mut findings);
    }
    if executable {
        if config
            .django_minimum_version
            .is_some_and(|target| target >= django_compatibility::MINIMUM)
        {
            django_compatibility::inspect(&file, root, &mut findings);
        }
        django_urls::inspect(&file, root, &mut findings);
        findings.extend(django_settings::inspect_templates(&file, root));
        if inspect_flask {
            routes::inspect(&file, root, &mut findings);
            flask::inspect_release_compatibility(&file, root, &mut findings);
            if source.contains("flask_caching") {
                findings.extend(routes::inspect_query_cache(&file, root));
            }
        }
    }
    if executable && config.django_rest_framework_default_throttling {
        findings.extend(django_settings::inspect_rest_framework_throttles(
            &file, root,
        ));
    }
    findings.extend(super::sdk_credentials::assignment_findings(path, source, root, sensitive));
    for node in descendants(root) {
        match node.kind() {
            "return_statement" | "break_statement" | "continue_statement" => {
                if node.kind() == "return_statement" {
                    findings.extend(inspect_return(path, source, node));
                }
                if let Some(keyword) = exited_finally(node).and_then(|clause| clause.child(0)) {
                    findings.push(FINALLY_TRANSFER.finding(
                        location(path, node, source),
                        vec![location(path, keyword, source)],
                    ));
                }
            }
            "comparison_operator" => {
                inspect_identity(path, source, node, bindings, &mut findings);
                if executable {
                    findings.extend(conditions::self_comparison(path, source, node));
                }
            }
            "if_statement" | "elif_clause" if executable => {
                findings.extend(conditions::branch(path, source, node));
                findings.extend(callable_usage::method_condition(&file, node));
                if node.kind() == "if_statement" {
                    findings.extend(duplicates::branches(&file, node));
                    if inspect_django_form {
                        findings.extend(django_forms::inspect(&file, node));
                    }
                }
            }
            "while_statement" if executable => {
                findings.extend(callable_usage::method_condition(&file, node));
                if inspect_ai_loop {
                    findings.extend(ai_output_budget::inspect_unbounded_loop(&file, node));
                }
            }
            "dictionary" if executable => findings.extend(duplicates::dictionary(&file, node)),
            "boolean_operator" if executable => {
                findings.extend(conditions::zero_guard(path, source, node));
            }
            "call" if executable => {
                if inspect_ai_refusal {
                    findings.extend(ai_refusal::inspect(&file, node));
                }
                if inspect_dask {
                    findings.extend(dask::inspect(&file, node));
                }
                if inspect_anthropic {
                    findings.extend(ai_output_budget::inspect(
                        &super::ai_output_budget::ANTHROPIC,
                        &file,
                        node,
                    ));
                }
                if inspect_openai {
                    findings.extend(ai_output_budget::inspect(
                        &super::ai_output_budget::OPENAI,
                        &file,
                        node,
                    ));
                }
                if inspect_pymongo {
                    findings.extend(pymongo::inspect(&file, node));
                }
                if inspect_snapshot {
                    findings.extend(pytest_snapshot::inspect(&file, node));
                }
                findings.extend(duplicates::collection_constructor(&file, node));
                findings.extend(language_correctness::hash_call(&file, node));
                findings.extend(calls::inspect(project, path, source, node, bindings));
                if inspect_subprocess_argv {
                    findings.extend(subprocess_argv::inspect(&file, node));
                }
                findings.extend(boto3::inspect(project, path, source, node, bindings, sensitive));
                if inspect_ai_credentials {
                    findings.extend(sdk_credentials::inspect(&file, node, sensitive));
                }
                if inspect_sqlalchemy {
                    sqlalchemy_query::inspect(&file, node, &mut findings);
                }
                if inspect_security_sdks {
                    inspect_security_sdk_call(&file, node, &mut findings);
                    crypto::inspect_encryption(&file, node, &mut findings);
                }
                if inspect_transport {
                    transport::inspect_call(&file, node, &mut findings);
                }
                if inspect_asgi_cors {
                    findings.extend(cors::inspect_asgi(&file, node));
                }
                if inspect_django_mail {
                    findings.extend(django_mail::inspect(&file, node));
                }
                if inspect_django_trusted_output {
                    findings.extend(django_trusted_output::inspect(&file, node));
                }
                if inspect_shared_temp_path {
                    findings.extend(shared_temp_path::inspect(&file, node));
                }
                if inspect_flask {
                    flask::inspect_call(&file, node, &mut findings);
                }
                if inspect_django_json {
                    findings.extend(responses::django_manual_json(&file, node));
                }
                if inspect_django_queryset_len {
                    findings.extend(django_orm::queryset_len_method(&file, node));
                }
                if inspect_django_user_creation {
                    findings.extend(django_passwords::inspect_create_user(&file, node));
                }
                if inspect_django_passwords {
                    findings.extend(django_passwords::inspect(&file, node));
                }
                if inspect_django_templates {
                    findings.extend(django_templates::inspect(&file, node));
                }
                if inspect_django_mark_safe {
                    findings.extend(django_mark_safe::inspect(&file, node));
                }
                if inspect_hashids {
                    findings.extend(django_settings::inspect_hashids(&file, node));
                }
                if inspect_flask_hashids {
                    findings.extend(flask::inspect_hashids(&file, node));
                }
                findings.extend(file_checks.write(node));
                if inspect_text_encoding {
                    findings.extend(file_checks.text_encoding(node));
                }
                if inspect_tempfile {
                    findings.extend(file_checks.read_unflushed_tempfile(node));
                }
            }
            "assignment" if executable => {
                findings.extend(local_dict_writes.overwritten_key(&file, node));
                if inspect_transport {
                    transport::inspect_assignment(&file, node, &mut findings);
                }
                if inspect_flask {
                    flask::inspect_assignment(&file, node, &mut findings);
                }
            }
            "attribute" if executable && inspect_django_foreign_keys => {
                findings.extend(django_foreign_key::inspect(&file, node));
            }
            "for_statement" if executable => findings.extend(iteration::inspect(&file, node)),
            "try_statement" | "with_statement" if executable && inspect_socket_close => {
                findings.extend(socket_close::inspect(&file, node));
            }
            "block" | "module" if executable => file_checks.lifetimes(node, &mut findings),
            "conditional_expression" if executable => {
                findings.extend(language_correctness::conditional_list_concat(&file, node));
            }
            "set" if executable => findings.extend(duplicates::set_elements(&file, node)),
            "class_definition" if executable => {
                if config.python_base_method_conflicts {
                    findings.extend(language_correctness::inherited_methods(&file, node));
                }
                if inspect_django_fields {
                    findings.extend(django_fields::inspect(&file, node, config, &money_fields));
                }
                if inspect_django_model_save {
                    findings.extend(django_model_save::inspect(&file, node));
                }
                if inspect_attrs_defaults {
                    findings.extend(attrs_defaults::inspect(&file, node).into_iter().flatten());
                }
            }
            "function_definition" if executable => {
                defaults::inspect(path, source, node, bindings, &mut findings);
                findings.extend(callable_usage::inner_function(&file, node));
                credentials::inspect_password_defaults(&file, node, &mut findings);
            }
            "decorated_definition" => {
                findings.extend(cache::inspect(project, path, source, node, bindings));
            }
            "raise_statement" => {
                if let Some(value) = raised_literal(node) {
                    findings.push(
                        NON_EXCEPTION_RAISE.finding(location(path, value, source), Vec::new()),
                    );
                }
            }
            "concatenated_string" => {
                if let Some((left, right)) = adjacent_collection_strings(node, source) {
                    findings.push(ADJACENT_STRINGS.finding(
                        location(path, right, source),
                        vec![location(path, left, source)],
                    ));
                }
            }
            _ => {}
        }
    }
    findings
}

fn inspect_security_sdk_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(target) = call
        .child_by_field_name("function")
        .and_then(|callee| file.bindings.resolve_aliases(callee))
        .filter(|target| target.import.is_some())
    else {
        return;
    };
    let Some((module, _)) = target.name.split_once('.') else {
        return;
    };
    if matches!(
        module,
        "jwt" | "cryptography" | "Crypto" | "Cryptodome" | "hashlib" | "pyramid"
    ) && !calls::local_module(file.project, file.path, &target.name)
    {
        match module {
            "jwt" => jwt::inspect(file, call, &target, findings),
            "pyramid" => pyramid::inspect_ticket(file, call, &target, findings),
            _ => findings.extend(crypto::inspect(file, call, &target)),
        }
    }
}

fn inspect_return(path: &str, source: &str, statement: Node<'_>) -> Option<AgentFinding> {
    if statement.has_error() {
        return None;
    }
    let enclosing_body = scopes(statement)
        .map(|(_, scope)| scope)
        .find(|scope| matches!(scope, Scope::Function(_) | Scope::Class));
    if !matches!(enclosing_body, Some(Scope::Function(_))) {
        return Some(
            RETURN_OUTSIDE_FUNCTION.finding(location(path, statement, source), Vec::new()),
        );
    }
    if statement.parent()?.kind() != "block" {
        return None;
    }
    let next = std::iter::successors(statement.next_named_sibling(), Node::next_named_sibling)
        .find(|node| !node.is_extra())?;
    (!next.has_error()).then(|| {
        UNREACHABLE_AFTER_RETURN.finding(
            location(path, next, source),
            vec![location(path, statement, source)],
        )
    })
}

fn raised_literal(raise: Node<'_>) -> Option<Node<'_>> {
    let cause = raise.child_by_field_name("cause");
    let expression = children(raise).find(|node| !node.is_extra() && Some(*node) != cause)?;
    let value = unparenthesized(expression);
    let numeric_unary = value.kind() == "unary_operator"
        && children(value)
            .find(|node| !node.is_extra())
            .is_some_and(|node| matches!(unparenthesized(node).kind(), "integer" | "float"));
    (numeric_unary
        || is_text_literal(value)
        || matches!(
            value.kind(),
            "integer"
                | "float"
                | "true"
                | "false"
                | "none"
                | "ellipsis"
                | "tuple"
                | "expression_list"
                | "list"
                | "list_comprehension"
                | "set"
                | "set_comprehension"
                | "dictionary"
                | "dictionary_comprehension"
                | "generator_expression"
                | "lambda"
        ))
    .then_some(expression)
}

fn exited_finally(transfer: Node<'_>) -> Option<Node<'_>> {
    let returns = transfer.kind() == "return_statement";
    let mut child = transfer;
    let mut clause = None;
    while let Some(parent) = child.parent() {
        match parent.kind() {
            "finally_clause" if clause.is_none() => clause = Some(parent),
            "class_definition" | "lambda" => return None,
            "function_definition" => return if returns { clause } else { None },
            "for_statement" | "while_statement"
                if !returns && parent.child_by_field_name("body") == Some(child) =>
            {
                return clause;
            }
            _ => {}
        }
        child = parent;
    }
    None
}

fn inspect_identity<'tree>(
    path: &str,
    source: &str,
    node: Node<'tree>,
    bindings: &bindings::Bindings<'_, 'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let mut cursor = node.walk();
    for operator in node.children_by_field_name("operators", &mut cursor) {
        if !matches!(operator.kind(), "is" | "is not") {
            continue;
        }
        let left = std::iter::successors(operator.prev_sibling(), Node::prev_sibling)
            .find(|node| !node.is_extra());
        let right = std::iter::successors(operator.next_sibling(), Node::next_sibling)
            .find(|node| !node.is_extra());
        let (Some(left_operand), Some(right_operand)) = (left, right) else {
            continue;
        };
        let left = unparenthesized(left_operand);
        let right = unparenthesized(right_operand);
        let rule = if operator.kind() == "is" && right.kind() == "not_operator" {
            &NEGATED_IDENTITY
        } else if is_text_literal(left)
            || is_text_literal(right)
            || (has_string_origin(left, bindings) && has_string_origin(right, bindings))
        {
            &STRING_IDENTITY
        } else if left.kind() == "identifier"
            && right.kind() == "identifier"
            && text(left, source) == text(right, source)
        {
            &SELF_IDENTITY
        } else {
            continue;
        };
        let mut primary = location(path, operator, source);
        primary.range.start_line = left_operand.start_position().row as u32 + 1;
        primary.range.end_line = Some(right_operand.end_position().row as u32 + 1);
        primary.range.start_col = Some(left_operand.start_position().column as u32 + 1);
        primary.range.end_col = Some(right_operand.end_position().column as u32 + 1);
        primary.snippet = source[left_operand.start_byte()..right_operand.end_byte()].into();
        findings.push(rule.finding(primary, Vec::new()));
    }
}

fn has_string_origin<'tree>(node: Node<'tree>, bindings: &bindings::Bindings<'_, 'tree>) -> bool {
    let (origin, _) = arguments::static_value(bindings, node);
    is_text_literal(origin)
        || (origin.kind() == "call"
            && origin
                .child_by_field_name("function")
                .and_then(|factory| bindings.resolve_aliases(factory))
                .is_some_and(|target| matches!(target.name.as_str(), "str" | "builtins.str")))
}

fn single_statement_expression(statement: Node<'_>) -> Option<Node<'_>> {
    let mut expressions = children(statement).filter(|node| !node.is_extra());
    let expression = expressions.next()?;
    expressions.next().is_none().then_some(expression)
}

fn unparenthesized(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = children(node).find(|child| !child.is_extra()) else {
            break;
        };
        node = inner;
    }
    node
}

fn is_text_literal(node: Node<'_>) -> bool {
    matches!(node.kind(), "string" | "concatenated_string")
}

fn adjacent_collection_strings<'t>(concat: Node<'t>, source: &str) -> Option<(Node<'t>, Node<'t>)> {
    if !concat
        .parent()
        .is_some_and(|parent| matches!(parent.kind(), "list" | "set"))
    {
        return None;
    }
    let mut literals = children(concat).filter(|node| node.kind() == "string");
    let mut left = literals.next()?;
    for right in literals {
        if left.end_position().row < right.start_position().row
            && source[left.end_byte()..right.start_byte()]
                .trim()
                .is_empty()
        {
            return Some((left, right));
        }
        left = right;
    }
    None
}
