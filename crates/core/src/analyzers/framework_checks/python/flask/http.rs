use tree_sitter::Node;

use super::super::arguments::{argument_at, plain_string, static_value, Argument};
use super::super::{children, text, unparenthesized};
use super::{
    app_origin, call_origin, imported, report, static_bool, AgentFinding, PythonBindings, Rule,
};

pub(in super::super) const COOKIE_FLAGS: Rule = Rule {
    id: "python-flask-cookie-security-flags",
    category: "security",
    subcategories: &["web.cookies"],
    title: "Flask response cookie is missing security flags",
    message: "Set Secure, HttpOnly, and an explicit SameSite policy for session or authentication cookies. Use SameSite=None only for cookies that require cross-site access.",
    reference: "https://flask.palletsprojects.com/en/stable/web-security/#set-cookie-options",
};

pub(in super::super) const WILDCARD_CORS: Rule = Rule {
    id: "python-flask-cors-wildcard-credentials",
    category: "security",
    subcategories: &["web.cors"],
    title: "Flask-CORS permits credentials for unrestricted origins",
    message: "List the trusted origins for this policy or turn off credentialed requests.",
    reference: "https://flask-cors.corydolphin.com/extension/",
};

pub(super) fn inspect_cookie<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    receiver: Node<'t>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(finding) = cookie(file, call, receiver) else {
        return;
    };
    findings.push(finding);
}

fn cookie<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    receiver: Node<'t>,
) -> Option<AgentFinding> {
    let (factory, mut evidence) = call_origin(file, receiver, |_| false)?;
    let callee = factory.child_by_field_name("function")?;
    if let Some(target) = imported(file, callee) {
        if !matches!(
            target.name.as_str(),
            "flask.Response"
                | "flask.wrappers.Response"
                | "flask.make_response"
                | "flask.helpers.make_response"
                | "flask.jsonify"
                | "flask.json.jsonify"
        ) {
            return None;
        }
        evidence.extend(target.import);
    } else {
        let ("make_response", app) = super::member(file, unparenthesized(callee))? else {
            return None;
        };
        evidence.extend(app_origin(file, app)?.1);
    }
    let Argument::Value(key) = argument_at(call, 0, "key", file.source)? else {
        return None;
    };
    let key = static_value(&file.bindings, key).0;
    let sensitive = plain_string(key, file.source).is_some_and(sensitive_name);
    let secure = cookie_flag(file, call, 6, "secure")?;
    let http_only = cookie_flag(file, call, 7, "httponly")?;
    let partitioned = cookie_flag(file, call, 9, "partitioned")?;
    let same_site = match argument_at(call, 8, "samesite", file.source)? {
        Argument::Omitted => (None, Some(false)),
        Argument::Value(node) => {
            let (value, _) = static_value(&file.bindings, node);
            let known = if value.kind() == "none" {
                Some(false)
            } else {
                if let Some(mode) = plain_string(value, file.source) {
                    // Werkzeug rejects unknown modes before serializing the cookie.
                    ["strict", "lax", "none"]
                        .iter()
                        .any(|valid| mode.eq_ignore_ascii_case(valid))
                        .then_some(())?;
                    Some(true)
                } else {
                    if matches!(value.kind(), "true" | "false" | "integer" | "float") {
                        return None;
                    }
                    None
                }
            };
            (Some(node), known)
        }
    };
    let identifies_hardened_cookie = [secure.0, http_only.0, same_site.0, partitioned.0]
        .iter()
        .any(Option::is_some);
    if !sensitive && !identifies_hardened_cookie {
        return None;
    }
    let secure_missing = secure.1 == Some(false) && partitioned.1 == Some(false);
    if !secure_missing && http_only.1 != Some(false) && same_site.1 != Some(false) {
        return None;
    }
    evidence.push(factory);
    evidence.extend(
        [secure.0, http_only.0, same_site.0, partitioned.0]
            .into_iter()
            .flatten(),
    );
    Some(report(file, &COOKIE_FLAGS, call, evidence, Some("CWE-614")))
}

fn cookie_flag<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    position: usize,
    keyword: &str,
) -> Option<(Option<Node<'t>>, Option<bool>)> {
    Some(match argument_at(call, position, keyword, file.source)? {
        Argument::Omitted => (None, Some(false)),
        Argument::Value(node) => (Some(node), static_bool(file, node).map(|(value, _)| value)),
    })
}

fn sensitive_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("__host-")
        || name.starts_with("__secure-")
        || matches!(name.as_str(), "sid" | "sessionid" | "jsessionid")
        || name
            .split(['_', '-', '.'])
            .any(|part| matches!(part, "session" | "auth" | "token" | "jwt"))
}

#[derive(Clone, Copy, Default)]
struct CorsOptions<'t> {
    origins: Option<Node<'t>>,
    credentials: Option<Node<'t>>,
    send_wildcard: Option<Node<'t>>,
    resources: Option<Node<'t>>,
}

impl<'t> CorsOptions<'t> {
    fn set(&mut self, key: &str, value: Node<'t>) -> Option<()> {
        let target = match key {
            "origins" => &mut self.origins,
            "supports_credentials" => &mut self.credentials,
            "send_wildcard" => &mut self.send_wildcard,
            "resources" => &mut self.resources,
            _ => return Some(()),
        };
        target.replace(value).is_none().then_some(())
    }

    fn inherit(self, parent: Self) -> Self {
        Self {
            origins: self.origins.or(parent.origins),
            credentials: self.credentials.or(parent.credentials),
            send_wildcard: self.send_wildcard.or(parent.send_wildcard),
            resources: self.resources.or(parent.resources),
        }
    }

    fn wildcard(self, file: &PythonBindings<'_, 't>, default: bool) -> Option<Vec<Node<'t>>> {
        let Some(origins) = self.origins else {
            return default.then(Vec::new);
        };
        let (origin, mut declarations) = static_value(&file.bindings, origins);
        let wildcard = |site| matches!(plain_string(site, file.source), Some("*" | ".*"));
        let has_wildcard = wildcard(origin)
            || (matches!(origin.kind(), "list" | "tuple" | "set")
                && (origin == unparenthesized(origins)
                    || file
                        .bindings
                        .private_expression(origins, origins.end_byte())
                        == Some(origin))
                && children(origin).any(wildcard));
        if !has_wildcard {
            return None;
        }
        declarations.push(origins);
        Some(declarations)
    }

    fn credentials(self, file: &PythonBindings<'_, 't>) -> Option<Vec<Node<'t>>> {
        let credentials = self.credentials?;
        let (true, mut aliases) = static_bool(file, credentials)? else {
            return None;
        };
        aliases.push(credentials);
        Some(aliases)
    }

    fn forbidden(self, file: &PythonBindings<'_, 't>, default: bool) -> bool {
        self.send_wildcard
            .and_then(|option| static_bool(file, option))
            .is_some_and(|(enabled, _)| enabled)
            && self.wildcard(file, default).is_some()
            && self.credentials(file).is_some()
    }

    fn evidence(self, file: &PythonBindings<'_, 't>, default: bool) -> Option<Vec<Node<'t>>> {
        let mut evidence = self.wildcard(file, default)?;
        evidence.extend(self.credentials(file)?);
        if let Some(wildcard) = self.send_wildcard {
            let (false, flags) = static_bool(file, wildcard)? else {
                return None;
            };
            evidence.extend(flags);
            evidence.push(wildcard);
        }
        Some(evidence)
    }
}

pub(super) fn inspect_cors<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    callee: Node<'t>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(target) = imported(file, callee) else {
        return;
    };
    match target.name.as_str() {
        "flask_cors.cross_origin" | "flask_cors.decorator.cross_origin"
            if call.parent().is_some_and(|node| node.kind() == "decorator") =>
        {
            emit_cors(
                file,
                call,
                CorsOptions::default(),
                false,
                target.import,
                findings,
            );
        }
        "flask_cors.CORS" | "flask_cors.extension.CORS" => {
            if let Some((app_options, app)) = cors_app(file, call) {
                emit_cors(
                    file,
                    call,
                    app_options,
                    true,
                    app.into_iter().chain(target.import),
                    findings,
                );
            }
        }
        _ => {}
    }
}

pub(super) fn inspect_cors_init<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    receiver: Node<'t>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((app_options, mut app_proof)) = cors_app(file, call) else {
        return;
    };
    let Some((factory, mut aliases)) = call_origin(file, receiver, |_| false) else {
        return;
    };
    let Some(target) = factory
        .child_by_field_name("function")
        .and_then(|callee| imported(file, callee))
    else {
        return;
    };
    if !matches!(
        target.name.as_str(),
        "flask_cors.CORS" | "flask_cors.extension.CORS"
    ) {
        return;
    }
    let Some(base) = call_options(file, factory) else {
        return;
    };
    app_proof.append(&mut aliases);
    app_proof.extend(target.import);
    app_proof.push(factory);
    emit_cors(
        file,
        call,
        base.inherit(app_options),
        true,
        app_proof,
        findings,
    );
}

fn cors_app<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
) -> Option<(CorsOptions<'t>, Vec<Node<'t>>)> {
    let Argument::Value(arg) = argument_at(call, 0, "app", file.source)? else {
        return None;
    };
    if let Some((origin, proof)) = app_origin(file, arg) {
        return Some((app_options(file, call, origin)?, proof));
    }
    let (factory, mut proof) = call_origin(file, arg, |_| false)?;
    let target = imported(file, factory.child_by_field_name("function")?)?;
    matches!(
        target.name.as_str(),
        "flask.Blueprint" | "flask.blueprints.Blueprint"
    )
    .then_some(())?;
    proof.extend(target.import);
    proof.push(factory);
    Some((CorsOptions::default(), proof))
}

fn app_options<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    origin: Node<'t>,
) -> Option<CorsOptions<'t>> {
    let (scope, flavor) = super::scopes(call).next()?;
    if !scope.byte_range().contains(&origin.start_byte()) {
        return None;
    }
    let mut options = CorsOptions::default();
    for node in super::super::descendants(scope).filter(|node| {
        origin.end_byte() <= node.start_byte() && node.end_byte() <= call.start_byte()
    }) {
        let (config, assignment) = match node.kind() {
            "assignment" => {
                let Some(target) = node
                    .child_by_field_name("left")
                    .filter(|part| part.kind() == "subscript")
                else {
                    continue;
                };
                (target.child_by_field_name("value")?, Some(target))
            }
            "call" => {
                let Some((method, config)) = node
                    .child_by_field_name("function")
                    .and_then(|callee| super::member(file, unparenthesized(callee)))
                else {
                    continue;
                };
                if !matches!(
                    method,
                    "update"
                        | "from_mapping"
                        | "from_object"
                        | "from_pyfile"
                        | "from_envvar"
                        | "from_file"
                        | "from_prefixed_env"
                        | "clear"
                        | "pop"
                        | "popitem"
                        | "setdefault"
                ) {
                    continue;
                }
                (config, None)
            }
            _ => continue,
        };
        if super::scopes(node).next() != Some((scope, flavor))
            || !super::config::config_origin(file, config).is_some_and(|(app, _)| app == origin)
        {
            continue;
        }
        let index = assignment?;
        let mut cursor = index.walk();
        if index.children(&mut cursor).any(|token| token.kind() == ",") {
            continue;
        }
        let key = plain_string(index.child_by_field_name("subscript")?, file.source)?;
        let target = match key {
            "CORS_ORIGINS" => &mut options.origins,
            "CORS_SUPPORTS_CREDENTIALS" => &mut options.credentials,
            "CORS_SEND_WILDCARD" => &mut options.send_wildcard,
            "CORS_RESOURCES" => &mut options.resources,
            _ => continue,
        };
        if node.parent().and_then(|part| part.parent()) != Some(scope) {
            return None;
        }
        *target = Some(node.child_by_field_name("right")?);
    }
    Some(options)
}

fn emit_cors<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    base: CorsOptions<'t>,
    extension: bool,
    proof: impl IntoIterator<Item = Node<'t>>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(options) = call_options(file, call) else {
        return;
    };
    let options = options.inherit(base);
    if extension && options.forbidden(file, true) {
        return;
    }
    let evidence = if let (true, Some(resources)) = (extension, options.resources) {
        resource_evidence(file, call, options, resources)
    } else {
        options.evidence(file, extension)
    };
    if let Some(evidence) = evidence {
        findings.push(report(
            file,
            &WILDCARD_CORS,
            call,
            proof.into_iter().chain(evidence),
            Some("CWE-942"),
        ));
    }
}

fn call_options<'t>(file: &PythonBindings<'_, 't>, call: Node<'t>) -> Option<CorsOptions<'t>> {
    let arguments = call.child_by_field_name("arguments")?;
    if arguments.has_error() {
        return None;
    }
    let mut options = CorsOptions::default();
    for arg in children(arguments).filter(|node| !node.is_extra()) {
        match arg.kind() {
            "dictionary_splat" | "list_splat" => return None,
            "keyword_argument" => options.set(
                text(arg.child_by_field_name("name")?, file.source),
                arg.child_by_field_name("value")?,
            )?,
            _ => {}
        }
    }
    Some(options)
}

fn resource_evidence<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    options: CorsOptions<'t>,
    resources: Node<'t>,
) -> Option<Vec<Node<'t>>> {
    let value = file
        .bindings
        .private_expression(resources, call.end_byte())?;
    if value.kind() != "dictionary" {
        let uses_default = match value.kind() {
            "string" => true,
            "list" | "tuple" => children(value).any(|resource| !resource.is_extra()),
            _ => false,
        };
        return uses_default.then(|| options.evidence(file, true)).flatten();
    }
    let mut policies = Vec::new();
    for entry in children(value).filter(|part| !part.is_extra()) {
        let name = plain_string(entry.child_by_field_name("key")?, file.source)?;
        let value = entry.child_by_field_name("value")?;
        if let Some((_, previous)) = policies.iter_mut().find(|(key, _)| *key == name) {
            *previous = value;
        } else {
            policies.push((name, value));
        }
    }
    let mut result = None;
    let mut seen = std::collections::HashSet::new();
    for (name, policy) in policies {
        let policy = file.bindings.private_dictionary(policy, call.end_byte())?;
        let mut overrides = CorsOptions::default();
        for option in children(policy).filter(|part| !part.is_extra()) {
            let key = plain_string(option.child_by_field_name("key")?, file.source)?;
            overrides.set(key, option.child_by_field_name("value")?)?;
        }
        let effective = overrides.inherit(options);
        if effective.forbidden(file, true) {
            return None;
        }
        let normalized = if name == "*" { ".*" } else { name };
        if seen.insert(normalized) && result.is_none() {
            if let Some(mut evidence) = effective.evidence(file, true) {
                evidence.push(policy);
                result = Some(evidence);
            }
        }
    }
    result
}
