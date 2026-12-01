use super::*;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-gorilla-session-cookie-flags",
    category: "security",
    subcategories: &["auth.session-cookie"],
    title: "Gorilla session cookie is configured without a protection flag",
    message: "Set Secure and HttpOnly on Gorilla session cookies served over HTTPS. A cookie with SameSite=None also requires Secure.",
    reference: "https://pkg.go.dev/github.com/gorilla/sessions#Options",
};

const FIELDS: [&str; 3] = ["Secure", "HttpOnly", "SameSite"];

pub(in crate::analyzers::framework_checks) fn findings(
    file: &File,
    peers: &[&File],
) -> Vec<AgentFinding> {
    let Some(sessions) = package_alias(file, "github.com/gorilla/sessions", "sessions") else {
        return Vec::new();
    };
    if package_shadows_bool(peers) {
        return Vec::new();
    }
    let source = &file.source;
    let http = package_alias(file, "net/http", "http");
    file.functions()
        .flat_map(|function| {
            let locals = local_names(function, source);
            let shadowed = locals.contains(sessions) || shadows_bool(function, source);
            let context = Context {
                file,
                peers,
                sessions,
                http: http.filter(|name| !locals.contains(name)),
                locals,
            };
            descendants(function).filter_map(move |call| {
                if shadowed || call.kind() != "call_expression" {
                    return None;
                }
                context.inspect(call)
            })
        })
        .collect()
}

struct Context<'a> {
    file: &'a File,
    peers: &'a [&'a File],
    sessions: &'a str,
    http: Option<&'a str>,
    locals: std::collections::HashSet<&'a str>,
}

impl Context<'_> {
    fn inspect(&self, call: Node<'_>) -> Option<AgentFinding> {
        let source = &self.file.source;
        let (receiver, method) = method_call(call, source)?;
        let args: Vec<_> = children(call.child_by_field_name("arguments")?)
            .filter(|node| node.kind() != "comment")
            .collect();
        let (origin, [secure, http_only, same_site]) = match (receiver, method, args.as_slice()) {
            (package, "NewCookie", [_, _, options]) if package == self.sessions => {
                let options = unwrap(*options);
                if options.kind() == "identifier" {
                    self.local_options(call, options)?
                } else {
                    (options, self.literal(options)?)
                }
            }
            (session, "Save", [request, response]) => {
                if uses_receiver(*request, session, source)
                    || uses_receiver(*response, session, source)
                {
                    return None;
                }
                self.saved_options(call, session, None)?
            }
            (store, "Save", [request, response, session]) if session.kind() == "identifier" => {
                let session = text(*session, source);
                if uses_receiver(*request, session, source)
                    || uses_receiver(*response, session, source)
                {
                    return None;
                }
                self.saved_options(call, session, Some(store))?
            }
            _ => return None,
        };
        let missing_secure = secure.is_none_or(|node| node.kind() == "false");
        let missing_http_only = http_only.is_none_or(|node| node.kind() == "false");
        if !missing_secure && !missing_http_only {
            return None;
        }
        let none_without_secure = missing_secure
            && same_site.is_some_and(|node| {
                selector(node, source).is_some_and(|(package, name)| {
                    Some(text(package, source)) == self.http && name == "SameSiteNoneMode"
                })
            });
        let (missing, mut cwes) = match (missing_secure, missing_http_only) {
            (true, true) => ("Secure and HttpOnly", vec!["CWE-614", "CWE-1004"]),
            (true, false) => ("Secure", vec!["CWE-614"]),
            (false, true) => ("HttpOnly", vec!["CWE-1004"]),
            (false, false) => return None,
        };
        let mut message = format!("These Gorilla session cookie options leave {missing} disabled. Enable both flags for an HTTPS session cookie.");
        let mut related = vec![location(&self.file.path, origin, source)];
        if none_without_secure {
            cwes.push("CWE-1275");
            message.push_str(" Cookies with SameSite=None require Secure.");
        }
        related.extend(
            [secure, http_only, same_site]
                .into_iter()
                .flatten()
                .filter(|node| {
                    node.kind() == "false" || (none_without_secure && Some(*node) == same_site)
                })
                .map(|node| location(&self.file.path, node, source)),
        );
        let mut finding = RULE.finding(location(&self.file.path, call, source), related);
        finding.message = message;
        if let Some(meta) = &mut finding.meta {
            meta.insert("cwe".into(), serde_json::json!(cwes));
        }
        Some(finding)
    }

    fn literal<'t>(&self, node: Node<'t>) -> Option<Fields<'t>> {
        literal_fields(node, self.sessions, "Options", FIELDS, &self.file.source)
    }

    fn local_options<'t>(
        &self,
        call: Node<'t>,
        options: Node<'t>,
    ) -> Option<(Node<'t>, Fields<'t>)> {
        let source = &self.file.source;
        let name = text(options, source);
        let statement = statement(call)?;
        if descendants(statement).any(|node| {
            node != options && node.kind() == "identifier" && text(node, source) == name
        }) {
            return None;
        }
        let mut changes = Changes::default();
        for previous in earlier(statement) {
            if let Some(value) = bound_value(previous, name, source) {
                return changes.resolve(self, unwrap(value));
            }
            // NewCookie copies the option fields without modifying its input.
            if !self.option_reads_only(previous, name) {
                changes.observe(previous, name, false, source)?;
            }
        }
        None
    }

    fn option_reads_only(&self, statement: Node<'_>, name: &str) -> bool {
        let source = &self.file.source;
        descendants(statement)
            .filter(|node| node.kind() == "identifier" && text(*node, source) == name)
            .all(|node| {
                let Some(arguments) = node
                    .parent()
                    .filter(|parent| parent.kind() == "argument_list")
                else {
                    return false;
                };
                let last = children(arguments)
                    .filter(|arg| arg.kind() != "comment")
                    .nth(2);
                last == Some(node)
                    && arguments
                        .parent()
                        .and_then(|call| method_call(call, source))
                        == Some((self.sessions, "NewCookie"))
            })
    }

    fn saved_options<'t>(
        &self,
        call: Node<'t>,
        session: &str,
        saving_store: Option<&str>,
    ) -> Option<(Node<'t>, Fields<'t>)> {
        let source = &self.file.source;
        let save = statement(call)?;
        if descendants(save).any(|node| {
            node.kind() == "identifier"
                && text(node, source) == session
                && (node.start_byte() < call.start_byte() || node.end_byte() > call.end_byte())
        }) {
            return None;
        }
        let mut changes = Changes::default();
        for previous in earlier(save) {
            if let Some(initializer) = session_initializer(previous, session, source) {
                let (store, method @ ("Get" | "New")) = method_call(initializer, source)? else {
                    return None;
                };
                if saving_store.is_some_and(|receiver| receiver != store)
                    || !self.known_store(previous, store)
                {
                    return None;
                }
                if method == "Get"
                    && earlier(save)
                        .take_while(|node| *node != previous)
                        .flat_map(descendants)
                        .any(|node| registry_lookup(node, source))
                {
                    return None;
                }
                if let Some(replacement) = changes.replacement {
                    return changes.resolve(self, replacement);
                }
                // Get may return a cached session with options from an earlier call.
                if method == "New" && self.locals.contains(store) {
                    if uses_receiver(initializer.child_by_field_name("arguments")?, store, source) {
                        return None;
                    }
                    let (origin, fields) = self.store_options(previous, store)?;
                    return Some((origin, changes.apply(fields)));
                }
                return None;
            }
            if saving_store.is_some_and(|store| uses_receiver(previous, store, source)) {
                return None;
            }
            changes.observe(previous, session, true, source)?;
        }
        None
    }

    fn known_store(&self, site: Node<'_>, store: &str) -> bool {
        let source = &self.file.source;
        if self.locals.contains(store) {
            return earlier(site)
                .find_map(|prior| bound_value(prior, store, source).map(|value| (prior, value)))
                .filter(|(binding, _)| infers_type(*binding))
                .and_then(|(_, value)| method_call(value, source))
                .is_some_and(|(package, name)| package == self.sessions && store_factory(name));
        }
        self.peers.iter().any(|peer| {
            package_alias(peer, "github.com/gorilla/sessions", "sessions").is_some_and(|alias| {
                children(peer.root())
                    .filter(|node| node.kind() == "var_declaration" && infers_type(*node))
                    .filter_map(|node| bound_value(node, store, &peer.source))
                    .any(|value| {
                        method_call(value, &peer.source)
                            .is_some_and(|(package, name)| package == alias && store_factory(name))
                    })
            })
        })
    }

    fn store_options<'t>(&self, site: Node<'t>, store: &str) -> Option<(Node<'t>, Fields<'t>)> {
        let mut changes = Changes::default();
        for previous in earlier(site) {
            changes.observe(previous, store, true, &self.file.source)?;
            if let Some(replacement) = changes.replacement {
                return changes.resolve(self, replacement);
            }
        }
        None
    }
}

#[derive(Default)]
struct Changes<'t> {
    replacement: Option<Node<'t>>,
    fields: Fields<'t>,
}

impl<'t> Changes<'t> {
    fn observe(
        &mut self,
        statement: Node<'t>,
        receiver: &str,
        owned: bool,
        source: &str,
    ) -> Option<()> {
        if !uses_receiver(statement, receiver, source) {
            return Some(());
        }
        if statement.kind() != "assignment_statement"
            || statement.child_by_field_name("operator")?.kind() != "="
        {
            return None;
        }
        let left = single(statement.child_by_field_name("left")?)?;
        let value = unwrap(single(statement.child_by_field_name("right")?)?);
        if uses_receiver(value, receiver, source) {
            return None;
        }
        let base = |node: Node<'_>| node.kind() == "identifier" && text(node, source) == receiver;
        let options = |node| {
            if owned {
                selector(node, source)
                    .is_some_and(|(object, field)| base(object) && field == "Options")
            } else {
                base(node)
            }
        };
        if owned && options(left) {
            self.replacement.get_or_insert(value);
            return Some(());
        }
        if let Some((_, field)) = selector(left, source).filter(|(object, _)| options(*object)) {
            if let Some(index) = FIELDS
                .iter()
                .position(|key| *key == field)
                .filter(|_| self.replacement.is_none())
            {
                self.fields[index].get_or_insert(value);
            }
            return Some(());
        }
        // A write to Session.Values does not expose or modify Session.Options.
        if owned && left.kind() == "index_expression" {
            let (object, field) = selector(left.child_by_field_name("operand")?, source)?;
            let index = left.child_by_field_name("index")?;
            if base(object) && field == "Values" && !uses_receiver(index, receiver, source) {
                return Some(());
            }
        }
        None
    }

    fn resolve(&self, context: &Context<'_>, origin: Node<'t>) -> Option<(Node<'t>, Fields<'t>)> {
        Some((origin, self.apply(context.literal(origin)?)))
    }

    fn apply(&self, mut fields: Fields<'t>) -> Fields<'t> {
        for (field, latest) in fields.iter_mut().zip(self.fields) {
            *field = latest.or(*field);
        }
        fields
    }
}

fn statement(call: Node<'_>) -> Option<Node<'_>> {
    let mut node = call;
    loop {
        let parent = node.parent()?;
        match parent.kind() {
            "statement_list" => return Some(node),
            "if_statement" if parent.child_by_field_name("initializer") == Some(node) => {}
            "expression_statement"
            | "expression_list"
            | "return_statement"
            | "short_var_declaration"
            | "assignment_statement"
            | "argument_list"
            | "call_expression"
            | "parenthesized_expression" => {}
            _ => return None,
        }
        node = parent;
    }
}

fn earlier(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), |node| node.prev_named_sibling())
}

fn selector<'t, 's>(node: Node<'t>, source: &'s str) -> Option<(Node<'t>, &'s str)> {
    if node.kind() != "selector_expression" {
        return None;
    }
    Some((
        node.child_by_field_name("operand")?,
        text(node.child_by_field_name("field")?, source),
    ))
}

fn method_call<'s>(node: Node<'_>, source: &'s str) -> Option<(&'s str, &'s str)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let (receiver, method) = selector(node.child_by_field_name("function")?, source)?;
    (receiver.kind() == "identifier").then(|| (text(receiver, source), method))
}

fn store_factory(name: &str) -> bool {
    matches!(name, "NewCookieStore" | "NewFilesystemStore")
}

fn registry_lookup(node: Node<'_>, source: &str) -> bool {
    node.kind() == "call_expression"
        && node
            .child_by_field_name("function")
            .and_then(|fun| selector(fun, source))
            .is_some_and(|(_, method)| method == "Get")
        && node
            .child_by_field_name("arguments")
            .is_some_and(|args| children(args).filter(|arg| arg.kind() != "comment").count() == 2)
}

fn infers_type(node: Node<'_>) -> bool {
    node.kind() == "short_var_declaration"
        || (node.kind() == "var_declaration"
            && single(node).is_some_and(|spec| spec.child_by_field_name("type").is_none()))
}

fn session_initializer<'t>(node: Node<'t>, name: &str, source: &str) -> Option<Node<'t>> {
    if node.kind() != "short_var_declaration" {
        return None;
    }
    let mut bindings =
        children(node.child_by_field_name("left")?).filter(|node| node.kind() != "comment");
    let session = bindings.next()?;
    if session.kind() != "identifier" || text(session, source) != name || bindings.count() != 1 {
        return None;
    }
    single(node.child_by_field_name("right")?)
}
