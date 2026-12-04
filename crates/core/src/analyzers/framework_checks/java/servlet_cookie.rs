use std::collections::BTreeSet;

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::super::Rule;
use super::{bindings, children, descendants, jdk, Hierarchy, Java};

pub(in crate::analyzers::framework_checks) const HTTP_ONLY: Rule = Rule {
    id: "java-servlet-session-cookie-missing-http-only",
    category: "security",
    subcategories: &["auth.session-management"],
    title: "Servlet session cookie is added without HttpOnly",
    message: "This call passes a session cookie with no HttpOnly flag to addCookie. Set HttpOnly before the call, or confirm that an intentional response policy supplies the flag.",
    reference: "https://www.rfc-editor.org/rfc/rfc6265#section-5.2.6",
};

pub(in crate::analyzers::framework_checks) const SECURE: Rule = Rule {
    id: "java-servlet-session-cookie-missing-secure",
    title: "Servlet session cookie is added without Secure",
    message: "This call passes a session cookie with no Secure flag to addCookie. Set Secure before the call in an HTTPS deployment, or confirm that an intentional response policy supplies the flag.",
    reference: "https://www.rfc-editor.org/rfc/rfc6265#section-5.2.5",
    ..HTTP_ONLY
};

struct Servlet {
    cookie: &'static str,
    response: &'static str,
    session: &'static str,
    request: &'static str,
    generic_attributes: bool,
}

const SERVLETS: &[Servlet] = &[
    Servlet {
        cookie: "javax.servlet.http.Cookie",
        response: "javax.servlet.http.HttpServletResponse",
        session: "javax.servlet.http.HttpSession",
        request: "javax.servlet.http.HttpServletRequest",
        generic_attributes: false,
    },
    Servlet {
        cookie: "jakarta.servlet.http.Cookie",
        response: "jakarta.servlet.http.HttpServletResponse",
        session: "jakarta.servlet.http.HttpSession",
        request: "jakarta.servlet.http.HttpServletRequest",
        generic_attributes: true,
    },
];

#[derive(Clone, Copy)]
enum ReceiverOrigin<'tree> {
    Inline(Node<'tree>),
    Local {
        creation: Node<'tree>,
        declaration: Node<'tree>,
        binding: Node<'tree>,
    },
}

enum Flag<'tree> {
    Missing(Option<Node<'tree>>),
    Specified,
}

struct State<'tree> {
    http_only: Flag<'tree>,
    secure: Flag<'tree>,
    deleted: bool,
    has_value: bool,
}

pub(super) fn findings<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    session_cookie_names: &[String],
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    for call in descendants(java.root).filter(|node| {
        node.kind() == "method_invocation" && java.field(*node, "name") == Some("addCookie")
    }) {
        let Some(scope) = Emission::resolve(java, types, call, session_cookie_names) else {
            continue;
        };
        let Some((creation, state)) = scope.cookie() else {
            continue;
        };
        if state.deleted || !state.has_value {
            continue;
        }
        for (rule, flag) in [(&HTTP_ONLY, state.http_only), (&SECURE, state.secure)] {
            let Flag::Missing(removal) = flag else {
                continue;
            };
            let mut related = vec![evidence(
                java,
                creation,
                "Servlet session cookie construction",
            )];
            if let Some(removal) = removal {
                related.push(evidence(java, removal, "Cookie attribute removal"));
            }
            findings.push(rule.finding(
                evidence(java, call, "HttpServletResponse.addCookie"),
                related,
            ));
        }
    }
    findings
}

struct Emission<'a, 'tree> {
    java: &'a Java<'tree>,
    types: &'a Hierarchy,
    session_cookie_names: &'a [String],
    servlet: &'static Servlet,
    response: Node<'tree>,
    argument: Node<'tree>,
    statement: Node<'tree>,
}

impl<'tree> Emission<'_, 'tree> {
    fn resolve<'a>(
        java: &'a Java<'tree>,
        types: &'a Hierarchy,
        call: Node<'tree>,
        session_cookie_names: &'a [String],
    ) -> Option<Emission<'a, 'tree>> {
        let response = unparenthesized(call.child_by_field_name("object")?)?;
        let response_type = bound_type(java, response)?;
        let servlet = SERVLETS
            .iter()
            .find(|servlet| jdk::type_name_is(java, types, response_type, servlet.response))?;
        let [argument]: [Node<'tree>; 1] = arguments(call)?.try_into().ok()?;
        let statement = call.parent()?;
        if statement.kind() != "expression_statement" || statement.parent()?.kind() != "block" {
            return None;
        }
        let emission = Emission {
            java,
            types,
            session_cookie_names,
            servlet,
            response,
            argument,
            statement,
        };
        (!emission.directly_committed()).then_some(emission)
    }

    fn directly_committed(&self) -> bool {
        let response_binding =
            bindings::visible_value(self.java, self.response, self.java.text(self.response));
        if !response_binding
            .and_then(|(binding, _)| binding.parent())
            .is_some_and(|parent| {
                matches!(
                    parent.kind(),
                    "formal_parameter" | "local_variable_declaration"
                )
            })
        {
            return false;
        }
        let previous_use = std::iter::successors(self.statement.prev_named_sibling(), |node| {
            node.prev_named_sibling()
        })
        .find(|node| {
            descendants(*node).any(|part| {
                part.kind() == "identifier" && self.java.text(part) == self.java.text(self.response)
            })
        });
        previous_use.and_then(direct_call).is_some_and(|call| {
            self.same_response(call)
                && self.java.field(call, "name") == Some("flushBuffer")
                && arguments(call).is_some_and(|args| args.is_empty())
        })
    }

    fn same_response(&self, call: Node<'tree>) -> bool {
        let Some(receiver) = call.child_by_field_name("object").and_then(unparenthesized) else {
            return false;
        };
        let name = self.java.text(self.response);
        receiver.kind() == "identifier"
            && self.java.text(receiver) == name
            && bindings::visible_value(self.java, receiver, name)
                == bindings::visible_value(self.java, self.response, name)
    }

    fn origin(&self) -> Option<ReceiverOrigin<'tree>> {
        let mut value = unparenthesized(self.argument)?;
        if value.kind() == "object_creation_expression" {
            return Some(ReceiverOrigin::Inline(value));
        }
        let mut bound_before = self.statement.start_byte();
        while value.kind() == "identifier" {
            let (binding, _) = bindings::visible_value(self.java, value, self.java.text(value))?;
            let declaration = binding.parent()?;
            if declaration.parent() != self.statement.parent()
                || declaration.start_byte() >= bound_before
                || local_declarator(declaration) != Some(binding)
                || !self.cookie_declaration(declaration)
            {
                return None;
            }
            value = unparenthesized(binding.child_by_field_name("value")?)?;
            if value.kind() == "object_creation_expression" {
                return Some(ReceiverOrigin::Local {
                    creation: value,
                    declaration,
                    binding,
                });
            }
            bound_before = declaration.start_byte();
        }
        None
    }

    fn cookie(&self) -> Option<(Node<'tree>, State<'tree>)> {
        let origin = self.origin()?;
        let creation = match origin {
            ReceiverOrigin::Inline(creation) | ReceiverOrigin::Local { creation, .. } => creation,
        };
        if !jdk::type_name_is(
            self.java,
            self.types,
            creation.child_by_field_name("type")?,
            self.servlet.cookie,
        ) || children(creation).any(|part| part.kind() == "class_body")
        {
            return None;
        }
        let [name, value]: [Node<'tree>; 2] = arguments(creation)?.try_into().ok()?;
        let known_name = literal(self.java, name).is_some_and(|name| {
            self.session_cookie_names
                .iter()
                .any(|configured| configured == name)
        });
        if !known_name && !self.proven_session_id(value) {
            return None;
        }
        let mut state = State {
            http_only: Flag::Missing(None),
            secure: Flag::Missing(None),
            deleted: false,
            has_value: has_cookie_value(self.java, value),
        };
        if let ReceiverOrigin::Local {
            declaration,
            binding,
            ..
        } = origin
        {
            let name = self.java.field(binding, "name")?;
            let mut aliases = BTreeSet::from([name]);
            for statement in std::iter::successors(declaration.next_named_sibling(), |node| {
                node.next_named_sibling()
            })
            .take_while(|node| *node != self.statement)
            {
                if !self.mentions_cookie(statement, &aliases) {
                    continue;
                }
                if let Some(alias) = self.straight_alias(statement, &aliases) {
                    aliases.insert(alias);
                    continue;
                }
                self.mutation(statement, &aliases, known_name, &mut state)?;
            }
        }
        Some((creation, state))
    }

    fn cookie_declaration(&self, statement: Node<'tree>) -> bool {
        statement.child_by_field_name("type").is_some_and(|ty| {
            self.java.text(ty) == "var"
                || jdk::type_name_is(self.java, self.types, ty, self.servlet.cookie)
        })
    }

    fn straight_alias(
        &self,
        statement: Node<'tree>,
        aliases: &BTreeSet<&str>,
    ) -> Option<&'tree str> {
        let declaration = local_declarator(statement)?;
        let value = unparenthesized(declaration.child_by_field_name("value")?)?;
        (self.cookie_declaration(statement)
            && value.kind() == "identifier"
            && aliases.contains(self.java.text(value)))
        .then(|| self.java.field(declaration, "name"))
        .flatten()
    }

    fn mentions_cookie(&self, node: Node<'tree>, aliases: &BTreeSet<&str>) -> bool {
        descendants(node)
            .any(|part| part.kind() == "identifier" && aliases.contains(self.java.text(part)))
    }

    fn mutation(
        &self,
        statement: Node<'tree>,
        aliases: &BTreeSet<&str>,
        known_name: bool,
        state: &mut State<'tree>,
    ) -> Option<()> {
        let call = direct_call(statement)?;
        let args = arguments(call)?;
        if self.same_response(call)
            && self.java.field(call, "name") == Some("addCookie")
            && matches!(args.as_slice(), [arg] if unparenthesized(*arg).is_some_and(|value|
                value.kind() == "identifier" && aliases.contains(self.java.text(value))))
        {
            return Some(());
        }
        let receiver = unparenthesized(call.child_by_field_name("object")?)?;
        if receiver.kind() != "identifier" || !aliases.contains(self.java.text(receiver)) {
            return None;
        }
        if args.iter().any(|arg| self.mentions_cookie(*arg, aliases)) {
            return None;
        }
        match (self.java.field(call, "name")?, args.as_slice()) {
            // The existing explicit-false rule covers the typed disabling setter.
            ("setHttpOnly", [_]) => state.http_only = Flag::Specified,
            ("setSecure", [_]) => state.secure = Flag::Specified,
            ("setMaxAge", [value]) => state.deleted = integer(self.java, *value)? == 0,
            ("setValue", [value]) if known_name || self.proven_session_id(*value) => {
                state.has_value = has_cookie_value(self.java, *value);
            }
            ("setDomain" | "setPath" | "setComment" | "setVersion", [_]) => {}
            ("setAttribute", [key, value]) if self.servlet.generic_attributes => {
                let key = literal(self.java, *key)?;
                let removed = unparenthesized(*value)?.kind() == "null_literal";
                if key.eq_ignore_ascii_case("HttpOnly") || key.eq_ignore_ascii_case("Secure") {
                    let flag = if removed {
                        Flag::Missing(Some(call))
                    } else {
                        Flag::Specified
                    };
                    if key.eq_ignore_ascii_case("HttpOnly") {
                        state.http_only = flag;
                    } else {
                        state.secure = flag;
                    }
                } else if key.eq_ignore_ascii_case("Max-Age") {
                    state.deleted =
                        !removed && literal(self.java, *value)?.parse::<i32>().ok()? == 0;
                } else if key.eq_ignore_ascii_case("Expires") && !removed {
                    return None;
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn proven_session_id(&self, value: Node<'tree>) -> bool {
        let prove = || {
            let call = unparenthesized(value)?;
            if call.kind() != "method_invocation"
                || self.java.field(call, "name") != Some("getId")
                || !arguments(call)?.is_empty()
            {
                return None;
            }
            let object = unparenthesized(call.child_by_field_name("object")?)?;
            if object.kind() == "identifier" {
                return jdk::type_name_is(
                    self.java,
                    self.types,
                    bound_type(self.java, object)?,
                    self.servlet.session,
                )
                .then_some(());
            }
            if object.kind() != "method_invocation"
                || self.java.field(object, "name") != Some("getSession")
                || arguments(object)?.len() > 1
            {
                return None;
            }
            let request = unparenthesized(object.child_by_field_name("object")?)?;
            jdk::type_name_is(
                self.java,
                self.types,
                bound_type(self.java, request)?,
                self.servlet.request,
            )
            .then_some(())
        };
        prove().is_some()
    }
}

pub(super) fn bound_type<'tree>(java: &Java<'tree>, node: Node<'tree>) -> Option<Node<'tree>> {
    if node.kind() != "identifier" {
        return None;
    }
    bindings::visible_value(java, node, java.text(node)).map(|(_, ty)| ty)
}

fn direct_call(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    children(statement).find(|node| node.kind() == "method_invocation")
}

fn arguments(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    Some(
        children(node.child_by_field_name("arguments")?)
            .filter(|node| !node.is_extra())
            .collect(),
    )
}

fn unparenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).find(|child| !child.is_extra())?;
    }
    Some(node)
}

fn local_declarator(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() != "local_variable_declaration" {
        return None;
    }
    let mut bindings = children(statement).filter(|part| part.kind() == "variable_declarator");
    let first = bindings.next()?;
    bindings.next().is_none().then_some(first)
}

fn literal<'tree>(java: &Java<'tree>, value: Node<'_>) -> Option<&'tree str> {
    jdk::literal(java, unparenthesized(value)?)
}

fn has_cookie_value(java: &Java<'_>, value: Node<'_>) -> bool {
    unparenthesized(value).is_some_and(|value| {
        value.kind() != "null_literal" && jdk::literal(java, value) != Some("")
    })
}

fn integer(java: &Java<'_>, value: Node<'_>) -> Option<i32> {
    java.text(unparenthesized(value)?)
        .replace('_', "")
        .parse()
        .ok()
}

fn evidence(java: &Java<'_>, node: Node<'_>, label: &str) -> Location {
    let mut location = java.location(node);
    location.snippet = label.into();
    location
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks_with_cookie_names;

    #[test]
    fn checks_flags_on_the_emitted_servlet_session_cookie() {
        let jakarta = r#"package example;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
class SessionIssuer {
    void inline(HttpServletResponse response, HttpSession session) {
        response.addCookie(new Cookie("CUSTOM", session.getId())); // both
    }
    void alias(HttpServletResponse response, HttpSession session) {
        var cookie = new Cookie("CUSTOM", session.getId());
        Cookie alias = cookie;
        alias.setHttpOnly(true);
        response.addCookie(cookie); // secure
    }
    void removal(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        cookie.setAttribute("hTtPoNlY", null);
        response.addCookie(cookie); // http-only
    }
    void directSession(HttpServletResponse response, HttpServletRequest request) {
        Cookie cookie = new Cookie("CUSTOM", request.getSession().getId());
        cookie.setSecure(true);
        cookie.setAttribute("SameSite", "Strict");
        response.addCookie(cookie); // http-only
        cookie.setHttpOnly(true);
    }
    void configured(HttpServletResponse response, String value) {
        response.addCookie(new Cookie("APP_SESSION", value)); // policy
    }
    void preference(HttpServletResponse response, String value) {
        response.addCookie(new Cookie("JSESSIONID", value));
        response.addCookie(new Cookie("APP_SESSION_NOTE", value));
    }
    void ambiguousAttribute(HttpServletResponse response, HttpSession session, String key) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setAttribute(key, "");
        response.addCookie(cookie);
    }
    void versionDependent(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setHttpOnly(true);
        cookie.setAttribute("Secure", "true");
        response.addCookie(cookie);
    }
    void typedRestoration(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setAttribute("Secure", null);
        cookie.setSecure(true);
        cookie.setAttribute("HttpOnly", null);
        cookie.setHttpOnly(true);
        response.addCookie(cookie);
    }
    void deletion(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setMaxAge(0);
        response.addCookie(cookie);
    }
    void attributeDeletion(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setAttribute("max-age", "0");
        response.addCookie(cookie);
    }
    void removedExpiry(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setMaxAge(0);
        cookie.setAttribute("Max-Age", null);
        response.addCookie(cookie); // both
    }
    void secondAddition(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        response.addCookie(cookie);
        cookie.setAttribute("sEcUrE", null);
        response.addCookie(cookie); // secure
    }
    void explicitDisable(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        cookie.setHttpOnly(false);
        cookie.setSecure(true);
        response.addCookie(cookie);
    }
    void committed(HttpServletResponse response, HttpSession session) throws java.io.IOException {
        response.flushBuffer();
        response.addCookie(new Cookie("CUSTOM", session.getId()));
    }
    void policyValueDeletion(HttpServletResponse response, String value) {
        Cookie cookie = new Cookie("APP_SESSION", value);
        cookie.setValue("");
        response.addCookie(cookie);
    }
    void branch(HttpServletResponse response, HttpSession session, boolean enabled) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        if (enabled) { cookie.setSecure(true); }
        response.addCookie(cookie);
    }
    void escape(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        adjust(cookie);
        response.addCookie(cookie);
    }
    void adjust(Cookie cookie) {}
    void anotherCookie(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        Cookie separate = new Cookie("appearance", "example");
        separate.setHttpOnly(true);
        separate.setSecure(true);
        response.addCookie(cookie); // both
    }
    void localReassignment(HttpServletResponse response, HttpSession session, Cookie replacement) {
        Cookie cookie = new Cookie("CUSTOM", session.getId());
        Cookie alias = cookie;
        alias = replacement;
        response.addCookie(alias);
    }
    void fakeResponse(Response response, HttpSession session) {
        response.addCookie(new Cookie("CUSTOM", session.getId()));
    }
    static class Response { void addCookie(Cookie value) {} }
}
"#;
        let javax = r#"package legacy;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
class OlderIssuer {
    void issue(HttpServletResponse response, HttpSession session) {
        Cookie cookie = new Cookie("legacy", session.getId());
        cookie.setHttpOnly(true);
        response.addCookie(cookie); // secure
    }
    void unissued(HttpSession session) {
        Cookie cookie = new Cookie("legacy", session.getId());
    }
}
"#;
        let shadowed = r#"package shadowed;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
class Alternative {
    static class Cookie { Cookie(String name, String value) {} }
    void issue(FakeResponse response, HttpSession session) {
        Cookie cookie = new Cookie("APP_SESSION", session.getId());
        response.addCookie(cookie);
    }
    static class FakeResponse { void addCookie(Cookie cookie) {} }
}
"#;
        let directory = tempfile::tempdir().unwrap();
        let files = [
            ("SessionIssuer.java", jakarta),
            ("OlderIssuer.java", javax),
            ("Alternative.java", shadowed),
        ];
        let paths = files
            .iter()
            .map(|(file, contents)| {
                std::fs::write(directory.path().join(file), contents).unwrap();
                (*file).to_owned()
            })
            .collect::<Vec<_>>();
        let check = |names: &[String]| {
            let mut findings = run_framework_checks_with_cookie_names(directory.path(), &paths, names)
                .into_iter()
                .filter(|hit| matches!(hit.source.rule_id.as_deref(), Some(id) if id == SECURE.id || id == HTTP_ONLY.id))
                .map(|hit| {
                    assert_eq!(hit.location.snippet, "HttpServletResponse.addCookie");
                    assert!(hit.related_locations.as_ref().unwrap().iter().all(|location|
                        location.snippet == "Servlet session cookie construction" || location.snippet == "Cookie attribute removal"));
                    (hit.location.path, hit.location.range.start_line, hit.source.rule_id.unwrap())
                }).collect::<Vec<_>>();
            findings.sort_unstable();
            findings
        };
        let expected = |policy: bool| {
            let mut findings = Vec::new();
            for (file, content) in files {
                for (index, line) in content.lines().enumerate() {
                    let ids =
                        if line.ends_with("// both") || (policy && line.ends_with("// policy")) {
                            &[HTTP_ONLY.id, SECURE.id][..]
                        } else if line.ends_with("// secure") {
                            &[SECURE.id][..]
                        } else if line.ends_with("// http-only") {
                            &[HTTP_ONLY.id][..]
                        } else {
                            &[]
                        };
                    findings.extend(
                        ids.iter()
                            .map(|id| (file.to_owned(), index as u32 + 1, (*id).to_owned())),
                    );
                }
            }
            findings.sort_unstable();
            findings
        };
        assert_eq!(check(&[]), expected(false));
        assert_eq!(check(&["APP_SESSION".to_owned()]), expected(true));
    }
}
