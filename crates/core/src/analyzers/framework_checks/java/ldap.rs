use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    bindings, descendants, jdk, sql,
    transport::{constructor_of, local_receiver_updates, one_argument},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::Rule;

const CONTEXT: &[&str] = &[
    "javax.naming.directory.DirContext",
    "javax.naming.directory.InitialDirContext",
    "javax.naming.event.EventDirContext",
    "javax.naming.ldap.LdapContext",
    "javax.naming.ldap.InitialLdapContext",
];
const SEARCH_CONTROLS: &[&str] = &["javax.naming.directory.SearchControls"];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-jndi-directory-search-constructed-filter",
    category: "security",
    subcategories: &["injection.ldap"],
    title: "JNDI search inserts a string parameter into its LDAP filter",
    message: "Use a fixed LDAP filter expression with a placeholder and supply the value through the separate filter arguments.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.naming/javax/naming/directory/DirContext.html",
};

pub(in crate::analyzers::framework_checks) const ANONYMOUS_PRINCIPAL: Rule = Rule {
    id: "java-jndi-anonymous-bind-with-principal",
    category: "security",
    subcategories: &["authentication.directory"],
    title: "JNDI LDAP bind ignores the configured principal",
    message: "Select the deployment's authenticated LDAP bind mode when the configured principal is required.",
    reference: "https://docs.oracle.com/javase/jndi/tutorial/ldap/security/none.html",
};

pub(in crate::analyzers::framework_checks) const EMPTY_SIMPLE_PASSWORD: Rule = Rule {
    id: "jndi-ldap-simple-bind-empty-password",
    category: "security",
    subcategories: &["authentication.directory"],
    title: "JNDI LDAP simple bind supplies an empty password for a named principal",
    message: "Reject an empty credential before initiating a named LDAP bind. Use anonymous mode only where it is intended.",
    reference: "https://docs.oracle.com/javase/jndi/tutorial/ldap/security/simple.html",
};

#[derive(Default)]
pub(super) struct BindEnvironment<'tree, 'source> {
    factory: Option<&'source str>,
    provider: Option<&'source str>,
    auth: Option<(&'source str, Node<'tree>)>,
    principal: Option<&'source str>,
    password: Option<(&'source str, Node<'tree>)>,
}

impl<'tree, 'source> BindEnvironment<'tree, 'source> {
    pub(super) fn record(&mut self, key: &str, value: Option<&'source str>, site: Node<'tree>) {
        match key {
            "java.naming.factory.initial" => self.factory = value,
            "java.naming.provider.url" => self.provider = value,
            "java.naming.security.authentication" => self.auth = value.map(|mode| (mode, site)),
            "java.naming.security.principal" => self.principal = value,
            "java.naming.security.credentials" => {
                self.password = value.map(|password| (password, site))
            }
            _ => {}
        }
    }

    pub(super) fn issue(&self) -> Option<(&'static Rule, Node<'tree>, &'static str)> {
        if self.factory != Some("com.sun.jndi.ldap.LdapCtxFactory")
            || self
                .principal
                .is_none_or(|principal| principal.trim().is_empty())
            || !ldap_destination(self.provider?)
        {
            return None;
        }
        match self.auth? {
            ("none", site) => Some((
                &ANONYMOUS_PRINCIPAL,
                site,
                "Anonymous LDAP authentication mode selected here",
            )),
            ("simple", _) => {
                let ("", credential) = self.password? else {
                    return None;
                };
                Some((
                    &EMPTY_SIMPLE_PASSWORD,
                    credential,
                    "Empty LDAP simple-bind password",
                ))
            }
            _ => None,
        }
    }
}

pub(super) fn bind_findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter_map(|site| {
            if !constructor_of(
                java,
                types,
                site,
                "javax.naming.directory.InitialDirContext",
            ) {
                return None;
            }
            let (initializer, _, updates) = local_receiver_updates(java, one_argument(site)?)?;
            if !constructor_of(java, types, initializer, "java.util.Hashtable")
                || sql::arguments(initializer)?.next().is_some()
            {
                return None;
            }
            let mut environment = BindEnvironment::default();
            for update in updates {
                if java.field(update, "name") != Some("put") {
                    return None;
                }
                let [key, value] = sql::arguments(update)?
                    .collect::<Vec<_>>()
                    .try_into()
                    .ok()?;
                environment.record(
                    environment_key(java, types, key)?,
                    jdk::literal(java, value),
                    update,
                );
            }
            let (rule, evidence, snippet) = environment.issue()?;
            let mut anchor = java.location(site);
            anchor.snippet = "LDAP directory context with a configured principal".into();
            let mut related = java.location(evidence);
            related.snippet = snippet.into();
            Some(rule.finding(anchor, vec![related]))
        })
        .collect()
}

fn environment_key<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    key: Node<'tree>,
) -> Option<&'tree str> {
    if let Some(key) = jdk::literal(java, key) {
        return Some(key);
    }
    if key.kind() != "field_access"
        || !jdk::standard_receiver(
            java,
            types,
            key.child_by_field_name("object")?,
            "javax.naming.Context",
        )
    {
        return None;
    }
    environment_constant(java.field(key, "field")?)
}

pub(super) fn environment_constant(field: &str) -> Option<&'static str> {
    match field {
        "INITIAL_CONTEXT_FACTORY" => Some("java.naming.factory.initial"),
        "PROVIDER_URL" => Some("java.naming.provider.url"),
        "SECURITY_AUTHENTICATION" => Some("java.naming.security.authentication"),
        "SECURITY_PRINCIPAL" => Some("java.naming.security.principal"),
        "SECURITY_CREDENTIALS" => Some("java.naming.security.credentials"),
        _ => None,
    }
}

fn ldap_destination(value: &str) -> bool {
    value
        .strip_prefix("ldap://")
        .or_else(|| value.strip_prefix("ldaps://"))
        .is_some_and(|destination| {
            !destination.is_empty()
                && !destination.starts_with('/')
                && !destination.chars().any(char::is_whitespace)
        })
}

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| !node.has_error() && node.kind() == "method_invocation")
        .filter_map(|call| inspect(java, types, call))
        .collect()
}

fn inspect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    if java.field(call, "name") != Some("search") {
        return None;
    }
    let object = call.child_by_field_name("object")?;
    let args: Vec<_> = sql::arguments(call)?.collect();
    let (filter, controls) = match args.as_slice() {
        [_, filter] => (*filter, None),
        [_, filter, controls] | [_, filter, _, controls] => (*filter, Some(*controls)),
        _ => return None,
    };
    let parameter = filter_parameter(java, types, filter)?;
    let mut evidence = vec![parameter];
    sql::receiver_type(java, types, object, CONTEXT, &mut evidence, 12)?;
    if let Some(controls) = controls {
        if sql::unwrap(controls).kind() != "null_literal" {
            sql::receiver_type(java, types, controls, SEARCH_CONTROLS, &mut evidence, 12)?;
        }
    }
    let mut lines = std::collections::BTreeSet::from([call.start_position().row]);
    let related = evidence
        .into_iter()
        .filter(|node| lines.insert(node.start_position().row))
        .map(|node| java.location(node))
        .collect();
    let mut finding = RULE.finding(java.location(call), related);
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-90"]));
    }
    Some(finding)
}

fn filter_parameter<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    filter: Node<'tree>,
) -> Option<Node<'tree>> {
    let (first, end) = concatenation(java, filter)?;
    if jdk::literal(java, end)? != ")" {
        return None;
    }
    let (start, value) = concatenation(java, first)?;
    let name = jdk::literal(java, start)?
        .strip_prefix('(')?
        .strip_suffix('=')?;
    if !ordinary_attribute(name) || value.kind() != "identifier" {
        return None;
    }
    let spelling = java.text(value);
    let (binding, ty) = bindings::visible_value(java, value, spelling)?;
    let parameter = binding
        .parent()
        .filter(|node| node.kind() == "formal_parameter")?;
    let changes = sql::direct_changes(java, value, parameter, spelling)?;
    let last_assignment = changes
        .iter()
        .map(|(_, operation)| *operation)
        .rfind(|operation| operation.kind() == "assignment_expression");
    let reassigned_to_fixed = last_assignment.is_some_and(|operation| {
        operation.child_by_field_name("right").is_some_and(|right| {
            matches!(
                sql::unwrap(right).kind(),
                "string_literal" | "text_block" | "null_literal"
            )
        })
    });
    if !jdk::type_name_is(java, types, ty, "java.lang.String") || reassigned_to_fixed {
        return None;
    }
    Some(parameter)
}

fn concatenation<'tree>(
    java: &Java<'tree>,
    expression: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let expression = sql::unwrap(expression);
    if expression.kind() != "binary_expression" || java.field(expression, "operator") != Some("+") {
        return None;
    }
    Some((
        sql::unwrap(expression.child_by_field_name("left")?),
        sql::unwrap(expression.child_by_field_name("right")?),
    ))
}

fn ordinary_attribute(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldap_bind_uses_the_effective_principal_and_authentication_mode() {
        let workspace = tempfile::tempdir().unwrap();
        let path = "DirectoryBind.java";
        let source = r#"import java.util.Hashtable;
import javax.naming.Context;
import javax.naming.directory.InitialDirContext;
class DirectoryBind {
    void ignoresPrincipal() throws Exception {
        var environment = new Hashtable<String, String>();
        environment.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        environment.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid");
        environment.put(Context.SECURITY_PRINCIPAL, "uid=service,dc=example");
        environment.put(Context.SECURITY_AUTHENTICATION, "none");
        new InitialDirContext(environment);
    }
    void intentionallyAnonymous() throws Exception {
        var environment = new Hashtable<String, String>();
        environment.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        environment.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid");
        environment.put(Context.SECURITY_AUTHENTICATION, "none");
        new InitialDirContext(environment);
    }
    void overridden(String credential) throws Exception {
        var environment = new Hashtable<String, String>();
        environment.put("java.naming.factory.initial", "com.sun.jndi.ldap.LdapCtxFactory");
        environment.put("java.naming.provider.url", "ldaps://directory.example.invalid");
        environment.put("java.naming.security.principal", "uid=service,dc=example");
        environment.put("java.naming.security.authentication", "none");
        environment.put(Context.SECURITY_AUTHENTICATION, "simple");
        environment.put(Context.SECURITY_CREDENTIALS, credential);
        new InitialDirContext(environment);
    }
}
"#;
        std::fs::write(workspace.path().join(path), source).unwrap();
        let hits = super::super::run(workspace.path(), &[path.into()]);
        let lines: Vec<_> = hits
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(ANONYMOUS_PRINCIPAL.id))
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [11]);
    }

    #[test]
    fn uses_the_filter_slot_of_bound_jndi_search_overloads() {
        let workspace = tempfile::tempdir().unwrap();
        let source = r#"import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.Attributes;
import javax.naming.ldap.InitialLdapContext;
import javax.naming.ldap.LdapName;
class Directory {
    void query(DirContext context, String label, SearchControls controls, Attributes attributes) throws Exception {
        context.search("dc=example", "(uid=" + label + ")");
        context.search(new LdapName("dc=example"), "(cn=" + label + ")");
        context.search("dc=example", "(uid=" + label + ")", controls);
        var named = new InitialLdapContext(null, null);
        named.search(new LdapName("dc=example"), "(cn=" + label + ")", new Object[0], controls);
        context.search("dc=example", "(uid={0})", new Object[]{label}, controls);
        context.search("dc=example", attributes);
        context.search("dc=example", "(uid=" + approved(label) + ")", controls);
        label = "fixed";
        context.search("dc=example", "(uid=" + label + ")", controls);
        label = requestValue();
        context.search("dc=example", "(uid=" + label + ")", controls);
    }
    String approved(String label) { return "fixed"; }
    String requestValue() { return "external"; }
}
"#;
        std::fs::write(workspace.path().join("Directory.java"), source).unwrap();
        let hits = super::super::run(workspace.path(), &["Directory.java".into()]);
        let lines: Vec<_> = hits
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(RULE.id))
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [8, 9, 10, 12, 19]);
    }
}
