use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, jdk,
    raw_socket::remote_endpoint,
    transport::{arguments, constructor_of, local_receiver_updates, one_argument},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::{location, Rule};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-commons-email-smtp-hostname-verification-disabled",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Commons Email sends through an SMTP TLS session with hostname checks disabled",
    message: "Enable mail.smtp.ssl.checkserveridentity for this SMTP TLS session.",
    reference: "https://commons.apache.org/proper/commons-email/userguide.html",
};

const PROVIDERS: [(&str, &str); 3] = [
    ("org.apache.commons.mail.SimpleEmail", "javax.mail.Session"),
    (
        "org.apache.commons.mail2.javax.SimpleEmail",
        "javax.mail.Session",
    ),
    (
        "org.apache.commons.mail2.jakarta.SimpleEmail",
        "jakarta.mail.Session",
    ),
];
const HOST: &str = "mail.smtp.host";
const PORT: &str = "mail.smtp.port";
const PROTOCOL: &str = "mail.transport.protocol.rfc822";
const TLS: &str = "mail.smtp.ssl.enable";
const STARTTLS_ENABLED: &str = "mail.smtp.starttls.enable";
const STARTTLS_REQUIRED: &str = "mail.smtp.starttls.required";
const VERIFY: &str = "mail.smtp.ssl.checkserveridentity";

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|call| {
            call.kind() == "method_invocation"
                && java.field(*call, "name") == Some("send")
                && !call.has_error()
        })
        .filter_map(|call| inspect_send(java, types, call))
        .collect()
}

fn inspect_send<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    if call.parent()?.kind() != "expression_statement" || arguments(call)?.next().is_some() {
        return None;
    }
    let (email, _, updates) = local_receiver_updates(java, call.child_by_field_name("object")?)?;
    let (_, session_class) = PROVIDERS.into_iter().find(|(class, session)| {
        !types.declares_type(class)
            && !types.declares_type(session)
            && constructor_of(java, types, email, class)
    })?;
    if arguments(email)?.next().is_some() {
        return None;
    }
    let mut session = None;
    for update in updates {
        match java.field(update, "name")? {
            "setMailSession" if session.is_none() => {
                session = Some(one_argument(update)?);
            }
            "setFrom" | "addTo" | "setSubject" | "setMsg"
                if arguments(update)?.all(|argument| jdk::literal(java, argument).is_some()) => {}
            _ => return None,
        }
    }
    let session = session?;
    if session.kind() != "method_invocation"
        || java.field(session, "name") != Some("getInstance")
        || !jdk::standard_receiver(
            java,
            types,
            session.child_by_field_name("object")?,
            session_class,
        )
    {
        return None;
    }

    let (properties, _, updates) = local_receiver_updates(java, one_argument(session)?)?;
    if !constructor_of(java, types, properties, "java.util.Properties")
        || arguments(properties)?.next().is_some()
    {
        return None;
    }
    let mut settings = BTreeMap::new();
    for update in updates {
        if java.field(update, "name") != Some("setProperty") {
            return None;
        }
        let mut values = arguments(update)?;
        let name = jdk::literal(java, values.next()?)?;
        let value = jdk::literal(java, values.next()?)?;
        if values.next().is_some()
            || !matches!(
                name,
                HOST | PORT | PROTOCOL | TLS | STARTTLS_ENABLED | STARTTLS_REQUIRED | VERIFY
            )
        {
            return None;
        }
        settings.insert(name, (value, update));
    }
    let get = |name: &str| settings.get(name).map(|(value, _)| *value);
    let implicit_tls = get(TLS).is_some_and(|value| value.eq_ignore_ascii_case("true"));
    let required_starttls = [STARTTLS_ENABLED, STARTTLS_REQUIRED]
        .iter()
        .all(|name| get(name).is_some_and(|value| value.eq_ignore_ascii_case("true")));
    if !(implicit_tls || required_starttls)
        || get(PROTOCOL) != Some("smtp")
        || !remote_endpoint(get(HOST)?, get(PORT).unwrap_or("25"))
        || !get(VERIFY)?.eq_ignore_ascii_case("false")
    {
        return None;
    }
    let mut related = vec![
        location(java.path, email, java.source),
        location(java.path, session, java.source),
    ];
    related.extend(
        settings
            .values()
            .map(|(_, setter)| location(java.path, *setter, java.source)),
    );
    Some(RULE.finding(location(java.path, call, java.source), related))
}
