use super::{
    argument, children, literal_property, resolve_scalar, string_literal, text, AgentFinding,
    BindingWrites, CallSite, Node, NodeCalls, Rule, SESSION_SECRET,
};
use crate::analyzers::framework_checks::web::node_calls::unparenthesized;

const JOSE_SIGNING: &[&str] = &["jose", "jose/jwt/sign"];

pub(super) const RULE: Rule = Rule {
    id: "node-signed-jwt-sensitive-payload",
    subcategories: &["auth.credentials"],
    title: "A signed JWT includes credential material in its payload",
    message: "Keep credentials out of JWT claims. Select the minimum ordinary claims the recipient needs.",
    reference: "https://www.rfc-editor.org/rfc/rfc7519#section-12",
    ..SESSION_SECRET
};

pub(super) fn inspect<'tree>(
    site: &CallSite<'tree, '_>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    if !matches!(
        calls.stable_api_method(site.call, &["jsonwebtoken"], writes),
        Some(("jsonwebtoken", "sign"))
    ) && calls.stable_api_export_method(site.call, &["jose"], writes)
        != Some(("jose", "JWT", "sign"))
    {
        let (receiver, "sign") =
            calls.member(unparenthesized(site.call.child_by_field_name("function")?)?)?
        else {
            return None;
        };
        argument(site.call, 0)?;
        let builder = sign_jwt_constructor(receiver, calls, writes)?;
        return report(site, calls, builder, writes);
    }
    argument(site.call, 1)?;
    report(site, calls, site.call, writes)
}

fn report<'tree>(
    site: &CallSite<'tree, '_>,
    calls: &NodeCalls<'tree, '_>,
    payload_site: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let payload =
        calls.options_object(unparenthesized(argument(payload_site, 0)?)?, payload_site)?;
    let key = sensitive_claim(payload, site.source, calls, writes, 8)?;
    let mut finding = site.finding(&RULE, site.call, "CWE-201");
    finding.location.snippet = "JWT signing call".into();
    finding.related_locations = None;
    site.related_setting(&mut finding, key, "Sensitive JWT payload claim");
    Some(finding)
}

fn sign_jwt_constructor<'tree>(
    mut value: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let mut method = "sign";
    for _ in 0..16 {
        value = unparenthesized(value)?;
        match value.kind() {
            "new_expression" => {
                let (_, "SignJWT") = calls.stable_api_method(value, JOSE_SIGNING, writes)? else {
                    return None;
                };
                return Some(value);
            }
            "identifier" => {
                let binding = calls.unique_reference_binding(value)?;
                if writes.member_changed(binding, |key| key == method) {
                    return None;
                }
                value = calls.stable_initializer(value, writes)?;
            }
            "call_expression" => {
                let (receiver, setter) =
                    calls.member(unparenthesized(value.child_by_field_name("function")?)?)?;
                if !matches!(
                    setter,
                    "setProtectedHeader"
                        | "setIssuer"
                        | "setSubject"
                        | "setAudience"
                        | "setJti"
                        | "setNotBefore"
                        | "setExpirationTime"
                        | "setIssuedAt"
                ) {
                    return None;
                }
                method = setter;
                value = receiver;
            }
            _ => return None,
        }
    }
    None
}

fn sensitive_claim<'tree>(
    object: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    fuel: u8,
) -> Option<Node<'tree>> {
    let fuel = fuel.checked_sub(1)?;
    children(object).find_map(|field| {
        let (key, value) = match field.kind() {
            "pair" => (
                field.child_by_field_name("key")?,
                field.child_by_field_name("value")?,
            ),
            "shorthand_property_identifier" => (field, field),
            _ => return None,
        };
        let name = string_literal(key, source).unwrap_or_else(|| text(key, source));
        if literal_property(object, name, source)? != Some(value) {
            return None;
        }
        let value = unparenthesized(value)?;
        if value.kind() == "object" {
            return sensitive_claim(value, source, calls, writes, fuel);
        }
        let resolved = resolve_scalar(value, |binding| calls.stable_initializer(binding, writes))
            .unwrap_or(value);
        let source_field = match resolved.kind() {
            "member_expression" => calls.member(resolved).map(|(_, name)| name),
            "subscript_expression" => resolved
                .child_by_field_name("index")
                .and_then(|key| string_literal(key, source)),
            _ => None,
        };
        if !credential_name(name) && !source_field.is_some_and(credential_name) {
            return None;
        }
        (!matches!(resolved.kind(), "null" | "false")
            && !(resolved.kind() == "undefined" && calls.unshadowed(resolved))
            && !(resolved.kind() == "unary_expression"
                && resolved
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "void"))
            && !(matches!(resolved.kind(), "string" | "template_string")
                && resolved.named_child_count() == 0)
            && !string_literal(resolved, source)
                .is_some_and(|text| text.trim().is_empty() || matches!(text, "[redacted]" | "***")))
        .then_some(key)
    })
}

fn credential_name(name: &str) -> bool {
    let normalized: String = name
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect();
    matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "passphrase"
            | "passwordhash"
            | "privatekey"
            | "clientsecret"
            | "secretkey"
            | "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "authtoken"
            | "sessiontoken"
    )
}
