use super::{
    argument, children, is_hmac_algorithm, is_shared_key, jwt_algorithms, literal_property,
    resolve_scalar, string_literal, uses_symmetric_jwt_algorithms, AgentFinding, BindingWrites,
    CallSite, Node, NodeCalls, Rule, SensitiveExcerpts, SESSION_SECRET,
};

const MODULES: &[&str] = &["jose"];

pub(super) const HARDCODED_KEY: Rule = Rule {
    id: "jose-jwt-hardcoded-symmetric-key",
    title: "JOSE JWT uses a hardcoded symmetric key",
    message: "Load the JWT signing or verification key from a configured secret source and rotate the key committed to source.",
    reference: "https://www.rfc-editor.org/rfc/rfc8725.html#section-3.5",
    ..SESSION_SECRET
};

pub(super) const UNSECURED_VERIFY: Rule = Rule {
    id: "jose-jwt-unsecured-verification",
    subcategories: &["auth.token-validation"],
    title: "JOSE JWT verification explicitly accepts unsecured tokens",
    message: "Verify incoming JWTs with the issuer's trusted key and an explicit allowlist of signed algorithms before using their claims for authentication.",
    reference: "https://www.rfc-editor.org/rfc/rfc8725.html#section-3.2",
    ..SESSION_SECRET
};

pub(super) fn inspect<'t>(
    site: &CallSite<'t, '_>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Option<AgentFinding> {
    let (_, "JWT", method @ ("sign" | "verify")) =
        calls.stable_api_export_method(site.call, MODULES, writes)?
    else {
        return None;
    };
    if children(site.call.child_by_field_name("arguments")?)
        .any(|argument| argument.kind() == "spread_element")
    {
        return None;
    }
    let key = argument(site.call, 1)?;
    let resolve =
        |value| resolve_scalar(value, |binding| calls.stable_initializer(binding, writes));
    let resolved = resolve(key)?;
    let options = match argument(site.call, 2) {
        Some(value) => Some(calls.options_object(value, site.call)?),
        None => None,
    };
    let source = site.source;
    let algorithms = if method == "verify" {
        match options {
            Some(options) => literal_property(options, "algorithms", source)?,
            None => None,
        }
    } else {
        None
    };
    if method == "verify"
        && calls.stable_api_export_member(resolved, MODULES, writes)
            == Some(("jose", "JWK", "None"))
    {
        if let Some(algorithms) = algorithms {
            if !jwt_algorithms(algorithms, source)?.contains(&"none") {
                return None;
            }
        }
        let mut finding = site.finding(&UNSECURED_VERIFY, key, "CWE-347");
        finding.location.snippet = "JOSE JWT verification key".into();
        finding.related_locations = None;
        if resolved != key {
            site.related_setting(&mut finding, resolved, "JOSE verification key origin");
        }
        if let Some(options) = options {
            site.related_setting(&mut finding, options, "JOSE verification options");
        }
        return Some(finding);
    }
    if algorithms.is_some_and(|value| !uses_symmetric_jwt_algorithms(value, source)) {
        return None;
    }
    if let Some(options) = options.filter(|_| method == "sign") {
        if !hmac_signing_options(options, source)? {
            return None;
        }
    }
    let literal = if resolved.kind() == "call_expression" {
        let (_, "JWK", "asKey") = calls.stable_api_export_method(resolved, MODULES, writes)? else {
            return None;
        };
        let mut args = children(resolved.child_by_field_name("arguments")?)
            .filter(|argument| argument.kind() != "comment");
        let key = args.next()?;
        if key.kind() == "spread_element" || args.next().is_some() {
            return None;
        }
        resolve(key)?
    } else {
        resolved
    };
    let value = string_literal(literal, source)?;
    if !is_shared_key(value) || value.contains("-----BEGIN") {
        return None;
    }
    Some(site.hardcoded_jwt_key(&HARDCODED_KEY, literal, options, sensitive))
}

fn hmac_signing_options(options: Node<'_>, source: &str) -> Option<bool> {
    let algorithm = match literal_property(options, "algorithm", source)? {
        Some(algorithm) => Some(algorithm),
        None => match literal_property(options, "header", source)? {
            Some(header) => literal_property(header, "alg", source)?,
            None => None,
        },
    };
    Some(match algorithm {
        Some(value) => is_hmac_algorithm(string_literal(value, source)?),
        None => true,
    })
}
