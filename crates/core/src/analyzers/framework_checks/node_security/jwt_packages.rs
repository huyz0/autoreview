use super::{
    argument, children, is_hmac_algorithm, is_shared_key, jwt_algorithms, literal_property,
    resolve_scalar, string_literal, text, AgentFinding, BindingWrites, CallSite, Node, NodeCalls,
    Rule, SensitiveExcerpts, SESSION_SECRET,
};

pub(super) const MODULES: &[&str] = &["jsonwebtoken", "jwt-simple"];

pub(super) const HARDCODED_SIGNING_KEY: Rule = Rule {
    id: "node-jsonwebtoken-hardcoded-signing-key",
    title: "jsonwebtoken signs with a hardcoded symmetric key",
    message: "Load the JWT signing key from a configured secret source and rotate a key that was committed to source.",
    reference: "https://github.com/auth0/node-jsonwebtoken#jwtsignpayload-secretorprivatekey-options-callback",
    ..SESSION_SECRET
};

pub(super) const DISABLED_VERIFICATION: Rule = Rule {
    id: "node-jwt-simple-verification-disabled",
    subcategories: &["auth.token-validation"],
    title: "jwt-simple decoding disables verification",
    message: "Leave jwt-simple verification enabled before trusting decoded JWT claims. Pass an explicit signing algorithm in its separate argument.",
    reference: "https://github.com/hokaccha/node-jwt-simple#usage",
    ..SESSION_SECRET
};

pub(super) const UNSECURED_VERIFICATION: Rule = Rule {
    id: "node-jsonwebtoken-unsecured-verification",
    subcategories: &["auth.token-validation"],
    title: "jsonwebtoken explicitly accepts unsigned tokens with a falsy key",
    message: "Verify incoming JWTs with the issuer's trusted key and an explicit list of signed algorithms before using their claims.",
    reference: "https://github.com/auth0/node-jsonwebtoken/wiki/Migration-Notes%3A-v8-to-v9",
    ..SESSION_SECRET
};

pub(super) fn inspect<'t>(
    site: &CallSite<'t, '_>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Option<AgentFinding> {
    let (library, function) = calls.stable_api_method(site.call, MODULES, writes)?;
    let resolve =
        |value| resolve_scalar(value, |binding| calls.stable_initializer(binding, writes));
    match (library, function) {
        ("jsonwebtoken", "sign") => {
            if children(site.call.child_by_field_name("arguments")?)
                .any(|argument| argument.kind() == "spread_element")
            {
                return None;
            }
            let literal = resolve(argument(site.call, 1)?)?;
            if !is_shared_key(string_literal(literal, site.source)?) {
                return None;
            }
            let options = match argument(site.call, 2) {
                Some(argument) => {
                    if let Some(options) = calls.options_object(argument, site.call) {
                        if !symmetric_signing_options(options, site.source)? {
                            return None;
                        }
                        Some(options)
                    } else {
                        Some(calls.stable_function(argument, writes)?)
                    }
                }
                None => None,
            };
            Some(site.hardcoded_jwt_key(&HARDCODED_SIGNING_KEY, literal, options, sensitive))
        }
        ("jsonwebtoken", "verify") => {
            if children(site.call.child_by_field_name("arguments")?)
                .any(|argument| argument.kind() == "spread_element")
            {
                return None;
            }
            let key = argument(site.call, 1)?;
            if !falsy_verification_key(key, calls, writes, site.source) {
                return None;
            }
            let options = calls.options_object(argument(site.call, 2)?, site.call)?;
            let algorithms = literal_property(options, "algorithms", site.source)??;
            if !jwt_algorithms(algorithms, site.source)?.contains(&"none") {
                return None;
            }
            let mut finding = site.finding(&UNSECURED_VERIFICATION, key, "CWE-347");
            finding.location.snippet = "jsonwebtoken verification key".into();
            finding.related_locations = None;
            site.related_setting(
                &mut finding,
                algorithms,
                "jsonwebtoken verification algorithms",
            );
            Some(finding)
        }
        ("jwt-simple", "decode") => {
            let flag = argument(site.call, 2)?;
            let value = resolve(flag)?;
            if value.kind() != "true"
                && !string_literal(value, site.source).is_some_and(|value| !value.is_empty())
            {
                return None;
            }
            let mut finding = site.finding(&DISABLED_VERIFICATION, flag, "CWE-347");
            finding.location.snippet = "jwt-simple verification option".into();
            finding.related_locations = None;
            if value != flag {
                site.related_setting(&mut finding, value, "jwt-simple verification option origin");
            }
            Some(finding)
        }
        _ => None,
    }
}

pub(in crate::analyzers::framework_checks) fn falsy_verification_key<'tree>(
    value: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> bool {
    let Some(value) = resolve_scalar(value, |binding| calls.stable_initializer(binding, writes))
    else {
        return false;
    };
    match value.kind() {
        "null" | "false" => true,
        "undefined" => calls.unshadowed(value),
        "string" | "template_string" => value.named_child_count() == 0,
        "number" => text(value, source)
            .parse::<f64>()
            .is_ok_and(|value| value == 0.0),
        "unary_expression" => value
            .child_by_field_name("operator")
            .is_some_and(|operator| operator.kind() == "void"),
        _ => false,
    }
}

fn symmetric_signing_options(options: Node<'_>, source: &str) -> Option<bool> {
    let algorithm = match literal_property(options, "algorithm", source)? {
        Some(value) => Some(string_literal(value, source)?),
        None => None,
    };
    if algorithm.is_some_and(|name| {
        !is_hmac_algorithm(name)
            && !matches!(
                name,
                "RS256"
                    | "RS384"
                    | "RS512"
                    | "ES256"
                    | "ES384"
                    | "ES512"
                    | "PS256"
                    | "PS384"
                    | "PS512"
                    | "none"
            )
    }) {
        return None;
    }
    let header_algorithm = match literal_property(options, "header", source)? {
        Some(header) => match literal_property(header, "alg", source)? {
            Some(value) => Some(string_literal(value, source)?),
            None => None,
        },
        None => None,
    };
    Some(header_algorithm.or(algorithm).is_none_or(is_hmac_algorithm))
}
