use super::{
    argument, children, is_hmac_algorithm, is_shared_key, literal_property, resolve_scalar,
    string_literal, AgentFinding, BindingWrites, CallSite, Node, NodeCalls, Rule,
    SensitiveExcerpts, SESSION_SECRET,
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
