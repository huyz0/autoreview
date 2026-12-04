pub(super) mod aead;
mod jose;
mod jwt_packages;
mod jwt_payload;
mod passport;
mod sdk_credentials;
pub(super) mod session_cookie;
pub(super) use jwt_packages::falsy_verification_key;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::sensitive_excerpts::SensitiveExcerpts;
use super::web::node_calls::{
    literal_property, property, string_literal, BindingWrites, NodeCalls,
};
use super::{children, descendants, location, text, Rule};

const VERIFY_EXPIRATION: Rule = Rule {
    id: "node-jwt-ignores-expiration",
    category: "security",
    subcategories: &["auth.token-validation"],
    title: "JWT verifier accepts expired tokens",
    message: "This jsonwebtoken verifier skips the expiration check. Keep expiration checking enabled when accepting tokens for authentication.",
    reference: "https://github.com/auth0/node-jsonwebtoken#jwtverifytoken-secretorpublickey-options-callback",
};
const VERIFY_NOT_BEFORE: Rule = Rule {
    id: "node-jwt-ignores-not-before",
    title: "JWT activation time check disabled",
    message: "This jsonwebtoken verifier skips the not-before check. Enforce the token's activation time before using its claims for authentication.",
    ..VERIFY_EXPIRATION
};
const COOKIE_SECURE: Rule = Rule {
    id: "express-session-cookie-without-secure",
    category: "security",
    subcategories: &["auth.session-cookie"],
    title: "Session cookie lacks HTTPS-only protection",
    message: "This Express session middleware explicitly disables the Secure flag. Enable it for HTTPS deployments and configure trusted proxy behavior where needed.",
    reference: "https://expressjs.com/en/resources/middleware/session/#cookiesecure",
};
const COOKIE_HTTP_ONLY: Rule = Rule {
    id: "express-session-cookie-without-http-only",
    title: "Client scripts can read the session cookie",
    message: "This Express session middleware explicitly disables the HttpOnly flag. Keep HttpOnly enabled so browser scripts cannot directly read the session cookie.",
    reference: "https://expressjs.com/en/resources/middleware/session/#cookiehttponly",
    ..COOKIE_SECURE
};
const SESSION_SECRET: Rule = Rule {
    id: "express-session-hardcoded-secret",
    category: "security",
    subcategories: &["auth.credentials"],
    title: "Express session uses a hardcoded signing secret",
    message: "Load the session signing secret from a configured secret source and rotate the secret committed to source.",
    reference: "https://expressjs.com/en/resources/middleware/session/#secret",
};
const JWT_SECRET: Rule = Rule {
    id: "express-jwt-hardcoded-secret",
    title: "Express JWT uses a hardcoded symmetric verification secret",
    message: "Load the shared JWT verification secret from a configured secret source and rotate it with the issuer.",
    reference: "https://github.com/auth0/express-jwt#required-parameters",
    ..SESSION_SECRET
};
const ECB: Rule = Rule {
    id: "node-aes-ecb-encryption",
    category: "security",
    subcategories: &["crypto.cipher-mode"],
    title: "Node encryption uses AES in ECB mode",
    message: "ECB exposes patterns in plaintext. Use an authenticated encryption mode such as AES-GCM for new encryption.",
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html#cipher-modes",
};
const LEGACY_CIPHER: Rule = Rule {
    id: "node-legacy-cipher-with-derived-iv",
    category: "security",
    subcategories: &["crypto.cipher-mode"],
    title: "Node uses a legacy cipher API with a derived IV",
    message: "Use createCipheriv or createDecipheriv with a separately derived key and an explicit IV. For new encryption, use an authenticated mode and a fresh IV as required by the mode.",
    reference: "https://nodejs.org/api/deprecations.html#dep0106-cryptocreatecipher-and-cryptocreatedecipher",
};
const HARDCODED_HMAC: Rule = Rule {
    id: "node-hmac-hardcoded-key",
    category: "security",
    subcategories: &["auth.credentials"],
    title: "Node HMAC uses a hardcoded key",
    message: "Load the HMAC key from a configured secret source. Rotate a key that was committed to source or shared outside its issuing environment.",
    reference: "https://nodejs.org/api/crypto.html#cryptocreatehmacalgorithm-key-options",
};
const SPAWN_SHELL: Rule = Rule {
    id: "node-child-process-spawn-with-shell",
    category: "security",
    subcategories: &["injection.command"],
    title: "Node spawn enables shell interpretation",
    message: "This spawn call passes arguments through a shell. Where shell behavior is unnecessary, keep shell disabled and pass validated data as separate arguments to a fixed executable.",
    reference: "https://nodejs.org/api/child_process.html#child_processspawncommand-args-options",
};

pub(super) const RULES: &[&Rule] = &[
    &VERIFY_EXPIRATION,
    &VERIFY_NOT_BEFORE,
    &COOKIE_SECURE,
    &COOKIE_HTTP_ONLY,
    &session_cookie::NAME,
    &session_cookie::PATH,
    &session_cookie::MAX_AGE,
    &SESSION_SECRET,
    &JWT_SECRET,
    &jose::HARDCODED_KEY,
    &jose::UNSECURED_VERIFY,
    &jwt_packages::HARDCODED_SIGNING_KEY,
    &jwt_packages::DISABLED_VERIFICATION,
    &jwt_packages::UNSECURED_VERIFICATION,
    &jwt_payload::RULE,
    &passport::JWT_RULE,
    &passport::FACEBOOK_RULE,
    &ECB,
    &LEGACY_CIPHER,
    &HARDCODED_HMAC,
    &aead::RULE,
    &aead::EXPLICIT_TAG_LENGTH,
    &SPAWN_SHELL,
];
const SECRET_MODULES: &[&str] = &["express-session", "express-jwt"];
const TRACKED_SECURITY_MODULES: &[&str] = &[
    "express-session",
    "cookie-session",
    "express-jwt",
    "jose",
    "jose/jwt/sign",
    "jsonwebtoken",
    "jwt-simple",
    "passport-jwt",
    "passport-facebook",
    "node:crypto",
    "crypto",
    "@anthropic-ai/sdk",
    "@huggingface/inference",
    "@google/genai",
    "@google/generative-ai",
    "openai",
    "cohere-ai",
    "@mistralai/mistralai",
];
const MODULES: &[&str] = &[
    "jsonwebtoken",
    "express-session",
    "cookie-session",
    "node:crypto",
    "crypto",
    "node:child_process",
    "child_process",
];

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
    session_cookies: &session_cookie::Policy<'_>,
) -> Vec<AgentFinding> {
    let inspect_aead = source.contains("setAuthTag")
        && source.contains("update")
        && aead::MODULES.iter().any(|module| source.contains(module));
    let inspect_ai_credentials = sdk_credentials::MODULES
        .iter()
        .any(|module| source.contains(module));
    let inspect_secrets = SECRET_MODULES.iter().any(|module| source.contains(module));
    let inspect_jose = source.contains("jose");
    let inspect_passport = passport::MODULES
        .iter()
        .any(|module| source.contains(module));
    let inspect_jwt_packages = jwt_packages::MODULES
        .iter()
        .any(|module| source.contains(module));
    if !inspect_ai_credentials
        && !inspect_secrets
        && !inspect_jose
        && !inspect_jwt_packages
        && !inspect_passport
        && !MODULES.iter().any(|module| source.contains(module))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let selected_cookies = session_cookies.select(path);
    let writes = (inspect_secrets
        || inspect_jose
        || inspect_jwt_packages
        || inspect_passport
        || inspect_aead
        || inspect_ai_credentials
        || !selected_cookies.is_empty())
        .then(|| BindingWrites::new(root, &calls, TRACKED_SECURITY_MODULES));
    let mut findings = Vec::new();
    if inspect_aead {
        if let Some(writes) = &writes {
            findings.extend(aead::inspect(path, source, root, &calls, writes));
        }
    }
    for call in descendants(root).filter(|node| {
        node.kind() == "call_expression" || (inspect_passport || inspect_ai_credentials) && node.kind() == "new_expression"
    }) {
        let site = CallSite { path, source, call };
        if call.kind() == "new_expression" {
            if let Some(writes) = &writes {
                if inspect_passport {
                    findings.extend(passport::inspect(&site, &calls, writes, sensitive));
                }
                if inspect_ai_credentials {
                    findings.extend(sdk_credentials::inspect(&site, &calls, writes, sensitive));
                }
            }
            continue;
        }
        if let Some(writes) = &writes {
            if inspect_secrets {
                findings.extend(site.express_secret(&calls, writes, sensitive));
            }
            if !selected_cookies.is_empty() {
                findings.extend(selected_cookies.inspect(&site, &calls, writes));
            }
            if inspect_jose {
                findings.extend(jose::inspect(&site, &calls, writes, sensitive));
            }
            if inspect_jwt_packages {
                findings.extend(jwt_packages::inspect(&site, &calls, writes, sensitive));
            }
            if inspect_jwt_packages || inspect_jose {
                findings.extend(jwt_payload::inspect(&site, &calls, writes));
            }
        }
        let Some(api) = calls.resolve(call, MODULES) else {
            continue;
        };
        match api {
            ("jsonwebtoken", "verify") => {
                let Some(options) =
                    argument(call, 2).and_then(|arg| calls.options_object(arg, call))
                else {
                    continue;
                };
                site.report_flags(
                    options,
                    "true",
                    &[
                        ("ignoreExpiration", &VERIFY_EXPIRATION, "CWE-613"),
                        ("ignoreNotBefore", &VERIFY_NOT_BEFORE, "CWE-287"),
                    ],
                    &mut findings,
                );
            }
            ("express-session" | "cookie-session", "default") => {
                let Some(cookie) = session_options(&calls, call, api.0, source) else {
                    continue;
                };
                site.report_flags(
                    cookie,
                    "false",
                    &[
                        ("secure", &COOKIE_SECURE, "CWE-614"),
                        ("httpOnly", &COOKIE_HTTP_ONLY, "CWE-1004"),
                    ],
                    &mut findings,
                );
            }
            ("node:crypto" | "crypto", "createCipheriv") => {
                if let Some(algorithm) = argument(call, 0).filter(|node| is_aes_ecb(*node, source))
                {
                    findings.push(site.finding(&ECB, algorithm, "CWE-327"));
                }
            }
            ("node:crypto" | "crypto", "createCipher" | "createDecipher") => {
                let mut finding = site.finding(&LEGACY_CIPHER, call, "CWE-329");
                finding.location.snippet = format!("Node crypto.{} call", api.1);
                finding.related_locations = None;
                findings.push(finding);
            }
            ("node:crypto" | "crypto", "createHmac") => {
                if let Some(key) = argument(call, 1) {
                    if let Some(literal) = constant_literal(&calls, key).filter(|node| {
                        node.kind() == "string"
                            || node.kind() == "template_string"
                                && children(*node)
                                    .all(|part| part.kind() != "template_substitution")
                    }) {
                        findings.push(site.hardcoded_hmac(key, literal));
                    }
                }
            }
            ("node:child_process" | "child_process", "spawn" | "spawnSync") => {
                if let Some((setting, value)) = argument(call, 2)
                    .or_else(|| argument(call, 1))
                    .and_then(|arg| calls.options_object(arg, call))
                    .and_then(|options| property(options, "shell", source))
                {
                    if let Some(value) = constant_literal(&calls, value).filter(|value| {
                        value.kind() == "true"
                            || string_literal(*value, source).is_some_and(|path| !path.is_empty())
                    }) {
                        let mut finding = site.finding(&SPAWN_SHELL, setting, "CWE-78");
                        if !setting.byte_range().contains(&value.start_byte()) {
                            finding
                                .related_locations
                                .get_or_insert_with(Vec::new)
                                .push(location(path, value, source));
                        }
                        findings.push(finding);
                    }
                }
            }
            _ => {}
        }
    }
    findings
}

fn unescaped_options<'t>(
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    argument: Node<'t>,
    source: &str,
    tolerated_member: Option<&str>,
) -> Option<Node<'t>> {
    if argument.kind() == "object" {
        return Some(argument);
    }
    let binding = calls.unique_binding(argument)?;
    let object = calls.stable_initializer(argument, writes)?;
    if object.kind() != "object" || writes.member_changed(binding, |_| true) {
        return None;
    }
    let scope = calls.binding_scope(argument)?;
    let name = text(argument, source);
    let escapes = descendants(scope).any(|reference| {
        if matches!(
            reference.kind(),
            "identifier" | "shorthand_property_identifier"
        ) && text(reference, source) == name
            && reference != argument
            && reference != binding
        {
            return !reference.parent().is_some_and(|parent| {
                parent.kind() == "member_expression"
                    && parent.child_by_field_name("object") == Some(reference)
                    && parent
                        .child_by_field_name("property")
                        .is_some_and(|property| Some(text(property, source)) == tolerated_member)
            });
        }
        false
    });
    (!escapes).then_some(object)
}

fn uses_symmetric_jwt_algorithms(value: Node<'_>, source: &str) -> bool {
    jwt_algorithms(value, source)
        .is_some_and(|algorithms| algorithms.iter().all(|name| is_hmac_algorithm(name)))
}

fn is_hmac_algorithm(name: &str) -> bool {
    matches!(name, "HS256" | "HS384" | "HS512")
}

fn jwt_algorithms<'s>(value: Node<'_>, source: &'s str) -> Option<Vec<&'s str>> {
    if value.kind() != "array" {
        return None;
    }
    let mut expect_item = true;
    let mut algorithms = Vec::new();
    let mut cursor = value.walk();
    for part in value.children(&mut cursor) {
        match part.kind() {
            "[" | "]" | "comment" => {}
            "," if !expect_item => expect_item = true,
            _ if expect_item => {
                expect_item = false;
                algorithms.push(string_literal(part, source)?);
            }
            _ => return None,
        }
    }
    (!algorithms.is_empty()).then_some(algorithms)
}

fn is_shared_key(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && !value.contains("-----BEGIN ")
        && !value.starts_with("ssh-")
        && !value.starts_with("ecdsa-sha2-")
        && !value.starts_with("sk-ssh-")
        && !value.starts_with("sk-ecdsa-")
}

fn session_options<'t>(
    calls: &NodeCalls<'t, '_>,
    call: Node<'t>,
    module: &str,
    source: &str,
) -> Option<Node<'t>> {
    let options = calls.options_object(argument(call, 0)?, call)?;
    match module {
        "express-session" => Some(property(options, "cookie", source)?.1),
        "cookie-session" => Some(options),
        _ => None,
    }
}

fn argument(call: Node<'_>, index: usize) -> Option<Node<'_>> {
    children(call.child_by_field_name("arguments")?)
        .filter(|node| node.kind() != "comment")
        .take_while(|node| node.kind() != "spread_element")
        .nth(index)
}

fn constant_literal<'t>(calls: &NodeCalls<'t, '_>, value: Node<'t>) -> Option<Node<'t>> {
    resolve_scalar(value, |binding| calls.const_initializer(binding))
}

fn resolve_scalar<'t>(
    mut value: Node<'t>,
    initializer: impl Fn(Node<'t>) -> Option<Node<'t>>,
) -> Option<Node<'t>> {
    for _ in 0..16 {
        value = match value.kind() {
            "parenthesized_expression" | "as_expression" | "satisfies_expression" => {
                children(value).find(|node| node.kind() != "comment")?
            }
            "identifier" | "shorthand_property_identifier" => initializer(value)?,
            _ => return Some(value),
        };
    }
    None
}

fn is_aes_ecb(node: Node<'_>, source: &str) -> bool {
    string_literal(node, source).is_some_and(|name| {
        ["aes-128-ecb", "aes-192-ecb", "aes-256-ecb"]
            .iter()
            .any(|cipher| name.eq_ignore_ascii_case(cipher))
    })
}

struct CallSite<'tree, 'source> {
    path: &'source str,
    source: &'source str,
    call: Node<'tree>,
}

impl<'t> CallSite<'t, '_> {
    fn express_secret(
        &self,
        calls: &NodeCalls<'t, '_>,
        writes: &BindingWrites<'_>,
        sensitive: &mut SensitiveExcerpts,
    ) -> Option<AgentFinding> {
        let (module, export) = calls.stable_api_method(self.call, SECRET_MODULES, writes)?;
        let options = unescaped_options(
            calls,
            writes,
            argument(self.call, 0)?,
            self.source,
            Some("secret"),
        )?;
        if children(options).any(|member| member.kind() == "method_definition") {
            return None;
        }
        let rule = match (module, export) {
            ("express-session", "default") => &SESSION_SECRET,
            ("express-jwt", "default" | "expressjwt") => {
                if literal_property(options, "getToken", self.source)?.is_some() {
                    return None;
                }
                match literal_property(options, "algorithms", self.source)? {
                    None if export == "default" => {}
                    Some(value) if uses_symmetric_jwt_algorithms(value, self.source) => {}
                    _ => return None,
                }
                &JWT_SECRET
            }
            _ => return None,
        };
        let secret = literal_property(options, "secret", self.source)??;
        let literal = resolve_scalar(secret, |binding| calls.stable_initializer(binding, writes))?;
        let value = string_literal(literal, self.source)?;
        if value.trim().is_empty() || module == "express-jwt" && !is_shared_key(value) {
            return None;
        }
        let origin = location(self.path, literal, self.source);
        sensitive.add(self.path, origin.range);
        let anchor = if module == "express-session" {
            property(options, "secret", self.source)?.0
        } else {
            self.call
        };
        let mut finding = self.finding(rule, anchor, "CWE-798");
        if let Some(related) = &mut finding.related_locations {
            related.push(origin);
            if module == "express-jwt" && !self.call.byte_range().contains(&options.start_byte()) {
                related.push(location(self.path, options, self.source));
            }
        }
        Some(finding)
    }

    fn hardcoded_hmac(&self, key: Node<'_>, literal: Node<'_>) -> AgentFinding {
        let mut finding = self.finding(&HARDCODED_HMAC, key, "CWE-798");
        finding.location.snippet = "[HMAC key redacted]".into();
        if let Some(related) = &mut finding.related_locations {
            for call in related.iter_mut() {
                call.snippet = "Node crypto.createHmac call".into();
            }
            if literal != key {
                let mut origin = location(self.path, literal, self.source);
                origin.snippet = "[HMAC key redacted]".into();
                related.push(origin);
            }
        }
        finding
    }

    fn hardcoded_jwt_key(
        &self,
        rule: &Rule,
        literal: Node<'_>,
        options: Option<Node<'_>>,
        sensitive: &mut SensitiveExcerpts,
    ) -> AgentFinding {
        let origin = location(self.path, literal, self.source);
        sensitive.add(self.path, origin.range);
        let mut finding = self.finding(rule, self.call, "CWE-798");
        if let Some(related) = &mut finding.related_locations {
            related.push(origin);
        }
        if let Some(options) =
            options.filter(|node| !self.call.byte_range().contains(&node.start_byte()))
        {
            self.related_setting(&mut finding, options, "JWT signing or verification options");
        }
        finding
    }

    fn related_setting(&self, finding: &mut AgentFinding, node: Node<'_>, description: &str) {
        let mut related = location(self.path, node, self.source);
        related.snippet = description.into();
        finding
            .related_locations
            .get_or_insert_with(Vec::new)
            .push(related);
    }

    fn report_flags(
        &self,
        object: Node<'_>,
        expected: &str,
        flags: &[(&str, &Rule, &str)],
        findings: &mut Vec<AgentFinding>,
    ) {
        findings.extend(flags.iter().filter_map(|(name, rule, cwe)| {
            let (setting, value) = property(object, name, self.source)?;
            (value.kind() == expected).then(|| self.finding(rule, setting, cwe))
        }));
    }

    fn finding(&self, rule: &Rule, setting: Node<'_>, cwe: &str) -> AgentFinding {
        let mut finding = rule.finding(
            location(self.path, setting, self.source),
            vec![location(self.path, self.call, self.source)],
        );
        finding
            .meta
            .get_or_insert_with(Default::default)
            .insert("cwe".into(), serde_json::json!([cwe]));
        finding
    }
}
