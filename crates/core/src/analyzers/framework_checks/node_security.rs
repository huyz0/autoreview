use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::node_calls::{property, string_literal, NodeCalls};
use super::{children, descendants, location, Rule};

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
    &ECB,
    &LEGACY_CIPHER,
    &HARDCODED_HMAC,
    &SPAWN_SHELL,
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

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !MODULES.iter().any(|module| source.contains(module)) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let mut findings = Vec::new();
    for call in descendants(root).filter(|node| node.kind() == "call_expression") {
        let Some(api) = calls.resolve(call, MODULES) else {
            continue;
        };
        let site = CallSite { path, source, call };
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

fn constant_literal<'t>(calls: &NodeCalls<'t, '_>, mut value: Node<'t>) -> Option<Node<'t>> {
    for _ in 0..16 {
        value = match value.kind() {
            "parenthesized_expression" | "as_expression" | "satisfies_expression" => {
                children(value).find(|node| node.kind() != "comment")?
            }
            "identifier" => calls.const_initializer(value)?,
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

impl CallSite<'_, '_> {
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
