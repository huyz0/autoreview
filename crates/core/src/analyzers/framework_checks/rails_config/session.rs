use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    binds_config, children, config_owner, configure_body, defines_constant, descendants, location,
    member, text, Rule,
};
use crate::analyzers::framework_checks::ruby_openssl::literal_string;
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

const HTTP_ONLY: Rule = Rule {
    id: "rails-cookie-store-httponly-disabled",
    category: "security",
    subcategories: &["authentication.session"],
    title: "Rails CookieStore explicitly disables HttpOnly",
    message: "Keep HttpOnly enabled so browser scripts cannot read the session cookie.",
    reference: "https://api.rubyonrails.org/classes/ActionDispatch/Session/CookieStore.html",
};

const SECURE: Rule = Rule {
    id: "rails-cookie-store-secure-disabled",
    title: "Rails CookieStore explicitly disables its Secure option",
    message: "Keep Secure enabled for HTTPS sessions and confirm the flag in the deployed Set-Cookie header.",
    ..HTTP_ONLY
};

const SECRET_KEY: Rule = Rule {
    id: "rails-secret-key-base-literal",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "Rails assigns a literal secret_key_base",
    message: "Read secret_key_base from Rails credentials or managed runtime secrets. Rotate the committed value and plan for affected sessions.",
    reference: "https://api.rubyonrails.org/classes/Rails/Application/Configuration.html",
    ..HTTP_ONLY
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 3] =
    [&HTTP_ONLY, &SECURE, &SECRET_KEY];

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    let mut path_parts = path.rsplit('/');
    let (Some(file), Some(directory), Some("config")) =
        (path_parts.next(), path_parts.next(), path_parts.next())
    else {
        return Vec::new();
    };
    let production = (directory, file) == ("environments", "production.rb");
    if (!production && (directory != "initializers" || !file.ends_with(".rb")))
        || (!source.contains("session_store") && !source.contains("secret_key_base"))
        || defines_constant(root, source, "Rails")
    {
        return Vec::new();
    }
    let mut review = Review {
        path,
        source,
        sensitive,
        findings: Vec::new(),
        cookie: None,
    };
    let can_configure = production && !binds_config(root, source);
    for statement in children(root) {
        review.statement(statement, None);
        let Some((configure, body)) = can_configure
            .then(|| configure_body(statement, source))
            .flatten()
            .filter(|(_, body)| !binds_config(*body, source))
        else {
            continue;
        };
        for statement in children(body) {
            review.statement(statement, Some(configure));
        }
    }
    review.finish()
}

struct Review<'a, 'tree> {
    path: &'a str,
    source: &'a str,
    sensitive: &'a mut SensitiveExcerpts,
    findings: Vec<AgentFinding>,
    cookie: Option<(Node<'tree>, Option<Node<'tree>>)>,
}

impl<'tree> Review<'_, 'tree> {
    fn statement(&mut self, statement: Node<'tree>, configure: Option<Node<'tree>>) {
        if let Some(secret) = secret_key(statement, self.source, configure.is_some()) {
            let mut anchor = location(self.path, statement, self.source);
            let mut related = location(self.path, secret, self.source);
            // Both the credential rule and neighboring rules can use full-line excerpts.
            self.sensitive.add(self.path, anchor.range.clone());
            self.sensitive.add(self.path, related.range.clone());
            anchor.snippet = "secret_key_base is assigned a literal".into();
            related.snippet = "Literal value omitted".into();
            self.findings
                .push(SECRET_KEY.finding(anchor, vec![related]));
        }
        if session_setter(statement, self.source, configure.is_some()).is_some() {
            // Each direct Rails setter replaces the complete backend and options.
            self.cookie = Some((statement, configure));
        } else if descendants(statement)
            .any(|node| session_setter(node, self.source, configure.is_some()).is_some())
        {
            self.cookie = None;
        }
    }

    fn finish(mut self) -> Vec<AgentFinding> {
        let Some((statement, configure)) = self.cookie else {
            return self.findings;
        };
        let Some((store, options)) = cookie_options(statement, self.source, configure.is_some())
        else {
            return self.findings;
        };
        for (name, rule) in [("httponly", &HTTP_ONLY), ("secure", &SECURE)] {
            if let Some((pair, value)) = options.get(name) {
                if value.kind() == "false" {
                    let mut related = vec![location(self.path, store, self.source)];
                    related.extend(configure.map(|node| location(self.path, node, self.source)));
                    self.findings
                        .push(rule.finding(location(self.path, *pair, self.source), related));
                }
            }
        }
        self.findings
    }
}

fn secret_key<'tree>(
    statement: Node<'tree>,
    source: &str,
    in_configure: bool,
) -> Option<Node<'tree>> {
    if statement.kind() != "assignment" {
        return None;
    }
    let (owner, member) = member(statement.child_by_field_name("left")?, source)?;
    let value = statement.child_by_field_name("right")?;
    (member == "secret_key_base"
        && config_owner(owner, source, in_configure)
        && literal_string(value, source).is_some_and(|text| !text.trim().is_empty()))
    .then_some(value)
}

fn session_setter<'tree>(
    statement: Node<'tree>,
    source: &str,
    in_configure: bool,
) -> Option<Node<'tree>> {
    if statement.kind() != "call"
        || statement.child_by_field_name("operator")?.kind() != "."
        || text(statement.child_by_field_name("method")?, source) != "session_store"
        || statement.child_by_field_name("block").is_some()
        || !config_owner(
            statement.child_by_field_name("receiver")?,
            source,
            in_configure,
        )
    {
        return None;
    }
    let arguments = statement.child_by_field_name("arguments")?;
    let first = children(arguments).find(|node| !node.is_extra())?;
    (first.kind() != "nil").then_some(arguments)
}

type Options<'tree, 'source> = BTreeMap<&'source str, (Node<'tree>, Node<'tree>)>;

fn cookie_options<'tree, 'source>(
    statement: Node<'tree>,
    source: &'source str,
    in_configure: bool,
) -> Option<(Node<'tree>, Options<'tree, 'source>)> {
    let arguments = session_setter(statement, source, in_configure)?;
    let mut args = children(arguments).filter(|node| !node.is_extra());
    let store = args.next()?;
    if store.kind() != "simple_symbol" || text(store, source) != ":cookie_store" {
        return None;
    }
    let mut options = BTreeMap::new();
    for pair in args {
        if pair.kind() != "pair" {
            return None;
        }
        let key = pair.child_by_field_name("key")?;
        let name = match key.kind() {
            "hash_key_symbol" => text(key, source),
            "simple_symbol" => text(key, source).strip_prefix(':')?,
            _ => return None,
        };
        let value = pair.child_by_field_name("value")?;
        if options.insert(name, (pair, value)).is_some() {
            return None;
        }
    }
    Some((store, options))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn checks_explicit_cookie_store_options_and_redacts_literal_secrets() {
        let source = r#"Rails.application.config.session_store :cookie_store, httponly: false, secure: false
Rails.application.config.session_store :cache_store, httponly: false
Rails.application.config.session_store :cookie_store, httponly: false, **overrides
Rails.application.config.secret_key_base = ENV.fetch("SECRET_KEY_BASE")
Rails.application.configure do
  config.secret_key_base = "fixture-canary-rails-secret"
  config.session_store :cookie_store, httponly: true, secure: false
end
"#;
        let mut parser = parser_for(Language::Ruby).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let path = "config/environments/production.rb";
        let mut sensitive = SensitiveExcerpts::default();
        let mut hits = inspect(path, source, tree.root_node(), &mut sensitive);
        let results: Vec<_> = hits
            .iter()
            .map(|hit| {
                (
                    hit.location.range.start_line,
                    hit.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(results, [(6, SECRET_KEY.id), (7, SECURE.id)]);
        sensitive.redact(&mut hits);
        assert!(hits
            .iter()
            .all(|hit| !hit.location.snippet.contains("fixture-canary")));

        let shadowed = format!("config = alternate_config\n{source}");
        let tree = parser.parse(&shadowed, None).unwrap();
        assert!(!tree.root_node().has_error());
        assert_eq!(
            inspect(
                path,
                &shadowed,
                tree.root_node(),
                &mut SensitiveExcerpts::default()
            )
            .len(),
            0
        );
    }
}
