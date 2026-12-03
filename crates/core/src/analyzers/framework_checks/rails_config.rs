use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, descendants, location, text, Rule};

mod controller;
mod http_basic;
mod legacy_secrets;
mod logging;
mod model_format;
mod session;
pub(super) use http_basic::{inspect as inspect_http_basic, RULE as HTTP_BASIC_RULE};
pub(super) use legacy_secrets::{run as inspect_legacy_secrets, RULE as LEGACY_SECRETS_RULE};
pub(super) use logging::{inspect as inspect_logging, RULE as LOGGING_RULE};
pub(super) use model_format::inspect as inspect_model_format;
pub(super) use model_format::RULE as MODEL_FORMAT_RULE;
pub(super) use session::{inspect as inspect_session, RULES as SESSION_RULES};

const FORCE_SSL: Rule = Rule {
    id: "rails-force-ssl-disabled",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Rails production configuration disables force_ssl",
    message: "This configuration explicitly disables Rails HTTPS enforcement. Enable force_ssl when Rails is responsible for HTTPS redirects and secure cookies.",
    reference: "https://guides.rubyonrails.org/configuring.html#config-force-ssl",
};

const JSON_ESCAPING: Rule = Rule {
    id: "rails-json-html-escaping-disabled",
    subcategories: &["output.html"],
    title: "Rails JSON HTML entity escaping is disabled",
    message: "Keep HTML entity escaping enabled when serialized JSON may be embedded in HTML or script elements.",
    reference: "https://guides.rubyonrails.org/configuring.html#config-active-support-escape-html-entities-in-json",
    ..FORCE_SSL
};

const COOKIE_SERIALIZER: Rule = Rule {
    id: "rails-cookie-marshal-serialization",
    subcategories: &["injection.deserialization"],
    title: "Rails cookie serializer accepts Marshal",
    message: "This cookie serializer accepts Ruby Marshal data. After migrating existing cookies, use a serializer that does not accept Marshal.",
    reference: "https://guides.rubyonrails.org/configuring.html#config-action-dispatch-cookies-serializer",
    ..FORCE_SSL
};

const DETAILED_EXCEPTIONS: Rule = Rule {
    id: "rails-detailed-exceptions-enabled",
    subcategories: &["data-protection.disclosure"],
    title: "Rails production configuration enables detailed error responses",
    message: "Set consider_all_requests_local to false so production error responses do not expose debugging details.",
    reference: "https://guides.rubyonrails.org/configuring.html#config-consider-all-requests-local",
    ..FORCE_SSL
};

pub(super) const RULES: [&Rule; 4] = [
    &FORCE_SSL,
    &JSON_ESCAPING,
    &COOKIE_SERIALIZER,
    &DETAILED_EXCEPTIONS,
];

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let mut parts = path.rsplit('/');
    let (Some(file), Some(directory), Some("config")) = (parts.next(), parts.next(), parts.next())
    else {
        return Vec::new();
    };
    let production = (directory, file) == ("environments", "production.rb");
    if !production && (directory != "initializers" || !file.ends_with(".rb")) {
        return Vec::new();
    }

    let rails = !defines_constant(root, source, "Rails");
    let active_support = !defines_constant(root, source, "ActiveSupport");
    let can_configure = production && rails && !binds_config(root, source);
    let mut findings = Vec::new();
    for statement in children(root) {
        if let Some(rule) = setting(statement, source, false, rails, active_support) {
            findings.push(rule.finding(location(path, statement, source), Vec::new()));
        }
        let Some((scope, body)) = can_configure
            .then(|| configure_body(statement, source))
            .flatten()
        else {
            continue;
        };
        if binds_config(body, source) {
            continue;
        }
        for assignment in children(body) {
            if let Some(rule) = setting(assignment, source, true, rails, false) {
                findings.push(rule.finding(
                    location(path, assignment, source),
                    vec![location(path, scope, source)],
                ));
            }
        }
    }
    findings
}

fn setting(
    statement: Node<'_>,
    source: &str,
    in_configure: bool,
    rails: bool,
    active_support: bool,
) -> Option<&'static Rule> {
    if statement.kind() != "assignment" || statement.has_error() {
        return None;
    }
    let left = statement.child_by_field_name("left")?;
    let value = statement.child_by_field_name("right")?;
    let (mut owner, property) = member(left, source)?;
    let namespace = match property {
        "cookies_serializer" => Some("action_dispatch"),
        "escape_html_entities_in_json"
            if active_support && constant(owner, source, "ActiveSupport") =>
        {
            return (value.kind() == "false").then_some(&JSON_ESCAPING);
        }
        "escape_html_entities_in_json" => Some("active_support"),
        "force_ssl" | "consider_all_requests_local" => None,
        _ => return None,
    };
    if let Some(namespace) = namespace {
        let (parent, name) = member(owner, source)?;
        if name != namespace {
            return None;
        }
        owner = parent;
    }
    if !rails || !config_owner(owner, source, in_configure) {
        return None;
    }
    match (property, value.kind()) {
        ("force_ssl", "false") => Some(&FORCE_SSL),
        ("escape_html_entities_in_json", "false") => Some(&JSON_ESCAPING),
        ("consider_all_requests_local", "true") => Some(&DETAILED_EXCEPTIONS),
        ("cookies_serializer", "simple_symbol")
            if matches!(
                text(value, source),
                ":marshal" | ":hybrid" | ":json_allow_marshal" | ":message_pack_allow_marshal"
            ) =>
        {
            Some(&COOKIE_SERIALIZER)
        }
        _ => None,
    }
}

fn config_owner(owner: Node<'_>, source: &str, in_configure: bool) -> bool {
    if in_configure {
        owner.kind() == "identifier" && text(owner, source) == "config"
    } else {
        member(owner, source)
            .is_some_and(|(app, name)| name == "config" && rails_application(app, source))
    }
}

type KeywordArguments<'tree, 'source> = BTreeMap<&'source str, (Node<'tree>, Node<'tree>)>;

fn keyword_arguments<'tree, 'source>(
    nodes: impl Iterator<Item = Node<'tree>>,
    source: &'source str,
) -> Option<KeywordArguments<'tree, 'source>> {
    let mut options = BTreeMap::new();
    for pair in nodes {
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
    Some(options)
}

fn member<'t, 's>(node: Node<'t>, source: &'s str) -> Option<(Node<'t>, &'s str)> {
    let (receiver, method) = call_member(node, source)?;
    node.child_by_field_name("block")
        .is_none()
        .then_some((receiver, method))
}

fn call_member<'t, 's>(node: Node<'t>, source: &'s str) -> Option<(Node<'t>, &'s str)> {
    if node.kind() != "call"
        || node.child_by_field_name("arguments").is_some()
        || node.child_by_field_name("operator")?.kind() != "."
    {
        return None;
    }
    Some((
        node.child_by_field_name("receiver")?,
        text(node.child_by_field_name("method")?, source),
    ))
}

fn rails_application(node: Node<'_>, source: &str) -> bool {
    member(node, source)
        .is_some_and(|(owner, name)| name == "application" && constant(owner, source, "Rails"))
}

fn configure_body<'t>(statement: Node<'t>, source: &str) -> Option<(Node<'t>, Node<'t>)> {
    let (owner, name) = call_member(statement, source)?;
    if name != "configure" || !rails_application(owner, source) {
        return None;
    }
    let block = statement.child_by_field_name("block")?;
    if block.child_by_field_name("parameters").is_some() {
        return None;
    }
    Some((
        statement.child_by_field_name("method")?,
        block.child_by_field_name("body")?,
    ))
}

fn constant(node: Node<'_>, source: &str, name: &str) -> bool {
    match node.kind() {
        "constant" => text(node, source) == name,
        "scope_resolution" if node.child_by_field_name("scope").is_none() => node
            .child_by_field_name("name")
            .is_some_and(|node| node.kind() == "constant" && text(node, source) == name),
        _ => false,
    }
}

pub(super) fn defines_constant(root: Node<'_>, source: &str, name: &str) -> bool {
    descendants(root).any(|node| {
        let target = match node.kind() {
            "class" | "module" => node.child_by_field_name("name"),
            "assignment" | "operator_assignment" => node.child_by_field_name("left"),
            _ => None,
        };
        target.is_some_and(|node| constant(node, source, name))
    })
}

fn binds_config(root: Node<'_>, source: &str) -> bool {
    descendants(root).any(|node| {
        let target = match node.kind() {
            "assignment" | "operator_assignment" => node.child_by_field_name("left"),
            "method" | "singleton_method" => node.child_by_field_name("name"),
            "for" => node.child_by_field_name("pattern"),
            _ => None,
        };
        let identifier =
            |node: Node<'_>| node.kind() == "identifier" && text(node, source) == "config";
        target.is_some_and(|node| {
            identifier(node)
                || node.kind() == "left_assignment_list" && descendants(node).any(identifier)
        }) && std::iter::successors(node.parent(), Node::parent)
            .take_while(|ancestor| *ancestor != root)
            .all(|ancestor| {
                !matches!(
                    ancestor.kind(),
                    "block" | "do_block" | "class" | "module" | "method" | "singleton_method"
                )
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    fn matches(path: &str, source: &str) -> Vec<(String, u32)> {
        let tree = parser_for(Language::Ruby)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        inspect(path, source, tree.root_node())
            .into_iter()
            .map(|finding| {
                (
                    finding.source.rule_id.unwrap(),
                    finding.location.range.start_line,
                )
            })
            .collect()
    }

    #[test]
    fn ruby_rails_settings_require_literal_declarations_in_known_config_contexts() {
        let source = r#"Rails.application.configure do
  config.force_ssl = false
  config.active_support.escape_html_entities_in_json = false
  config.action_dispatch.cookies_serializer = :hybrid
  config.consider_all_requests_local = true
  config.force_ssl = true
  config.action_dispatch.cookies_serializer = :json
  if local_development?
    config.consider_all_requests_local = true
  end
end
Rails.application.configure do
  config = other_config
  config.force_ssl = false
end
def sample
  ActiveSupport.escape_html_entities_in_json = false
end
"#;
        assert_eq!(
            matches("service/config/environments/production.rb", source),
            RULES
                .iter()
                .enumerate()
                .map(|(index, rule)| (rule.id.to_owned(), index as u32 + 2))
                .collect::<Vec<_>>()
        );
        assert!(matches("config/environments/development.rb", source).is_empty());
        assert!(matches("lib/production.rb", source).is_empty());

        let initializer = r#"ActiveSupport.escape_html_entities_in_json = false
Rails.application.config.action_dispatch.cookies_serializer = :json_allow_marshal
Rails.application.config.action_dispatch.cookies_serializer = :message_pack_allow_marshal
Other.application.config.action_dispatch.cookies_serializer = :marshal
"#;
        assert_eq!(
            matches("config/initializers/settings.rb", initializer),
            [
                (JSON_ESCAPING.id.to_owned(), 1),
                (COOKIE_SERIALIZER.id.to_owned(), 2),
                (COOKIE_SERIALIZER.id.to_owned(), 3),
            ]
        );
        assert!(matches(
            "config/initializers/fake.rb",
            "Rails = Fake\nRails.application.config.force_ssl = false"
        )
        .is_empty());
        assert!(matches(
            "config/environments/production.rb",
            "config = Fake\nRails.application.configure do\n  config.force_ssl = false\nend"
        )
        .is_empty());
    }
}
