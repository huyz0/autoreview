use std::path::Path;

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, constant, defines_constant, descendants, keyword_arguments, location, text, Rule,
};
use crate::analyzers::{
    artifact_policy::read_snapshot_file, framework_checks::ruby_openssl::literal_string,
    sensitive_excerpts::SensitiveExcerpts,
};

const MACRO: &str = "http_basic_authenticate_with";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "rails-http-basic-literal-password",
    category: "security",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "Rails HTTP Basic authentication uses a password embedded in source",
    message: "Read the password from Rails credentials or protected runtime input, and rotate the committed value.",
    reference: "https://api.rubyonrails.org/classes/ActionController/HttpAuthentication/Basic/ControllerMethods/ClassMethods.html",
};

pub(in crate::analyzers::framework_checks) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    if !source.contains(MACRO) || !source.contains("password") || macro_shadowed(root, source) {
        return Vec::new();
    }
    let file = Path::new(path);
    let Some(controllers) = controller_directory(file) else {
        return Vec::new();
    };
    let mut inherited = None;
    let mut findings = Vec::new();
    for class in children(root).filter(|node| node.kind() == "class") {
        let Some(parent) = superclass(class) else {
            continue;
        };
        let framework = if framework_base(parent, source) {
            !framework_base_shadowed(root, source)
        } else if constant(parent, source, "ApplicationController")
            && !defines_constant(root, source, "ApplicationController")
        {
            *inherited.get_or_insert_with(|| framework_parent(workspace, controllers))
        } else {
            false
        };
        if !framework {
            continue;
        }
        let Some(body) = class.child_by_field_name("body") else {
            continue;
        };
        for statement in children(body) {
            let Some(credential) = credential(statement, body, source) else {
                continue;
            };
            let mut anchor = location(path, statement, source);
            let mut related = location(path, credential, source);
            sensitive.add(path, anchor.range.clone());
            sensitive.add(path, related.range.clone());
            anchor.snippet = "HTTP Basic password supplied from source".into();
            related.snippet = "Literal password omitted".into();
            findings.push(RULE.finding(anchor, vec![related]));
        }
    }
    findings
}

fn controller_directory(file: &Path) -> Option<&Path> {
    if !file.file_name()?.to_str()?.ends_with("_controller.rb") {
        return None;
    }
    file.ancestors()
        .skip(1)
        .find(|parent| parent.ends_with("app/controllers"))
}

fn superclass(class: Node<'_>) -> Option<Node<'_>> {
    let clause = class.child_by_field_name("superclass")?;
    let mut children = children(clause).filter(|child| !child.is_extra());
    let parent = children.next()?;
    children.next().is_none().then_some(parent)
}

fn framework_base(parent: Node<'_>, source: &str) -> bool {
    if parent.kind() != "scope_resolution" {
        return false;
    }
    parent
        .child_by_field_name("scope")
        .is_some_and(|scope| constant(scope, source, "ActionController"))
        && parent
            .child_by_field_name("name")
            .is_some_and(|name| constant(name, source, "Base"))
}

fn framework_base_shadowed(root: Node<'_>, source: &str) -> bool {
    defines_constant(root, source, "ActionController")
        || descendants(root).any(|node| {
            matches!(node.kind(), "assignment" | "operator_assignment")
                && node
                    .child_by_field_name("left")
                    .is_some_and(|left| framework_base(left, source))
        })
}

fn framework_parent(workspace: &Path, controllers: &Path) -> bool {
    let Some(source) = workspace
        .canonicalize()
        .ok()
        .and_then(|root| read_snapshot_file(&root, &controllers.join("application_controller.rb")))
    else {
        return false;
    };
    let Some(tree) = parser_for(Language::Ruby).and_then(|mut parser| parser.parse(&source, None))
    else {
        return false;
    };
    let root = tree.root_node();
    if root.has_error() || macro_shadowed(root, &source) || framework_base_shadowed(root, &source) {
        return false;
    }
    let mut classes = children(root).filter(|node| {
        node.kind() == "class"
            && node
                .child_by_field_name("name")
                .is_some_and(|name| constant(name, &source, "ApplicationController"))
    });
    let Some(class) = classes.next() else {
        return false;
    };
    classes.next().is_none()
        && superclass(class).is_some_and(|parent| framework_base(parent, &source))
}

fn macro_shadowed(root: Node<'_>, source: &str) -> bool {
    descendants(root).any(|node| match node.kind() {
        "method" | "singleton_method" => node
            .child_by_field_name("name")
            .is_some_and(|method| text(method, source) == MACRO),
        "alias" | "undef" => children(node)
            .filter(|name| !name.is_extra())
            .any(|name| touches_name(name, source, MACRO, true)),
        _ => modifies_name(
            node,
            source,
            MACRO,
            &[
                "alias_method",
                "define_method",
                "define_singleton_method",
                "remove_method",
                "undef_method",
            ],
        ),
    })
}

fn modifies_name(node: Node<'_>, source: &str, name: &str, methods: &[&str]) -> bool {
    if node.kind() != "call"
        || !node
            .child_by_field_name("method")
            .is_some_and(|method| methods.contains(&text(method, source)))
    {
        return false;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return true;
    };
    let mut operands = children(arguments).filter(|arg| !arg.is_extra());
    let matches = |arg| touches_name(arg, source, name, false);
    if operands.next().is_none_or(matches) {
        return true;
    }
    // Ruby permits removing or undefining several methods in one call.
    node.child_by_field_name("method")
        .is_some_and(|method| matches!(text(method, source), "remove_method" | "undef_method"))
        && operands.any(matches)
}

fn touches_name(node: Node<'_>, source: &str, name: &str, bare_name: bool) -> bool {
    match node.kind() {
        "simple_symbol" => text(node, source).strip_prefix(':') == Some(name),
        "identifier" | "constant" if bare_name => text(node, source) == name,
        "string" => literal_string(node, source).is_none_or(|value| value == name),
        _ => true,
    }
}

fn credential<'tree>(
    statement: Node<'tree>,
    body: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if statement.kind() != "call"
        || statement.child_by_field_name("receiver").is_some()
        || statement.child_by_field_name("block").is_some()
        || text(statement.child_by_field_name("method")?, source) != MACRO
    {
        return None;
    }
    let arguments = statement.child_by_field_name("arguments")?;
    let options = keyword_arguments(children(arguments).filter(|node| !node.is_extra()), source)?;
    options.get("name")?;
    let &(_, credential) = options.get("password")?;
    let value = if credential.kind() == "constant" {
        constant_value(credential, statement, body, source)?
    } else {
        credential
    };
    literal_string(value, source)
        .filter(|value| !value.trim().is_empty())
        .map(|_| value)
}

fn constant_value<'tree>(
    reference: Node<'tree>,
    statement: Node<'tree>,
    body: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    let name = text(reference, source);
    let refers_to = |node: Node<'_>| constant(node, source, name);
    if descendants(statement).any(|node| node != reference && refers_to(node)) {
        return None;
    }
    let mut declaration = None;
    for earlier in children(body).take_while(|node| *node != statement) {
        if descendants(earlier).any(|node| {
            modifies_name(
                node,
                source,
                name,
                &["const_set", "remove_const", "autoload"],
            )
        }) {
            return None;
        }
        if earlier.kind() == "assignment"
            && earlier.child_by_field_name("left").is_some_and(refers_to)
            && declaration.is_none()
        {
            declaration = earlier.child_by_field_name("right");
        } else if descendants(earlier).any(refers_to) {
            return None;
        }
    }
    declaration
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_rails_controller_and_a_proven_literal_password() {
        let root = tempfile::tempdir().unwrap();
        let sibling = root
            .path()
            .join("app/controllers/application_controller.rb");
        std::fs::create_dir_all(sibling.parent().unwrap()).unwrap();
        std::fs::write(
            &sibling,
            "class ApplicationController < ActionController::Base\nend\n",
        )
        .unwrap();
        let source = r#"class AccountsController < ApplicationController
  PASSWORD = "fixture-canary-basic-constant"
  http_basic_authenticate_with name: "fixture-account", password: PASSWORD
  http_basic_authenticate_with name: "fixture-account", password: ENV.fetch("BASIC_PASSWORD")
end
class DirectController < ActionController::Base
  http_basic_authenticate_with name: "fixture-account", password: "fixture-canary-basic-direct"
end
"#;
        let mut parser = parser_for(Language::Ruby).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut sensitive = SensitiveExcerpts::default();
        let mut hits = inspect(
            root.path(),
            "app/controllers/accounts_controller.rb",
            source,
            tree.root_node(),
            &mut sensitive,
        );
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].location.range.start_line, 3);
        assert_eq!(
            hits[0].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            2
        );
        sensitive.redact(&mut hits);
        assert!(hits
            .iter()
            .all(|hit| !hit.location.snippet.contains("fixture-canary")));
        assert!(inspect(
            root.path(),
            "test/accounts_controller.rb",
            source,
            tree.root_node(),
            &mut SensitiveExcerpts::default()
        )
        .is_empty());

        for blocker in [
            "class << self; alias http_basic_authenticate_with replacement; end",
            "singleton_class.alias_method(:http_basic_authenticate_with, :replacement)",
            "define_singleton_method(:http_basic_authenticate_with) {}",
            "remove_const(:PASSWORD); const_set(:PASSWORD, ENV.fetch('BASIC_PASSWORD'))",
        ] {
            let source = format!(
                "class AccountsController < ActionController::Base\n\
                 PASSWORD = 'fixture-canary-basic-constant'\n\
                 {blocker}\n\
                 http_basic_authenticate_with name: 'fixture-account', password: PASSWORD\n\
                 end"
            );
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{blocker}");
            assert!(
                inspect(
                    root.path(),
                    "app/controllers/accounts_controller.rb",
                    &source,
                    tree.root_node(),
                    &mut SensitiveExcerpts::default(),
                )
                .is_empty(),
                "{blocker}"
            );
        }
    }
}
