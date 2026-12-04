use std::path::Path;

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, constant, controller::superclass, keyword_arguments, location, text, Rule};
use crate::analyzers::{
    artifact_policy::read_snapshot_file,
    framework_checks::ruby_syntax::{constant_path, modifies_namespace},
};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "rails-format-validation-incomplete-anchors",
    category: "security",
    subcategories: &["input.validation"],
    title: "Rails format validator does not anchor the whole value",
    message: "Use \\A and \\z for whole-value validation, or declare multiline validation when line matching is intentional.",
    reference: "https://guides.rubyonrails.org/active_record_validations.html#format",
};

pub(in crate::analyzers::framework_checks) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("validates") || modifies_namespace(root, source, "ActiveRecord") {
        return Vec::new();
    }
    let file = Path::new(path);
    let Some(models) = file
        .parent()
        .into_iter()
        .flat_map(Path::ancestors)
        .find(|path| path.ends_with("app/models"))
    else {
        return Vec::new();
    };
    let mut inherited = None;
    let mut findings = Vec::new();
    for class in children(root).filter(|node| node.kind() == "class") {
        let Some(parent) = superclass(class) else {
            continue;
        };
        if !active_record(parent, source)
            && !(constant(parent, source, "ApplicationRecord")
                && !super::defines_constant(root, source, "ApplicationRecord")
                && *inherited.get_or_insert_with(|| active_record_parent(workspace, models)))
        {
            continue;
        }
        let Some(body) = class.child_by_field_name("body") else {
            continue;
        };
        for call in children(body) {
            if unanchored_validation(call, source) {
                findings.push(RULE.finding(location(path, call, source), Vec::new()));
            }
        }
    }
    findings
}

fn active_record(node: Node<'_>, source: &str) -> bool {
    constant_path(node, &["ActiveRecord", "Base"], source)
}

fn active_record_parent(workspace: &Path, models: &Path) -> bool {
    let Some(source) = workspace
        .canonicalize()
        .ok()
        .and_then(|root| read_snapshot_file(&root, &models.join("application_record.rb")))
    else {
        return false;
    };
    let Some(tree) = parser_for(Language::Ruby).and_then(|mut parser| parser.parse(&source, None))
    else {
        return false;
    };
    let root = tree.root_node();
    if root.has_error() || modifies_namespace(root, &source, "ActiveRecord") {
        return false;
    }
    let mut matches = children(root).filter(|node| {
        node.kind() == "class"
            && node
                .child_by_field_name("name")
                .is_some_and(|name| constant(name, &source, "ApplicationRecord"))
    });
    let Some(class) = matches.next() else {
        return false;
    };
    matches.next().is_none()
        && superclass(class).is_some_and(|parent| active_record(parent, &source))
}

fn unanchored_validation(call: Node<'_>, source: &str) -> bool {
    let regex = || {
        if call.kind() != "call"
            || call.has_error()
            || call.child_by_field_name("receiver").is_some()
            || call.child_by_field_name("block").is_some()
        {
            return None;
        }
        let method = text(call.child_by_field_name("method")?, source);
        if !matches!(method, "validates" | "validates_format_of") {
            return None;
        }
        let mut args = children(call.child_by_field_name("arguments")?)
            .filter(|node| !node.is_extra())
            .peekable();
        if args.next()?.kind() != "simple_symbol" {
            return None;
        }
        while args
            .peek()
            .is_some_and(|part| part.kind() == "simple_symbol")
        {
            args.next();
        }
        let outer = keyword_arguments(args, source)?;
        let (regex, literal_multiline) = if method == "validates" {
            let (_, format) = *outer.get("format")?;
            if format.kind() == "hash" {
                let options =
                    keyword_arguments(children(format).filter(|node| !node.is_extra()), source)?;
                (
                    options.get("with")?.1,
                    options.get("multiline").map(|(_, value)| *value),
                )
            } else {
                (format, None)
            }
        } else {
            (
                outer.get("with")?.1,
                outer.get("multiline").map(|(_, value)| *value),
            )
        };
        if regex.kind() != "regex"
            || children(regex).any(|node| node.kind() == "interpolation")
            || literal_multiline.is_some_and(|node| !matches!(node.kind(), "false" | "nil"))
        {
            return None;
        }
        text(regex, source)
            .strip_prefix('/')?
            .rsplit_once('/')
            .map(|(pattern, _)| pattern)
    };
    regex().is_some_and(|pattern| {
        let end = pattern
            .strip_suffix("\\z")
            .or_else(|| pattern.strip_suffix("\\Z"));
        let anchored_end = end.is_some_and(|prefix| {
            prefix
                .bytes()
                .rev()
                .take_while(|byte| *byte == b'\\')
                .count()
                % 2
                == 0
        });
        !pattern.starts_with("\\A") || !anchored_end
    })
}
