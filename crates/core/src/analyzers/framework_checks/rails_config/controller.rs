use std::path::Path;

use tree_sitter::Node;

use super::{children, constant, defines_constant, descendants};

pub(super) fn controller_directory(file: &Path) -> Option<&Path> {
    if !file.file_name()?.to_str()?.ends_with("_controller.rb") {
        return None;
    }
    file.ancestors()
        .skip(1)
        .find(|parent| parent.ends_with("app/controllers"))
}

pub(super) fn superclass(class: Node<'_>) -> Option<Node<'_>> {
    let clause = class.child_by_field_name("superclass")?;
    let mut children = children(clause).filter(|child| !child.is_extra());
    let parent = children.next()?;
    children.next().is_none().then_some(parent)
}

pub(super) fn framework_base(parent: Node<'_>, source: &str) -> bool {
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

pub(super) fn framework_base_shadowed(root: Node<'_>, source: &str) -> bool {
    defines_constant(root, source, "ActionController")
        || descendants(root).any(|node| {
            matches!(node.kind(), "assignment" | "operator_assignment")
                && node
                    .child_by_field_name("left")
                    .is_some_and(|left| framework_base(left, source))
        })
}
