use super::{
    children, has_attributes, parent_module, reexport_module, rust_paths, text, Language, Node,
    Path, PathBuf, Resolver,
};
use autoreview_dataflow::call_order::{has_conditional_rust_attributes, RustValueMember};
use std::collections::HashSet;

type Binding = (PathBuf, String);
pub(super) type ValueMember<'a> = &'a dyn Fn(&str) -> Option<RustValueMember>;

// Only defer import coverage to call resolution when every matching call is
// plainly lowered: in a synchronous function at the top level of the file or
// of a top-level `impl`, reached only through expressions that the lowering
// visits call by call. There, an unknown method or arity is reported at the
// call itself. Closures, async code, macros and other syntax keep the
// conservative import warning, even if some calls resolve successfully.
//
// `value_member` classifies members that build a value rather than call a
// helper. Variants, and derives on types whose fields all have standard
// types, run no crate code and may appear anywhere. Other derived methods may
// also sit in branches or other synchronous syntax, where the lowering either
// visits the call or reports the whole function as incomplete.
//
// Returns the calls that keep the warning, so it can be reported where each
// one is rather than at the import. `value_member` is `None` when the owner
// type itself is unsupported, in which case every call is kept.
pub(super) fn unresolved_calls<'tree>(
    root: Node<'tree>,
    prefix: &str,
    source: &str,
    value_member: Option<ValueMember<'_>>,
) -> Vec<Node<'tree>> {
    let mut unresolved = Vec::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.kind() == "call_expression" {
            if let Some(member) = node
                .child_by_field_name("function")
                .and_then(|part| text(part, source))
                .and_then(|name| name.strip_prefix(prefix))
            {
                if !value_member
                    .is_some_and(|value_member| resolvable_call(node, member, source, value_member))
                {
                    unresolved.push(node);
                }
            }
        }
        pending.extend(children(node));
    }
    unresolved
}

fn resolvable_call(
    node: Node<'_>,
    member: &str,
    source: &str,
    value_member: ValueMember<'_>,
) -> bool {
    if member.is_empty() || !member.chars().all(|ch| ch.is_alphanumeric() || ch == '_') {
        return false;
    }
    simple_call(node, source)
        || match value_member(member) {
            Some(RustValueMember::Variant | RustValueMember::InertDerive) => true,
            Some(RustValueMember::Derive) => in_sync_function(node, source),
            None => false,
        }
}

// Expressions whose operands the Rust lowering visits in order, so every
// call inside them becomes its own call site.
const PLAIN_PARENTS: &[&str] = &[
    "block",
    "expression_statement",
    "return_expression",
    "let_declaration",
    "arguments",
    "call_expression",
    "field_initializer",
    "shorthand_field_initializer",
    "base_field_initializer",
    "field_initializer_list",
    "struct_expression",
    "tuple_expression",
    "array_expression",
    "parenthesized_expression",
    "reference_expression",
    "try_expression",
    "assignment_expression",
];

fn simple_call(node: Node<'_>, source: &str) -> bool {
    let mut parent = node.parent();
    while let Some(node) = parent {
        match node.kind() {
            "function_item" => return plain_function(node, source),
            kind if PLAIN_PARENTS.contains(&kind) => parent = node.parent(),
            _ => return false,
        }
    }
    false
}

// Inside a synchronous function, not within a closure, async block or other
// nested body that the function's lowering may not visit.
fn in_sync_function(node: Node<'_>, source: &str) -> bool {
    std::iter::successors(node.parent(), |node| node.parent())
        .take_while(|node| {
            !matches!(
                node.kind(),
                "closure_expression" | "async_block" | "const_block" | "macro_invocation"
            )
        })
        .find(|node| node.kind() == "function_item")
        .is_some_and(|function| plain_function(function, source))
}

fn plain_function(node: Node<'_>, source: &str) -> bool {
    let Some(name) = node.child_by_field_name("name") else {
        return false;
    };
    let signature = source
        .get(node.start_byte()..name.start_byte())
        .unwrap_or_default();
    if signature
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|word| word == "async")
    {
        return false;
    }
    // Items at file level, or nested only in `impl` blocks and inline modules.
    let mut parent = node.parent();
    while let Some(node) = parent {
        match node.kind() {
            "source_file" => return true,
            "declaration_list" | "impl_item" | "mod_item" => parent = node.parent(),
            _ => return false,
        }
    }
    false
}

// Follow unique explicit re-exports through verified module edges.
pub(super) fn associated_type_origin(
    resolver: &Resolver<'_>,
    requester: &Path,
    path: &Path,
    name: &str,
) -> Option<Binding> {
    let mut current = (path.to_path_buf(), name.to_owned());
    let mut seen = HashSet::new();
    for _ in 0..32 {
        if !seen.insert((resolver.relative(&current.0)?, current.1.clone())) {
            return None;
        }
        let private_visible = ancestor_module(resolver, requester, &current.0);
        match associated_step(resolver, &current.0, &current.1, private_visible)? {
            Step::Found => return Some(current),
            Step::Next(next) => current = next,
        }
    }
    None
}

fn ancestor_module(resolver: &Resolver<'_>, child: &Path, ancestor: &Path) -> bool {
    let Some(expected) = resolver.relative(ancestor) else {
        return false;
    };
    std::iter::successors(parent_module(resolver, child), |module| {
        parent_module(resolver, module)
    })
    .take(128)
    .any(|module| resolver.relative(&module).as_deref() == Some(expected.as_str()))
}

enum Step {
    Found,
    Next(Binding),
}

fn associated_step(
    resolver: &Resolver<'_>,
    path: &Path,
    name: &str,
    private_visible: bool,
) -> Option<Step> {
    let parsed = resolver.cache.get(path, Language::Rust)?;
    let root = parsed.1.root_node();
    if root.has_error() || has_module_macro(root) {
        return None;
    }
    let next = ExportLookup {
        resolver,
        path,
        source: &parsed.0,
        name,
        private_visible,
    }
    .explicit_export(root)?;
    if local_associated_type(root, &parsed.0, name) {
        return next.is_none().then_some(Step::Found);
    }
    if children(root).into_iter().any(|node| {
        node.child_by_field_name("name")
            .and_then(|part| text(part, &parsed.0))
            == Some(name)
    }) {
        return None;
    }
    next.map(Step::Next)
}

fn has_module_macro(root: Node<'_>) -> bool {
    children(root).into_iter().any(|node| {
        node.kind() == "macro_invocation"
            || (node.kind() == "expression_statement"
                && children(node)
                    .into_iter()
                    .any(|part| part.kind() == "macro_invocation"))
    })
}

struct ExportLookup<'a, 'b> {
    resolver: &'a Resolver<'b>,
    path: &'a Path,
    source: &'a str,
    name: &'a str,
    private_visible: bool,
}

// Outer None is unsupported or ambiguous; inner None means absent.
fn unique_bindings(
    bindings: impl Iterator<Item = Option<Option<Binding>>>,
) -> Option<Option<Binding>> {
    let mut found = None;
    for binding in bindings {
        if let Some(binding) = binding? {
            if found.replace(binding).is_some() {
                return None;
            }
        }
    }
    Some(found)
}

impl ExportLookup<'_, '_> {
    fn explicit_export(&self, root: Node<'_>) -> Option<Option<Binding>> {
        unique_bindings(
            children(root)
                .into_iter()
                .filter(|node| node.kind() == "use_declaration")
                .map(|node| self.export_from_use(node)),
        )
    }

    fn export_from_use(&self, node: Node<'_>) -> Option<Option<Binding>> {
        let usage = node
            .child_by_field_name("argument")
            .and_then(|part| text(part, self.source))?;
        if usage.matches('{').count() > 1 {
            return None;
        }
        let paths = rust_paths(usage.trim());
        if paths.is_empty() {
            return None;
        }
        unique_bindings(
            paths
                .into_iter()
                .map(|usage| self.export_path(node, &usage)),
        )
    }

    fn export_path(&self, node: Node<'_>, usage: &str) -> Option<Option<Binding>> {
        let (qualified, alias) = usage
            .split_once(" as ")
            .map_or((usage, None), |(path, alias)| {
                (path.trim(), Some(alias.trim()))
            });
        let (module, imported) = qualified.rsplit_once("::")?;
        if imported == "*" || imported.contains(['{', '}']) {
            return None;
        }
        if alias.unwrap_or(imported) != self.name {
            return Some(None);
        }
        let visibility = children(node)
            .into_iter()
            .find(|part| part.kind() == "visibility_modifier")
            .and_then(|part| text(part, self.source));
        let visible = matches!(visibility, Some("pub" | "pub(crate)"))
            || (visibility.is_none() && self.private_visible);
        if has_attributes(node) || !visible {
            return None;
        }
        Some(Some((
            reexport_module(self.resolver, self.path, module)?,
            imported.to_owned(),
        )))
    }
}

fn local_associated_type(root: Node<'_>, source: &str, name: &str) -> bool {
    let matching: Vec<_> = children(root)
        .into_iter()
        .filter(|node| {
            node.child_by_field_name("name")
                .and_then(|part| text(part, source))
                == Some(name)
        })
        .collect();
    // Visibility is left to the compiler: code that names the type compiles.
    matches!(matching.as_slice(), [node] if matches!(node.kind(), "struct_item" | "enum_item")
        && !has_conditional_rust_attributes(*node, source.as_bytes())
        && node.child_by_field_name("type_parameters").is_none())
}
