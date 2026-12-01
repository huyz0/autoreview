//! Go struct/field/method extraction via a real tree-sitter parse. Grammar
//! node kinds verified empirically the same way as `java.rs` — via
//! `ast-grep run --lang go -p "<source>" file.go --debug-query=ast` against
//! hand-written fixtures.
//!
//! Go has no fixed `this`/`self` keyword — a method's receiver binds its
//! own chosen name (e.g. `w` in `func (w *Widget) Foo()`), so own-vs-foreign
//! access classification must track that per-method bound name rather than
//! matching a keyword, unlike Java's `this`. An unnamed receiver
//! (`func (Widget) Foo()`, legal Go) means no bound name exists at all —
//! own-access classification is skipped entirely for such methods (safe,
//! conservative: nothing is misclassified, some own-access just isn't
//! counted).
//!
//! Plain functions (`function_declaration`, no receiver) aren't attached to
//! any `TypeDecl` and are skipped in this pass — a real, stated gap: Go's
//! dominant "envy" shape is often a free function reaching into a struct's
//! fields, not a method on a different struct. Left as documented future
//! work, not solved here.

use std::path::Path;

use tree_sitter::Node;

use crate::model::{AccessRef, CallChain, ForeignAccessRef, MethodDecl, NamedSlot, TypeDecl};

mod helper_envy;
pub(crate) use helper_envy::GoPackageIndex;

fn text<'a>(node: Node, source: &'a [u8]) -> &'a str {
    node.utf8_text(source).unwrap_or("")
}

fn line_of(node: Node) -> u32 {
    node.start_position().row as u32 + 1
}

/// A pointer or generic receiver uses the same owner name as its struct.
fn receiver_type_name<'a>(mut ty: Node, source: &'a [u8]) -> Option<&'a str> {
    if ty.kind() == "pointer_type" {
        ty = ty.named_child(0)?;
    }
    if ty.kind() == "generic_type" {
        ty = ty.child_by_field_name("type")?;
    }
    (ty.kind() == "type_identifier").then(|| text(ty, source))
}

pub fn extract_types(tree: &tree_sitter::Tree, source: &[u8], file: &Path) -> Vec<TypeDecl> {
    let root = tree.root_node();

    let mut structs: Vec<TypeDecl> = Vec::new();
    collect_structs(root, source, file, &mut |_, decl| structs.push(decl));

    let mut cursor = root.walk();
    for node in root
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "method_declaration")
    {
        let Some(method) = extract_method(node, source, file) else {
            continue;
        };
        if let Some(type_decl) = structs.iter_mut().find(|ty| ty.name == method.owner_type) {
            attach_method(type_decl, method);
        }
    }

    structs
}

fn attach_method(owner: &mut TypeDecl, mut method: MethodDecl) {
    // The method body identifies the receiver. Its declaration supplies the field names.
    method.own_field_accesses.retain(|access| {
        owner
            .fields
            .iter()
            .any(|field| field.name == access.field_name)
    });
    owner.methods.push(method);
}

fn collect_structs(
    node: Node,
    source: &[u8],
    file: &Path,
    record: &mut impl FnMut(Node, TypeDecl),
) {
    if node.kind() == "type_declaration" {
        let mut cursor = node.walk();
        for spec in node.named_children(&mut cursor) {
            if spec.kind() == "type_spec" {
                if let Some(type_decl) = extract_struct(spec, source, file) {
                    record(spec, type_decl);
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_structs(child, source, file, record);
    }
}

fn extract_struct(spec: Node, source: &[u8], file: &Path) -> Option<TypeDecl> {
    let name_node = spec.child_by_field_name("name")?;
    let type_node = spec.child_by_field_name("type")?;
    if type_node.kind() != "struct_type" {
        return None;
    }
    let name = text(name_node, source).to_string();

    let mut fields = Vec::new();
    if let Some(field_list) = type_node.named_child(0) {
        let mut cursor = field_list.walk();
        for decl in field_list.named_children(&mut cursor) {
            if decl.kind() == "field_declaration" {
                let type_text = decl
                    .child_by_field_name("type")
                    .map(|t| text(t, source).to_string())
                    .unwrap_or_default();
                let mut nc = decl.walk();
                for name_field in decl.children_by_field_name("name", &mut nc) {
                    fields.push(NamedSlot {
                        name: text(name_field, source).to_string(),
                        type_text: type_text.clone(),
                    });
                }
            }
        }
    }

    Some(TypeDecl {
        name,
        file: file.to_path_buf(),
        start_line: line_of(spec),
        fields,
        methods: Vec::new(),
        superclass: None,
        java: None,
    })
}

fn extract_method(node: Node, source: &[u8], file: &Path) -> Option<MethodDecl> {
    let receiver_list = node.child_by_field_name("receiver")?;
    let receiver_decl = receiver_list.named_child(0)?;
    let receiver_type_node = receiver_decl.child_by_field_name("type")?;
    let owner_type = receiver_type_name(receiver_type_node, source)?.to_owned();
    // An unnamed receiver (`func (Widget) Foo()`) has no `name` field.
    let receiver_name = receiver_decl
        .child_by_field_name("name")
        .map(|n| text(n, source).to_string());

    let name_node = node.child_by_field_name("name")?;
    let name = text(name_node, source).to_string();
    let return_type_text = node
        .child_by_field_name("result")
        .map(|t| text(t, source).to_string());

    let mut params = Vec::new();
    if let Some(params_node) = node.child_by_field_name("parameters") {
        let mut cursor = params_node.walk();
        for p in params_node.named_children(&mut cursor) {
            if p.kind() == "parameter_declaration" {
                let type_text = p
                    .child_by_field_name("type")
                    .map(|t| text(t, source).to_string())
                    .unwrap_or_default();
                if let Some(param_name) = p.child_by_field_name("name") {
                    params.push(NamedSlot {
                        name: text(param_name, source).to_string(),
                        type_text,
                    });
                }
            }
        }
    }

    // Receiver selectors are provisional until the method is attached to its struct.
    let mut own_field_accesses = Vec::new();
    let mut foreign_accesses = Vec::new();
    let mut chains = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        walk_accesses(
            body,
            source,
            receiver_name.as_deref(),
            &params,
            &mut own_field_accesses,
            &mut foreign_accesses,
        );
        walk_chains(body, source, &mut chains);
    }

    Some(MethodDecl {
        name,
        owner_type,
        file: file.to_path_buf(),
        start_line: line_of(node),
        end_line: node.end_position().row as u32 + 1,
        params,
        return_type_text,
        own_field_accesses,
        foreign_accesses,
        helper_accesses: Vec::new(),
        chains,
        is_trivial_body: false,
    })
}

/// Walks a method body classifying `selector_expression` nodes
/// (`operand.field`) as an own access (operand text == the receiver's own
/// bound name) or a foreign access (operand matches a non-receiver
/// parameter). Field-name validation against the struct's actual field
/// list happens when attaching the method to its struct (own accesses are
/// filtered there), since Go's single-pass walk here doesn't have the
/// struct's field list in scope — methods are collected in a separate pass
/// from structs and only joined by owner-type name afterward.
fn walk_accesses(
    node: Node,
    source: &[u8],
    receiver_name: Option<&str>,
    params: &[NamedSlot],
    own: &mut Vec<AccessRef>,
    foreign: &mut Vec<ForeignAccessRef>,
) {
    if node.kind() == "selector_expression" {
        if let (Some(operand), Some(field)) = (
            node.child_by_field_name("operand"),
            node.child_by_field_name("field"),
        ) {
            if operand.kind() == "identifier" {
                let operand_text = text(operand, source);
                let field_name = text(field, source).to_string();
                let line = line_of(node);
                if Some(operand_text) == receiver_name {
                    own.push(AccessRef { field_name, line });
                } else if let Some(param) = params.iter().find(|p| p.name == operand_text) {
                    foreign.push(ForeignAccessRef {
                        receiver_name: operand_text.to_string(),
                        receiver_type: Some(param.type_text.clone()),
                        member_name: field_name,
                        line,
                    });
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_accesses(child, source, receiver_name, params, own, foreign);
    }
}

/// Finds every maximal call chain: a `call_expression` whose `function` is
/// a `selector_expression` (i.e. a method call, not a plain function call
/// like `foo()`) is a chain root unless it's nested one level inside a
/// longer chain already — i.e. its parent is the `operand` of a
/// `selector_expression` that is itself the `function` of an *outer*
/// `call_expression` (Go's grammar alternates `call_expression` and
/// `selector_expression` per link, unlike Java's single `method_invocation`
/// node per link — see the module docs).
fn walk_chains(node: Node, source: &[u8], out: &mut Vec<CallChain>) {
    if node.kind() == "call_expression" {
        if let Some(function) = node.child_by_field_name("function") {
            if function.kind() == "selector_expression" && !is_inner_chain_link(node) {
                out.push(build_chain(node, source));
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_chains(child, source, out);
    }
}

fn is_inner_chain_link(call: Node) -> bool {
    let Some(parent_selector) = call.parent() else {
        return false;
    };
    if parent_selector.kind() != "selector_expression" {
        return false;
    }
    let Some(operand) = parent_selector.child_by_field_name("operand") else {
        return false;
    };
    if operand.id() != call.id() {
        return false;
    }
    parent_selector
        .parent()
        .and_then(|grandparent| {
            if grandparent.kind() == "call_expression" {
                grandparent.child_by_field_name("function")
            } else {
                None
            }
        })
        .map(|f| f.id() == parent_selector.id())
        .unwrap_or(false)
}

/// Unwraps `call_expression { function: selector_expression { operand: ... } }`
/// links down to a root that isn't itself a method-call, collecting member
/// names in root-to-tip order.
fn build_chain(node: Node, source: &[u8]) -> CallChain {
    let line = line_of(node);
    let mut member_names_rev = Vec::new();
    let mut current = node;
    loop {
        if current.kind() != "call_expression" {
            member_names_rev.reverse();
            return CallChain {
                root_text: text(current, source).to_string(),
                depth: member_names_rev.len(),
                line,
                member_names: member_names_rev,
            };
        }
        let Some(function) = current.child_by_field_name("function") else {
            member_names_rev.reverse();
            return CallChain {
                root_text: text(current, source).to_string(),
                depth: member_names_rev.len(),
                line,
                member_names: member_names_rev,
            };
        };
        if function.kind() != "selector_expression" {
            // A plain function call, e.g. `foo()` — not a method-chain link.
            member_names_rev.reverse();
            return CallChain {
                root_text: text(function, source).to_string(),
                depth: member_names_rev.len(),
                line,
                member_names: member_names_rev,
            };
        }
        let field_text = function
            .child_by_field_name("field")
            .map(|f| text(f, source).to_string())
            .unwrap_or_default();
        member_names_rev.push(field_text);
        match function.child_by_field_name("operand") {
            Some(operand) => current = operand,
            None => {
                member_names_rev.reverse();
                return CallChain {
                    root_text: String::new(),
                    depth: member_names_rev.len(),
                    line,
                    member_names: member_names_rev,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn extract(source: &str) -> Vec<TypeDecl> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        extract_types(&tree, source.as_bytes(), &PathBuf::from("sample.go"))
    }

    #[test]
    fn extracts_a_struct_with_fields_and_a_pointer_receiver_method() {
        let types = extract("package main\n\ntype Widget struct {\n\tQuantity int\n\tName     string\n}\n\nfunc (w *Widget) Total() int {\n\treturn w.Quantity\n}\n");
        assert_eq!(types.len(), 1);
        let widget = &types[0];
        assert_eq!(widget.name, "Widget");
        assert_eq!(
            widget.fields,
            vec![
                NamedSlot {
                    name: "Quantity".into(),
                    type_text: "int".into()
                },
                NamedSlot {
                    name: "Name".into(),
                    type_text: "string".into()
                },
            ]
        );
        assert_eq!(widget.methods.len(), 1);
        assert_eq!(
            widget.methods[0].own_field_accesses,
            vec![AccessRef {
                field_name: "Quantity".into(),
                line: 9
            }]
        );
    }

    #[test]
    fn a_generic_pointer_receiver_method_is_attached_to_its_type() {
        let types = extract("package main\n\ntype Box[T any] struct {\n\tValue T\n}\n\nfunc (b *Box[T]) Get() T {\n\treturn b.Value\n}\n");
        assert_eq!(types.len(), 1);
        let boxed = &types[0];
        assert_eq!(boxed.name, "Box");
        assert_eq!(
            boxed.methods.len(),
            1,
            "the generic receiver's method must attach to Box, not go unmatched: {boxed:#?}"
        );
    }

    #[test]
    fn a_multi_name_field_declaration_yields_one_slot_per_name() {
        let types = extract("package main\n\ntype Point struct {\n\tX, Y int\n}\n");
        assert_eq!(
            types[0].fields,
            vec![
                NamedSlot {
                    name: "X".into(),
                    type_text: "int".into()
                },
                NamedSlot {
                    name: "Y".into(),
                    type_text: "int".into()
                },
            ]
        );
    }

    #[test]
    fn classifies_a_parameter_field_access_as_foreign() {
        let types = extract("package main\n\ntype Widget struct {\n\tQuantity int\n}\n\nfunc (w *Widget) Combine(c *Customer) int {\n\treturn c.Balance\n}\n");
        let method = &types[0].methods[0];
        assert_eq!(
            method.foreign_accesses,
            vec![ForeignAccessRef {
                receiver_name: "c".into(),
                receiver_type: Some("*Customer".into()),
                member_name: "Balance".into(),
                line: 8,
            }]
        );
    }

    #[test]
    fn a_value_receiver_without_a_pointer_resolves_the_owner_type_directly() {
        let types = extract("package main\n\ntype Widget struct {\n\tX int\n}\n\nfunc (w Widget) Get() int {\n\treturn w.X\n}\n");
        assert_eq!(types[0].name, "Widget");
        assert_eq!(types[0].methods[0].owner_type, "Widget");
    }

    #[test]
    fn an_unnamed_receiver_has_no_own_field_accesses_but_still_extracts_cleanly() {
        let types = extract(
            "package main\n\ntype Widget struct {\n\tX int\n}\n\nfunc (Widget) NoName() {}\n",
        );
        assert_eq!(types[0].methods.len(), 1);
        assert!(types[0].methods[0].own_field_accesses.is_empty());
    }

    #[test]
    fn a_receiver_selector_that_is_not_a_real_field_is_not_counted_as_an_own_access() {
        let types = extract("package main\n\ntype Widget struct {\n\tX int\n}\n\nfunc (w *Widget) Helper() int {\n\treturn w.NotAField\n}\n");
        assert!(types[0].methods[0].own_field_accesses.is_empty());
    }

    #[test]
    fn a_method_on_an_undeclared_type_in_this_file_is_silently_dropped() {
        let types = extract("package main\n\nfunc (w *Elsewhere) Foo() {}\n");
        assert!(types.is_empty());
    }

    #[test]
    fn method_params_and_return_type_are_captured_as_raw_text() {
        let types = extract("package main\n\ntype W struct{}\n\nfunc (w *W) Check(x int, name string) bool {\n\treturn true\n}\n");
        let method = &types[0].methods[0];
        assert_eq!(
            method.params,
            vec![
                NamedSlot {
                    name: "x".into(),
                    type_text: "int".into()
                },
                NamedSlot {
                    name: "name".into(),
                    type_text: "string".into()
                },
            ]
        );
        assert_eq!(method.return_type_text, Some("bool".into()));
    }

    #[test]
    fn a_plain_function_with_no_receiver_is_not_attached_to_any_type() {
        let types = extract(
            "package main\n\ntype W struct{ X int }\n\nfunc Standalone() int { return 1 }\n",
        );
        assert_eq!(types.len(), 1);
        assert!(types[0].methods.is_empty());
    }

    #[test]
    fn a_message_chain_is_recorded_as_a_single_maximal_chain_not_split_into_shorter_ones() {
        let types = extract("package main\n\ntype W struct{}\n\nfunc (w *W) Chain() string {\n\treturn w.Sub().GetCity().ToUpperCase()\n}\n");
        let chains = &types[0].methods[0].chains;
        assert_eq!(
            chains.len(),
            1,
            "expected exactly one maximal chain, got {chains:?}"
        );
        assert_eq!(chains[0].root_text, "w");
        assert_eq!(chains[0].depth, 3);
        assert_eq!(
            chains[0].member_names,
            vec![
                "Sub".to_string(),
                "GetCity".to_string(),
                "ToUpperCase".to_string()
            ]
        );
    }

    #[test]
    fn a_lone_method_call_is_a_depth_one_chain() {
        let types = extract("package main\n\ntype W struct{}\n\nfunc (w *W) F(c *Customer) {\n\tc.GetBalance()\n}\n");
        let chains = &types[0].methods[0].chains;
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].depth, 1);
        assert_eq!(chains[0].root_text, "c");
    }
}
