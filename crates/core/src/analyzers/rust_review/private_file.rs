use autoreview_schema::Severity;
use tree_sitter::Node;

use super::basics::call_path;
use super::process_credential::credential_source;
use super::syntax::{
    arguments, attributes, borrowed_binding, is_comment, preceding, try_operand, Source,
};
use super::temp_file::temp_directory;
use super::{Review, RustReviewRule};

pub(super) const LATE_MODE: RustReviewRule = RustReviewRule {
    id: "rust-credential-written-before-private-file-mode",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Credential is written before the file is made private",
    message: "Owner-only permissions are applied after credential bytes are written in the temporary directory. If the file starts with broader permissions, the write exposes the credential before the mode change. Establish restrictive access first.",
    reference: "https://doc.rust-lang.org/std/os/unix/fs/trait.OpenOptionsExt.html#tymethod.mode",
    cwe: Some("CWE-732"),
};

pub(super) const CREATION_MODE: RustReviewRule = RustReviewRule {
    id: "rust-credential-open-private-mode-applies-only-on-create",
    category: "security",
    severity: Severity::Medium,
    semantic: false,
    title: "Private creation mode leaves existing credential file permissions in place",
    message: "The requested owner-only mode applies when this open creates the file. An existing file keeps its mode before the credential write. Require exclusive creation or establish restrictive permissions on the opened handle before writing.",
    reference: "https://doc.rust-lang.org/std/os/unix/fs/trait.OpenOptionsExt.html#tymethod.mode",
    cwe: Some("CWE-732"),
};

pub(super) fn check<'t>(review: &mut Review<'t, '_>, statement: Node<'t>) {
    if statement.kind() != "expression_statement" {
        return;
    }
    let Some((write, file, secret)) = credential_write(&review.source, statement) else {
        return;
    };
    if let Some(proof) = late_mode(&review.source, statement, file, secret) {
        review.report_related(&LATE_MODE, write, &proof);
    }
    if let Some(proof) = creation_mode(&review.source, file, secret) {
        review.report_related(&CREATION_MODE, write, &proof);
    }
}

fn credential_write<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let write = try_operand(statement.named_child(0)?)?;
    if call_path(source, write).as_deref() != Some("std::io::Write::write_all") {
        return None;
    }
    let mut args = arguments(write);
    let file = borrowed_binding(source, args.next()?, true)?;
    if preceding(statement)? != file || attributes(file).next().is_some() {
        return None;
    }
    let bytes = args.next()?;
    if !matches!(
        call_path(source, bytes).as_deref(),
        Some("std::string::String::as_bytes" | "alloc::string::String::as_bytes")
    ) {
        return None;
    }
    let secret = borrowed_binding(source, arguments(bytes).next()?, false)?;
    credential_source(source, secret)?;
    Some((write, file, secret))
}

fn late_mode<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
    file: Node<'t>,
    secret: Node<'t>,
) -> Option<[Node<'t>; 3]> {
    let create = try_operand(file.child_by_field_name("value")?)?;
    if call_path(source, create).as_deref() != Some("std::fs::File::create") {
        return None;
    }
    let path = borrowed_binding(source, arguments(create).next()?, false)?;
    if preceding(file)? != path || preceding(path)? != secret || attributes(path).next().is_some() {
        return None;
    }
    let directory = temp_directory(source, path.child_by_field_name("value")?)?;
    let chmod = std::iter::successors(statement.next_named_sibling(), |node| {
        node.next_named_sibling()
    })
    .find(|node| !is_comment(*node))?;
    if chmod.kind() != "expression_statement" {
        return None;
    }
    let restrict = try_operand(chmod.named_child(0)?)?;
    if call_path(source, restrict).as_deref() != Some("std::fs::File::set_permissions") {
        return None;
    }
    let mut args = arguments(restrict);
    if borrowed_binding(source, args.next()?, false)? != file {
        return None;
    }
    let permissions = args.next()?;
    if call_path(source, permissions).as_deref()
        != Some("std::os::unix::fs::PermissionsExt::from_mode")
        || !owner_only(source, arguments(permissions).next()?)
    {
        return None;
    }
    Some([credential_source(source, secret)?, directory, restrict])
}

fn creation_mode<'t>(
    source: &Source<'t, '_>,
    file: Node<'t>,
    secret: Node<'t>,
) -> Option<[Node<'t>; 5]> {
    let open = try_operand(file.child_by_field_name("value")?)?;
    if call_path(source, open).as_deref() != Some("std::fs::OpenOptions::open") {
        return None;
    }
    let mut args = arguments(open);
    let options = borrowed_binding(source, args.next()?, false)?;
    let path = source.declaration(args.next()?)?;
    if path.kind() != "parameter" || attributes(path).next().is_some() {
        return None;
    }
    let path_type = path.child_by_field_name("type")?;
    if path_type.kind() != "reference_type" {
        return None;
    }
    let path_type = path_type.child_by_field_name("type")?;
    if source.external_path(path_type).as_deref() != Some("std::path::Path")
        && !source.unshadowed_primitive(path_type, "str")
    {
        return None;
    }

    let mode_call = preceding(file)?;
    let mode = option_value(
        source,
        mode_call,
        options,
        "std::os::unix::fs::OpenOptionsExt::mode",
    )?;
    if !owner_only(source, mode) {
        return None;
    }
    let create = preceding(mode_call)?;
    let write = preceding(create)?;
    if source.text(option_value(
        source,
        create,
        options,
        "std::fs::OpenOptions::create",
    )?) != "true"
        || source.text(option_value(
            source,
            write,
            options,
            "std::fs::OpenOptions::write",
        )?) != "true"
        || preceding(write)? != options
        || preceding(options)? != secret
        || attributes(options).next().is_some()
        || call_path(source, options.child_by_field_name("value")?).as_deref()
            != Some("std::fs::OpenOptions::new")
    {
        return None;
    }
    Some([
        credential_source(source, secret)?,
        write,
        create,
        mode_call,
        open,
    ])
}

fn option_value<'t>(
    source: &Source<'t, '_>,
    statement: Node<'t>,
    options: Node<'t>,
    method: &str,
) -> Option<Node<'t>> {
    if statement.kind() != "expression_statement" || attributes(statement).next().is_some() {
        return None;
    }
    let call = statement.named_child(0)?;
    if call_path(source, call).as_deref() != Some(method) {
        return None;
    }
    let mut args = arguments(call);
    if borrowed_binding(source, args.next()?, true)? != options {
        return None;
    }
    args.next()
}

fn owner_only(source: &Source<'_, '_>, mode: Node<'_>) -> bool {
    mode.kind() == "integer_literal"
        && matches!(source.text(mode), "0o600" | "0o600u32" | "0o600_u32")
}

#[cfg(test)]
mod tests {
    use super::{CREATION_MODE, LATE_MODE};
    use crate::analyzers::rust_review::analyze_file;

    fn hits(source: &str, id: &str) -> usize {
        analyze_file("src/lib.rs", source)
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .count()
    }

    #[test]
    fn follows_the_credential_write_before_restricting_the_same_file() {
        let source = r#"
            use std::{env, fs::File, io::Write, os::unix::fs::PermissionsExt, string::String as Text};
            pub fn save() -> Result<(), Box<dyn std::error::Error>> {
                let secret = env::var("GH_TOKEN")?;
                let path = env::temp_dir().join("credential.txt");
                let mut file = File::create(&path)?;
                Write::write_all(&mut file, Text::as_bytes(&secret))?;
                File::set_permissions(&file, PermissionsExt::from_mode(0o600))?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source, LATE_MODE.id), 1);
        for clean in [
            source.replace("GH_TOKEN", "PUBLIC_NAME"),
            source.replace("temp_dir()", "current_dir()?"),
            source.replace("set_permissions(&file", "set_permissions(&other"),
            source.replace("Text::as_bytes(&secret)", "b\"public\""),
            source.replace("Write::write_all(&mut file, Text::as_bytes(&secret))?;\n                File::set_permissions(&file, PermissionsExt::from_mode(0o600))?;", "File::set_permissions(&file, PermissionsExt::from_mode(0o600))?;\n                Write::write_all(&mut file, Text::as_bytes(&secret))?;"),
        ] {
            assert_eq!(hits(&clean, LATE_MODE.id), 0, "{clean}");
        }
    }

    #[test]
    fn distinguishes_create_mode_from_verified_opened_file_permissions() {
        let source = r#"
            use std::{env, fs::OpenOptions as Builder, io::Write, os::unix::fs::OpenOptionsExt, path::Path, string::String as Text};
            pub fn save(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
                let secret = env::var("GH_TOKEN")?;
                let mut options = Builder::new();
                Builder::write(&mut options, true);
                Builder::create(&mut options, true);
                OpenOptionsExt::mode(&mut options, 0o600);
                let mut file = Builder::open(&options, path)?;
                Write::write_all(&mut file, Text::as_bytes(&secret))?;
                Ok(())
            }
        "#;
        assert_eq!(hits(source, CREATION_MODE.id), 1);
        for clean in [
            source.replace("Builder::create", "Builder::create_new"),
            source.replace("mode(&mut options", "mode(&mut other"),
            source.replace("open(&options", "open(&other"),
            source.replace("Write::write_all", "validate(&file)?; Write::write_all"),
            source.replace("GH_TOKEN", "PUBLIC_NAME"),
        ] {
            assert_eq!(hits(&clean, CREATION_MODE.id), 0, "{clean}");
        }
    }
}
