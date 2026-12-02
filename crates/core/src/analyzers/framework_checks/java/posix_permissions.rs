use std::collections::BTreeSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, jdk,
    transport::{arguments, local_origin, one_argument},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::Rule;

const FILES: &str = "java.nio.file.Files";
const PATH: &str = "java.nio.file.Path";
const PATHS: &str = "java.nio.file.Paths";
const MODES: &str = "java.nio.file.attribute.PosixFilePermissions";
const PERMISSION: &str = "java.nio.file.attribute.PosixFilePermission";
const SET: &str = "java.util.Set";
const ENUM_SET: &str = "java.util.EnumSet";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-posix-file-other-write-permission",
    category: "security",
    subcategories: &["filesystem.permissions"],
    title: "Java sets a script or configuration file writable by other users",
    message: "Remove the POSIX write permission for others. Use the file owner or a dedicated group for authorized writers.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/nio/file/Files.html#setPosixFilePermissions(java.nio.file.Path,java.util.Set)",
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|call| {
            call.kind() == "method_invocation"
                && !call.has_error()
                && java.field(*call, "name") == Some("setPosixFilePermissions")
        })
        .filter_map(|call| inspect(java, types, call))
        .collect()
}

fn inspect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let target_owner = call.child_by_field_name("object")?;
    if !jdk::standard_receiver(java, types, target_owner, FILES) {
        return None;
    }
    let mut operands = arguments(call)?;
    let (target, target_binding) = local_origin(java, operands.next()?, false)?;
    let (requested, mode_binding) = local_origin(java, operands.next()?, true)?;
    if operands.next().is_some() {
        return None;
    }
    let (path, path_binding) = file_path(java, types, target)?;
    let (permission, permission_binding) = other_write(java, types, requested)?;
    let path_import = target.child_by_field_name("object").and_then(|owner| {
        [PATH, PATHS]
            .into_iter()
            .find_map(|qualified| jdk::binding_import(java, owner, qualified))
    });
    let set_import = requested.child_by_field_name("object").and_then(|owner| {
        [MODES, SET, ENUM_SET]
            .into_iter()
            .find_map(|qualified| jdk::binding_import(java, owner, qualified))
    });
    let flag_import = permission
        .child_by_field_name("object")
        .and_then(|owner| jdk::binding_import(java, owner, PERMISSION));

    let mut site = java.location(call.child_by_field_name("name")?);
    site.snippet = "Files.setPosixFilePermissions grants others write access".into();
    let mut related: Vec<autoreview_schema::Location> = Vec::new();
    for (node, caption) in [
        (
            call.child_by_field_name("arguments"),
            "File and permissions passed here",
        ),
        (
            Some(target_binding.unwrap_or(target)),
            "Target path selected here",
        ),
        (
            Some(path_binding.unwrap_or(path)),
            "Script or configuration path",
        ),
        (
            Some(mode_binding.unwrap_or(requested)),
            "Requested permission set",
        ),
        (
            Some(permission_binding.unwrap_or(permission)),
            "Write permission for others",
        ),
        (
            jdk::binding_import(java, target_owner, FILES),
            "JDK Files import",
        ),
        (path_import, "JDK path factory import"),
        (set_import, "JDK permission set factory import"),
        (flag_import, "POSIX permission flag import"),
    ] {
        let Some(node) = node else {
            continue;
        };
        let mut location = java.location(node);
        if location.range == site.range || related.iter().any(|other| other.range == location.range)
        {
            continue;
        }
        location.snippet = caption.into();
        related.push(location);
    }
    let mut finding = RULE.finding(site, related);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(["CWE-276"]));
    }
    Some(finding)
}

fn file_path<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    target: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    if target.kind() != "method_invocation" {
        return None;
    }
    let expected = match java.field(target, "name")? {
        "get" => PATHS,
        "of" => PATH,
        _ => return None,
    };
    if !jdk::standard_receiver(java, types, target.child_by_field_name("object")?, expected) {
        return None;
    }
    let (literal, origin) = local_origin(java, one_argument(target)?, false)?;
    let path = jdk::literal(java, literal)?;
    let name = path.rsplit(['/', '\\']).next()?;
    let (_, extension) = name.rsplit_once('.')?;
    matches!(
        extension.to_ascii_lowercase().as_str(),
        "sh" | "bash"
            | "zsh"
            | "ksh"
            | "ps1"
            | "cmd"
            | "bat"
            | "service"
            | "conf"
            | "cfg"
            | "ini"
            | "xml"
            | "yaml"
            | "yml"
            | "toml"
            | "properties"
    )
    .then_some((literal, origin))
}

fn other_write<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    requested: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    if requested.kind() != "method_invocation" {
        return None;
    }
    let owner = requested.child_by_field_name("object")?;
    match java.field(requested, "name")? {
        "fromString" if jdk::standard_receiver(java, types, owner, MODES) => {
            let (literal, origin) = local_origin(java, one_argument(requested)?, false)?;
            let mode = jdk::literal(java, literal)?.as_bytes();
            (mode.len() == 9
                && mode[7] == b'w'
                && mode
                    .iter()
                    .zip(b"rwxrwxrwx")
                    .all(|(&bit, &expected)| bit == b'-' || bit == expected))
            .then_some((literal, origin))
        }
        "of" if [SET, ENUM_SET]
            .iter()
            .any(|expected| jdk::standard_receiver(java, types, owner, expected)) =>
        {
            let mut other_write = None;
            let mut unique = BTreeSet::new();
            for flag in arguments(requested)? {
                let value = java.field(flag, "field")?;
                if flag.kind() != "field_access"
                    || !jdk::standard_receiver(
                        java,
                        types,
                        flag.child_by_field_name("object")?,
                        PERMISSION,
                    )
                    || !matches!(
                        value,
                        "OWNER_READ"
                            | "OWNER_WRITE"
                            | "OWNER_EXECUTE"
                            | "GROUP_READ"
                            | "GROUP_WRITE"
                            | "GROUP_EXECUTE"
                            | "OTHERS_READ"
                            | "OTHERS_WRITE"
                            | "OTHERS_EXECUTE"
                    )
                    || !unique.insert(value)
                {
                    return None;
                }
                if value == "OTHERS_WRITE" {
                    other_write = Some(flag);
                }
            }
            Some((other_write?, None))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_other_write_on_stable_script_or_config_permissions() {
        let root = tempfile::tempdir().unwrap();
        let path = "FilePermissions.java";
        let source = r#"import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
class FilePermissions {
    void apply(String dynamic) throws Exception {
        Files.setPosixFilePermissions(Path.of("init.sh"), PosixFilePermissions.fromString("rw-rw-rw-"));
        var permissions = EnumSet.of(PosixFilePermission.OWNER_WRITE, PosixFilePermission.OTHERS_WRITE);
        Files.setPosixFilePermissions(Path.of("settings.xml"), permissions);
        var changed = EnumSet.of(PosixFilePermission.OTHERS_WRITE);
        changed.remove(PosixFilePermission.OTHERS_WRITE);
        Files.setPosixFilePermissions(Path.of("another.sh"), changed);
        Files.setPosixFilePermissions(Path.of("owner-only.sh"), PosixFilePermissions.fromString("rw-rw-r--"));
        Files.setPosixFilePermissions(Path.of("shared-cache.dat"), PosixFilePermissions.fromString("rw-rw-rw-"));
        Files.setPosixFilePermissions(Path.of("dynamic.sh"), PosixFilePermissions.fromString(dynamic));
    }
}
"#;
        std::fs::write(root.path().join(path), source).unwrap();
        let actual: Vec<_> = super::super::run(root.path(), &[path.into()])
            .into_iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        let lines: Vec<_> = actual
            .iter()
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [8, 10]);
        assert!(actual[1]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|location| location.range.start_line == 9));
    }
}
