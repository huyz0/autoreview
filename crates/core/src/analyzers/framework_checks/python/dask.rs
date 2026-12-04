use tree_sitter::Node;

use super::arguments::{argument_at, static_value, Argument};
use super::{calls, location, AgentFinding, PythonBindings, Rule};

pub(super) const ENCRYPTION_DISABLED: Rule = Rule {
    id: "python-dask-security-encryption-disabled",
    category: "security",
    subcategories: &["network.tls"],
    title: "Dask Distributed explicitly disables required encryption",
    message: "Set require_encryption=True where the repository requires encrypted Dask transport.",
    reference: "https://distributed.dask.org/en/stable/tls.html",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let callee = call.child_by_field_name("function")?;
    let target = file.bindings.resolve_aliases(callee)?;
    if !matches!(
        target.name.as_str(),
        "distributed.Security" | "distributed.security.Security"
    ) || calls::local_module(file.project, file.path, &target.name)
    {
        return None;
    }
    let import = target.import?;
    let Argument::Value(argument) = argument_at(call, 0, "require_encryption", file.source)? else {
        return None;
    };
    let (value, declarations) = static_value(&file.bindings, argument);
    (value.kind() == "false").then(|| {
        let related = declarations
            .into_iter()
            .chain([import])
            .map(|node| location(file.path, node, file.source))
            .collect();
        ENCRYPTION_DISABLED.finding(location(file.path, argument, file.source), related)
    })
}

#[cfg(test)]
mod tests {
    use autoreview_langsupport::{parser_for, Language};
    use autoreview_schema::artifact_config::ArtifactChecksConfig;

    use super::ENCRYPTION_DISABLED;

    #[test]
    fn dask_encryption_resolves_prior_import_only_in_its_suite() {
        let source = r#"if cluster_enabled:
    from distributed.security import Security
    Security(require_encryption=False)
    Security(require_encryption=True)
    def deferred():
        return Security(require_encryption=False)
else:
    Security(require_encryption=False)
Security(require_encryption=False)

if backup_enabled:
    from distributed.security import Security as BackupSecurity
    BackupSecurity = custom_security
    BackupSecurity(require_encryption=False)
"#;
        let directory = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::Python)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        for enabled in [false, true] {
            let config = ArtifactChecksConfig {
                dask_security_encryption: enabled,
                ..Default::default()
            };
            let findings = super::super::inspect_with_config(
                directory.path(),
                "cluster.py",
                source,
                tree.root_node(),
                &config,
                &mut Default::default(),
            );
            let lines: Vec<_> = findings
                .iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(ENCRYPTION_DISABLED.id))
                .map(|finding| finding.location.range.start_line)
                .collect();
            assert_eq!(lines, if enabled { &[3][..] } else { &[] });
        }
    }
}
