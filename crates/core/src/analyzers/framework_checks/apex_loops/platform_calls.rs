use std::ops::Range;
use std::path::PathBuf;

use tree_sitter::Node;

use super::{children, descendants, text, Rule, DML, METERED_CALL, SOQL, SOSL};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::analyzers::framework_checks) enum Owner {
    Approval,
    Blob,
    Crypto,
    Database,
    Exception,
    Http,
    HttpRequest,
    Messaging,
    Search,
    System,
}

impl Owner {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "approval" => Self::Approval,
            "blob" => Self::Blob,
            "crypto" => Self::Crypto,
            "database" => Self::Database,
            "exception" => Self::Exception,
            "http" => Self::Http,
            "httprequest" => Self::HttpRequest,
            "messaging" => Self::Messaging,
            "search" => Self::Search,
            "system" => Self::System,
            _ => return None,
        })
    }
}

pub(in crate::analyzers::framework_checks) struct PlatformCalls {
    sibling_types: Vec<Owner>,
    shadows: Vec<Shadow>,
}

struct Shadow {
    owner: Owner,
    scope: Range<usize>,
    is_type: bool,
}

impl PlatformCalls {
    pub(super) fn new(path: PathBuf, root: Node<'_>, source: &str) -> Self {
        let sibling_types = path
            .parent()
            .and_then(|directory| directory.read_dir().ok())
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let sibling = entry.path();
                if sibling == path
                    || !entry.file_type().ok()?.is_file()
                    || !sibling.extension()?.to_str()?.eq_ignore_ascii_case("cls")
                {
                    return None;
                }
                Owner::from_name(sibling.file_stem()?.to_str()?)
            })
            .collect();
        let shadows = descendants(root)
            .filter_map(|node| {
                let (name, scope) = shadow_scope(node)?;
                Some(Shadow {
                    owner: Owner::from_name(text(name, source))?,
                    scope,
                    is_type: matches!(
                        node.kind(),
                        "class_declaration" | "interface_declaration" | "enum_declaration"
                    ),
                })
            })
            .collect();
        Self {
            sibling_types,
            shadows,
        }
    }

    pub(super) fn classify(
        &self,
        call: Node<'_>,
        source: &str,
    ) -> Option<(&'static Rule, &'static str)> {
        let owner = self.call_owner(call, source)?;
        let method = text(call.child_by_field_name("name")?, source).to_ascii_lowercase();
        let arity = children(call.child_by_field_name("arguments")?)
            .filter(|argument| !argument.is_extra())
            .count();
        platform_operation(owner, &method, arity)
    }

    pub(in crate::analyzers::framework_checks) fn call_owner(
        &self,
        call: Node<'_>,
        source: &str,
    ) -> Option<Owner> {
        if children(call).any(|node| node.kind() == "safe_navigation_operator") {
            return None;
        }
        let receiver = call.child_by_field_name("object")?;
        match receiver.kind() {
            "identifier" => {
                let owner = Owner::from_name(text(receiver, source))?;
                (!self.is_shadowed(owner, receiver.start_byte(), false)).then_some(owner)
            }
            "field_access" => {
                let namespace = receiver.child_by_field_name("object")?;
                if namespace.kind() != "identifier"
                    || Owner::from_name(text(namespace, source)) != Some(Owner::System)
                    || self.is_shadowed(Owner::System, namespace.start_byte(), false)
                    || children(receiver).any(|node| node.kind() == "safe_navigation_operator")
                {
                    return None;
                }
                Owner::from_name(text(receiver.child_by_field_name("field")?, source))
            }
            _ => None,
        }
    }

    pub(in crate::analyzers::framework_checks) fn type_owner(
        &self,
        kind: Node<'_>,
        source: &str,
    ) -> Option<Owner> {
        match kind.kind() {
            "type_identifier" => {
                let owner = Owner::from_name(text(kind, source))?;
                (!self.is_shadowed(owner, kind.start_byte(), true)).then_some(owner)
            }
            "scoped_type_identifier" => {
                let (namespace, name) = text(kind, source).split_once('.')?;
                if !namespace.trim().eq_ignore_ascii_case("System")
                    || self.is_shadowed(Owner::System, kind.start_byte(), true)
                {
                    return None;
                }
                Owner::from_name(name.trim())
            }
            _ => None,
        }
    }

    fn is_shadowed(&self, owner: Owner, offset: usize, types_only: bool) -> bool {
        self.sibling_types.contains(&owner)
            || self.shadows.iter().any(|shadow| {
                shadow.owner == owner
                    && (!types_only || shadow.is_type)
                    && shadow.scope.contains(&offset)
            })
    }
}

fn platform_operation(
    owner: Owner,
    method: &str,
    arity: usize,
) -> Option<(&'static Rule, &'static str)> {
    Some(match (owner, method, arity) {
        (Owner::Database, "insert" | "update" | "delete", 1..=3)
        | (Owner::Database, "upsert", 1..=4) => (&DML, "Salesforce Database DML call"),
        (Owner::Database, "query" | "countquery" | "getquerylocator", 1..=2)
        | (
            Owner::Database,
            "querywithbinds" | "countquerywithbinds" | "getquerylocatorwithbinds",
            3,
        ) => (&SOQL, "Salesforce Database SOQL call"),
        (Owner::Search, "query", 1) => (&SOSL, "Salesforce Search SOSL call"),
        (Owner::Messaging, "sendemail", 1..=2) => (&METERED_CALL, "Salesforce email submission"),
        (Owner::Approval, "process" | "lock" | "unlock", 1..=2) => {
            (&METERED_CALL, "Salesforce approval operation")
        }
        (Owner::System, "enqueuejob", 1..=2)
        | (Owner::System, "schedule", 3)
        | (Owner::System, "schedulebatch", 3..=4) => (&METERED_CALL, "Salesforce async submission"),
        _ => return None,
    })
}

fn shadow_scope(node: Node<'_>) -> Option<(Node<'_>, Range<usize>)> {
    let name = node.child_by_field_name("name")?;
    let scope = match node.kind() {
        "class_declaration" | "interface_declaration" | "enum_declaration" => {
            node.parent()?.byte_range()
        }
        "formal_parameter" => {
            let parent = node.parent()?;
            let owner = if parent.kind() == "formal_parameters" {
                parent.parent()?
            } else {
                parent
            };
            owner.child_by_field_name("body")?.byte_range()
        }
        "enhanced_for_statement" => node.child_by_field_name("body")?.byte_range(),
        "variable_declarator" => {
            let declaration = node.parent()?;
            let owner = declaration.parent()?;
            match declaration.kind() {
                "field_declaration" | "constant_declaration" => owner.byte_range(),
                "local_variable_declaration" => name.start_byte()..owner.end_byte(),
                _ => return None,
            }
        }
        _ => return None,
    };
    Some((name, scope))
}

#[cfg(test)]
mod tests {
    use super::super::run;
    use super::{DML, METERED_CALL, SOQL, SOSL};

    #[test]
    fn uses_platform_receiver_and_repeated_execution_together() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("Search.cls"),
            "public class Search { public static void query(String q) {} }",
        )
        .unwrap();
        let source = r#"public class Operations {
    private class LocalEmail {
        public void sendEmail(String message) {}
    }
    private class LocalDatabase {
        public void update(Account row) {}
    }
    private class Owner {
        public LocalDatabase Database;
    }
    public static void work(List<Account> records, Owner owner) {
        for (Account record : records) {
            database.UPDATE(record, false); // expect dml
            Database.queryWithBinds('SELECT Id FROM Account WHERE Id = :id',
                new Map<String, Object>{'id' => record.Id}, AccessLevel.USER_MODE); // query args
            Search.query('custom search'); // sibling class
            System.Search.query('FIND {account}'); // expect sosl
            if (record.Id != null) {
                LocalEmail Messaging = new LocalEmail();
                Messaging.sendEmail('custom'); // local class instance
            }
            Messaging.sendEmail(new Messaging.SingleEmailMessage[]{}); // expect metered
            System.enqueueJob(); // wrong arity
            owner.Database.update(record); // instance member
        }
        System.schedule('job', '0 0 0 1 1 ?', new MyJob()); // once
        for (Integer i = 0; i < 0 && Database.countQuery('SELECT COUNT() FROM Account') > 0; i++) {}
    }
    public static void email(LocalEmail Messaging, List<String> labels) {
        for (String label : labels) {
            Messaging.sendEmail(label); // parameter
        }
    }
}"#;
        std::fs::write(root.path().join("Operations.cls"), source).unwrap();
        let mut coverage = Vec::new();
        let results = run(
            root.path(),
            &["Operations.cls".into()],
            &autoreview_schema::artifact_config::ArtifactChecksConfig::default(),
            &mut coverage,
        );
        assert!(coverage.is_empty(), "{coverage:?}");
        let expect_line = |needle| {
            source
                .lines()
                .position(|line| line.contains(needle))
                .unwrap() as u32
                + 1
        };
        let findings: Vec<_> = results
            .iter()
            .map(|hit| {
                (
                    hit.source.rule_id.as_deref().unwrap(),
                    hit.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            findings,
            [
                (DML.id, expect_line("// expect dml")),
                (SOQL.id, expect_line("queryWithBinds")),
                (SOSL.id, expect_line("// expect sosl")),
                (METERED_CALL.id, expect_line("// expect metered")),
            ]
        );
    }
}
