use tree_sitter::Node;

use super::arguments::{call_arguments, plain_string};
use super::{AgentFinding, PythonBindings, Rule, location};

pub(super) const RULE: Rule = Rule {
    id: "python-pymongo-obsolete-auth-mechanism",
    category: "security",
    subcategories: &["credentials.authentication"],
    title: "PyMongo selects the obsolete MONGODB-CR mechanism",
    message: "MONGODB-CR is obsolete and unsupported by current MongoDB servers. Choose a mechanism supported by both the server and driver, and verify credential compatibility before changing it.",
    reference: "https://www.mongodb.com/docs/manual/core/security-scram/",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let callee = call.child_by_field_name("function")?;
    let target = file.bindings.resolve_aliases(callee)?;
    if target.name != "pymongo.MongoClient" || target.import.is_none() {
        return None;
    }
    let (_, keywords) = call_arguments(file.source, call)?;
    let mechanism = keywords.get("authMechanism")?;
    if plain_string(*mechanism, file.source)? != "MONGODB-CR" {
        return None;
    }
    let mut finding = RULE.finding(
        location(file.path, *mechanism, file.source),
        target
            .import
            .map(|statement| vec![location(file.path, statement, file.source)])
            .unwrap_or_default(),
    );
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-477"]));
    }
    Some(finding)
}
