use std::{collections::HashMap, path::Path};

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::names::{identifier, Names};
use super::{children, descendants, expression_field, is_trivia, location, text, Rule};

const NAMESPACE: &str = "Microsoft.IdentityModel.Tokens";
const PARAMETERS: &[&str] = &["TokenValidationParameters"];

const LIFETIME: Rule = Rule {
    id: "csharp-identitymodel-token-expiration-check-disabled",
    category: "security",
    subcategories: &["authentication.token-validation"],
    title: "IdentityModel default lifetime validation is explicitly disabled",
    message: "Validate token lifetimes and require an expiration claim when these parameters are used for authentication.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.tokens.tokenvalidationparameters.validatelifetime",
};

const EXPIRATION: Rule = Rule {
    title: "IdentityModel permits tokens without an expiration claim",
    message: "Require an expiration claim in tokens used for authentication.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.tokens.tokenvalidationparameters.requireexpirationtime",
    ..LIFETIME
};

const SIGNED: Rule = Rule {
    id: "csharp-identitymodel-signed-token-requirement-disabled",
    title: "IdentityModel token validation allows unsigned tokens",
    message: "Require signed tokens and configure trusted issuer keys when these parameters are used for authentication.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.tokens.tokenvalidationparameters.requiresignedtokens",
    ..LIFETIME
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] = [&LIFETIME, &SIGNED];

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("TokenValidationParameters")
        || !source.contains("false")
        || ![
            "ValidateLifetime",
            "RequireExpirationTime",
            "RequireSignedTokens",
        ]
        .iter()
        .any(|field| source.contains(field))
    {
        return Vec::new();
    }
    let names = Names::in_directory(NAMESPACE, workspace, Path::new(path), tree, source);
    let mut findings = Vec::new();
    for creation in descendants(tree).filter(|node| node.kind() == "object_creation_expression") {
        let Some(ty) = names.new_type(creation, source, PARAMETERS) else {
            continue;
        };
        let Some(init) = creation.child_by_field_name("initializer") else {
            continue;
        };
        let Some(properties) = initializer_properties(init, source) else {
            continue;
        };
        let expiration = if properties.contains_key("LifetimeValidator") {
            None
        } else {
            [
                ("ValidateLifetime", &LIFETIME),
                ("RequireExpirationTime", &EXPIRATION),
            ]
            .into_iter()
            .find_map(|(name, rule)| disabled(&properties, name, source).map(|hit| (rule, hit)))
        };
        let signing = if properties.contains_key("SignatureValidator")
            || properties.contains_key("SignatureValidatorUsingConfiguration")
        {
            None
        } else {
            disabled(&properties, "RequireSignedTokens", source).map(|hit| (&SIGNED, hit))
        };
        for (rule, assignment) in [expiration, signing].into_iter().flatten() {
            findings.push(rule.finding(
                location(path, assignment, source),
                vec![location(path, ty, source)],
            ));
        }
    }
    findings
}

pub(super) fn initializer_properties<'tree, 'source>(
    init: Node<'tree>,
    source: &'source str,
) -> Option<HashMap<&'source str, (Node<'tree>, Node<'tree>)>> {
    let mut properties = HashMap::new();
    for property in children(init).filter(|node| !is_trivia(node)) {
        if property.kind() != "assignment_expression"
            || property.child_by_field_name("operator")?.kind() != "="
        {
            return None;
        }
        let key = property.child_by_field_name("left")?;
        if key.kind() != "identifier" {
            return None;
        }
        let value = expression_field(property, "right")?;
        if properties
            .insert(identifier(key, source), (property, value))
            .is_some()
        {
            return None;
        }
    }
    Some(properties)
}

fn disabled<'tree>(
    properties: &HashMap<&str, (Node<'tree>, Node<'tree>)>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let &(property, value) = properties.get(name)?;
    (value.kind() == "boolean_literal" && text(value, source) == "false").then_some(property)
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn reports_literal_policy_changes_and_abstains_for_custom_validators() {
        let source = r#"using Microsoft.IdentityModel.Tokens;
class Example {
    void Configure() {
        var settings = new TokenValidationParameters {
            RequireExpirationTime = false,
            RequireSignedTokens = (false),
        };
        var modified = new global::Microsoft.IdentityModel.Tokens.TokenValidationParameters {
            ValidateLifetime = false,
            LifetimeValidator = CheckLifetime,
            RequireSignedTokens = false,
            SignatureValidatorUsingConfiguration = CheckSignature,
        };
        var dynamicPolicy = new TokenValidationParameters { ValidateLifetime = value };
    }
}"#;
        let root = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let hits: Vec<_> = inspect(root.path(), "Auth.cs", source, tree.root_node())
            .into_iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.unwrap(),
                )
            })
            .collect();
        assert_eq!(
            hits,
            [(5, EXPIRATION.id.to_owned()), (6, SIGNED.id.to_owned())]
        );
    }
}
