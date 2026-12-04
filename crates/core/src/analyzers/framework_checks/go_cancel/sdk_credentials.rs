use autoreview_schema::AgentFinding;

use super::super::super::sensitive_excerpts::SensitiveExcerpts;
use super::super::{children, descendants, sdk_credentials, Rule};
use super::package::{local_names, ordinary_children, package_alias, File};
use super::package_calls::selector;
use super::values::{expression, single_child, string};

pub(in crate::analyzers::framework_checks) const GO_SDK: Rule = Rule {
    id: "go-provider-sdk-literal-credential",
    ..sdk_credentials::PYTHON
};

pub(in crate::analyzers::framework_checks) const GO_ASSIGNMENT: Rule = Rule {
    id: "go-provider-literal-credential-assignment",
    title: "An assignment contains a hardcoded AI provider credential",
    ..GO_SDK
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provider {
    Anthropic,
    Google,
    OpenAi,
    HuggingFace,
}

impl Provider {
    fn literal(value: &str, in_sdk: bool) -> Option<Self> {
        let (provider, body, minimum, punctuation) =
            if let Some(body) = value.strip_prefix("sk-ant-api03-") {
                (Self::Anthropic, body, if in_sdk { 16 } else { 20 }, true)
            } else if let Some(body) = value.strip_prefix("sk-ant-") {
                (Self::Anthropic, body, 20, true)
            } else if let Some(body) = value.strip_prefix("sk-proj-") {
                (Self::OpenAi, body, 20, true)
            } else if let Some(body) = value.strip_prefix("sk-") {
                (Self::OpenAi, body, if in_sdk { 16 } else { 20 }, false)
            } else if let Some(body) = value.strip_prefix("AIza") {
                (Self::Google, body, 30, true)
            } else {
                (Self::HuggingFace, value.strip_prefix("hf_")?, 20, false)
            };
        (body.len() >= minimum && sdk_credentials::key_body(body, punctuation)).then_some(provider)
    }
}

pub(super) fn findings(file: &File, sensitive: &mut SensitiveExcerpts) -> Vec<AgentFinding> {
    let source = &file.source;
    let mut findings = Vec::new();
    let bindings = [
        (
            "github.com/anthropics/anthropic-sdk-go/option",
            "option",
            "WithAPIKey",
            Provider::Anthropic,
        ),
        (
            "google.golang.org/api/option",
            "option",
            "WithAPIKey",
            Provider::Google,
        ),
        (
            "github.com/sashabaranov/go-openai",
            "openai",
            "NewClient",
            Provider::OpenAi,
        ),
        (
            "github.com/openai/openai-go/option",
            "option",
            "WithAPIKey",
            Provider::OpenAi,
        ),
        (
            "github.com/openai/openai-go/v2/option",
            "option",
            "WithAPIKey",
            Provider::OpenAi,
        ),
        (
            "github.com/openai/openai-go/v3/option",
            "option",
            "WithAPIKey",
            Provider::OpenAi,
        ),
    ];
    let imports: Vec<_> = bindings
        .into_iter()
        .filter_map(|(path, default, member, provider)| {
            Some((package_alias(file, path, default)?, member, provider))
        })
        .collect();

    for item in children(file.root()) {
        for assignment in descendants(item)
            .filter(|node| matches!(node.kind(), "short_var_declaration" | "var_spec"))
        {
            let Some(origin) = assignment
                .child_by_field_name(if assignment.kind() == "var_spec" {
                    "value"
                } else {
                    "right"
                })
                .and_then(single_child)
                .and_then(expression)
            else {
                continue;
            };
            if string(origin, source)
                .and_then(|value| Provider::literal(&value, false))
                .is_some()
            {
                findings.push(sdk_credentials::literal_finding(
                    &GO_ASSIGNMENT,
                    &file.path,
                    source,
                    assignment,
                    origin,
                    "Provider credential assignment",
                    sensitive,
                ));
            }
        }

        if imports.is_empty() {
            continue;
        }
        let locals = local_names(item, source);
        for call in descendants(item).filter(|node| node.kind() == "call_expression") {
            let Some((alias, member)) = call
                .child_by_field_name("function")
                .and_then(|node| selector(node, source))
            else {
                continue;
            };
            let mut matches = imports
                .iter()
                .filter(|(package, name, _)| *package == alias && *name == member);
            let Some((_, _, provider)) = matches.next() else {
                continue;
            };
            if matches.next().is_some() || locals.contains(alias) {
                continue;
            }
            let Some(origin) = call
                .child_by_field_name("arguments")
                .and_then(|args| {
                    let mut values = ordinary_children(args);
                    let first = values.next()?;
                    values.next().is_none().then_some(first)
                })
                .and_then(expression)
            else {
                continue;
            };
            if string(origin, source).and_then(|value| Provider::literal(&value, true))
                == Some(*provider)
            {
                findings.push(sdk_credentials::finding(
                    &GO_SDK, &file.path, source, call, origin, sensitive,
                ));
            }
        }
    }
    findings
}
