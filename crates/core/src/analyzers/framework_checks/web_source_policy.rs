use std::path::Path;

use autoreview_schema::{
    artifact_config::ArtifactChecksConfig, AgentFinding, AnalysisCoverageIssue,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::{
    aws_cdk, children, descendants, location,
    node_security::aead,
    node_tls::sequelize,
    web::{
        self,
        ambient::{Ambient, Environment},
        node_calls::{literal_property, unparenthesized, BindingWrites, NodeCalls},
    },
    Rule,
};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(super) const DIALOG_SETTING: &str = "artifactChecks.browserNoNativeDialogPaths";
pub(super) const JSX_SETTING: &str = "artifactChecks.jsxNoPropSpreadPaths";
pub(super) const ARGON2_SETTING: &str = "artifactChecks.argon2idRequiredPaths";

pub(super) const DIALOG: Rule = Rule {
    id: "browser-native-dialog-disallowed",
    category: "correctness",
    subcategories: &["ui.interaction"],
    title: "Native browser dialog is disallowed on this surface",
    message: "Use the application's dialog or notification component on this surface.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/API/Window/alert",
};

pub(super) const JSX_SPREAD: Rule = Rule {
    id: "jsx-prop-spread-disallowed",
    category: "correctness",
    subcategories: &["ui.component-interface"],
    title: "JSX prop spread is disallowed on this surface",
    message: "Pass the supported props explicitly on this surface.",
    reference: "https://github.com/jsx-eslint/eslint-plugin-react/blob/master/docs/rules/jsx-props-no-spreading.md",
};

pub(super) const ARGON2_TYPE: Rule = Rule {
    id: "node-argon2id-required",
    category: "security",
    subcategories: &["cryptography.password-hashing"],
    title: "Password hashing selects a non-Argon2id variant",
    message: "Select Argon2id for password hashes covered by the repository policy.",
    reference: "https://github.com/ranisalt/node-argon2#usage",
};

pub(super) fn run(
    project: &Path,
    paths: &[String],
    config: &ArtifactChecksConfig,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    if config.browser_no_native_dialog_paths.is_empty()
        && config.jsx_no_prop_spread_paths.is_empty()
        && config.argon2id_required_paths.is_empty()
        && config.sequelize_explicit_postgres_tls_paths.is_empty()
        && config.node_gcm_explicit_tag_length_paths.is_empty()
        && config.aws_cdk_bucket_explicit_encryption_paths.is_empty()
        && config.aws_cdk_codebuild_no_badge_paths.is_empty()
    {
        return Vec::new();
    }
    let dialog_paths = scope(
        &config.browser_no_native_dialog_paths,
        DIALOG_SETTING,
        &DIALOG,
        coverage,
    );
    let jsx_paths = scope(
        &config.jsx_no_prop_spread_paths,
        JSX_SETTING,
        &JSX_SPREAD,
        coverage,
    );
    let argon2_paths = scope(
        &config.argon2id_required_paths,
        ARGON2_SETTING,
        &ARGON2_TYPE,
        coverage,
    );
    let sequelize_paths = scope(
        &config.sequelize_explicit_postgres_tls_paths,
        sequelize::EXPLICIT_SETTING,
        &sequelize::EXPLICIT,
        coverage,
    );
    let gcm_paths = scope(
        &config.node_gcm_explicit_tag_length_paths,
        aead::TAG_LENGTH_SETTING,
        &aead::EXPLICIT_TAG_LENGTH,
        coverage,
    );
    let bucket_paths = scope(
        &config.aws_cdk_bucket_explicit_encryption_paths,
        aws_cdk::EXPLICIT_BUCKET_ENCRYPTION_SETTING,
        &aws_cdk::EXPLICIT_BUCKET_ENCRYPTION,
        coverage,
    );
    let codebuild_paths = scope(
        &config.aws_cdk_codebuild_no_badge_paths,
        aws_cdk::CODEBUILD_BADGE_SETTING,
        &aws_cdk::CODEBUILD_BADGE,
        coverage,
    );
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| {
            dialog_paths.is_match(path)
                || jsx_paths.is_match(path)
                || argon2_paths.is_match(path)
                || sequelize_paths.is_match(path)
                || gcm_paths.is_match(path)
                || bucket_paths.is_match(path)
                || codebuild_paths.is_match(path)
        })
        .cloned()
        .collect();
    web::run(project, &selected, |path, source, root| {
        let mut findings = Vec::new();
        if dialog_paths.is_match(path) {
            findings.extend(dialogs(path, source, root));
        }
        if jsx_paths.is_match(path) {
            findings.extend(prop_spreads(path, source, root));
        }
        if argon2_paths.is_match(path) && source.contains("argon2") {
            findings.extend(argon2_variants(path, source, root));
        }
        if sequelize_paths.is_match(path) {
            findings.extend(sequelize::inspect_explicit_tls(project, path, source, root));
        }
        if gcm_paths.is_match(path) {
            findings.extend(aead::inspect_tag_length(path, source, root));
        }
        let encryption = bucket_paths.is_match(path);
        let badge = codebuild_paths.is_match(path);
        if encryption || badge {
            findings.extend(aws_cdk::inspect_policy(path, source, root, encryption, badge));
        }
        findings
    })
}

fn scope(
    paths: &[String],
    setting: &str,
    rule: &Rule,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> GlobSet {
    compile_policy_paths(paths).unwrap_or_else(|error| {
        coverage.push(AnalysisCoverageIssue {
            analyzer: "autoreview-frameworks".into(),
            reason: "invalid_policy_glob".into(),
            scope: "rule".into(),
            path: Some(".autoreview/config.yaml".into()),
            line: None,
            rule: Some(rule.id.into()),
            detail: format!("Could not apply {setting}: {error}"),
        });
        GlobSet::empty()
    })
}

fn dialogs(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[]);
    let ambient = Ambient::new(root, &calls, source, &writes, Environment::Browser);
    descendants(root)
        .filter(|node| node.kind() == "call_expression" && !node.has_error())
        .filter_map(|call| {
            let callee = call.child_by_field_name("function")?;
            let method = ambient.name(callee)?;
            let max_args = match method {
                "alert" | "confirm" => 1,
                "prompt" => 2,
                _ => return None,
            };
            if std::iter::successors(call.parent(), Node::parent)
                .any(|parent| parent.kind() == "with_statement")
            {
                return None;
            }
            let args = children(call.child_by_field_name("arguments")?)
                .filter(|argument| !argument.is_extra());
            let mut count = 0;
            for argument in args {
                count += 1;
                if count > max_args || argument.kind() == "spread_element" {
                    return None;
                }
            }
            let mut site = location(path, call, source);
            site.snippet = format!("Native browser {method} dialog");
            Some(DIALOG.finding(site, Vec::new()))
        })
        .collect()
}

fn prop_spreads(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    descendants(root)
        .filter(|node| {
            matches!(
                node.kind(),
                "jsx_opening_element" | "jsx_self_closing_element"
            ) && !node.has_error()
        })
        .flat_map(children)
        .filter(|attribute| attribute.kind() == "jsx_expression")
        .flat_map(children)
        .filter(|expression| expression.kind() == "spread_element")
        .filter_map(|spread| {
            let operand = children(spread).find(|node| !node.is_extra())?;
            Some(JSX_SPREAD.finding(location(path, operand, source), Vec::new()))
        })
        .collect()
}

fn argon2_variants(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    const MODULES: &[&str] = &["argon2"];

    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    descendants(root)
        .filter(|call| call.kind() == "call_expression" && !call.has_error())
        .filter_map(|call| {
            if calls.stable_api_method(call, MODULES, &writes) != Some(("argon2", "hash")) {
                return None;
            }
            let mut arguments =
                children(call.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
            if arguments.next()?.kind() == "spread_element" {
                return None;
            }
            let mut options = unparenthesized(arguments.next()?)?;
            if options.kind() == "identifier" {
                options = unparenthesized(calls.single_use_const_initializer(options)?)?;
            }
            let variant = unparenthesized(literal_property(options, "type", source)??)?;
            let (_, name) = calls.stable_api_reference(variant, MODULES, &writes)?;
            if !matches!(name, "argon2i" | "argon2d") {
                return None;
            }
            let callee = call.child_by_field_name("function")?;
            let anchor = callee.child_by_field_name("property").unwrap_or(callee);
            let mut site = location(path, anchor, source);
            site.snippet = format!("argon2.hash selects {name}");
            Some(ARGON2_TYPE.finding(site, Vec::new()))
        })
        .collect()
}
