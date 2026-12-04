use std::path::Path;

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, ArtifactChecksConfig};
use globset::GlobSet;
use tree_sitter::Node;

use super::super::artifact_policy::{compile_policy_paths, read_snapshot_file};
use super::php_laravel::{effective_entry, expression, literal_false, literal_string};
use super::{children, location, text, Rule};

pub(super) const CSRF_SETTING: &str = "artifactChecks.symfonyCsrfConfigPaths";
pub(super) const CORS_SETTING: &str = "artifactChecks.symfonyPrivateCorsPaths";

pub(super) const CSRF: Rule = Rule {
    id: "php-symfony-production-csrf-disabled",
    category: "security",
    subcategories: &["auth.csrf"],
    title: "Selected Symfony framework configuration disables CSRF protection",
    message: "Keep CSRF protection enabled in the selected browser application configuration.",
    reference: "https://symfony.com/doc/current/security/csrf.html",
};

pub(super) const CORS: Rule = Rule {
    id: "php-symfony-private-response-wildcard-origin",
    subcategories: &["web.cors"],
    title: "Selected Symfony response permits any CORS origin",
    message: "Set the allowed origin from the approved origins for this private response.",
    reference: "https://symfony.com/doc/current/components/http_foundation.html",
    ..CSRF
};

const CONTAINER: &str =
    r"Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator";
const RESPONSE: &str = r"Symfony\Component\HttpFoundation\Response";

pub(super) struct Policy {
    csrf: GlobSet,
    cors: GlobSet,
}

impl Policy {
    pub(super) fn compile(
        config: &ArtifactChecksConfig,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        let mut compile = |paths: &[String], rule: &Rule, setting: &str| {
            compile_policy_paths(paths).unwrap_or_else(|error| {
                coverage.push(AnalysisCoverageIssue {
                    analyzer: "autoreview-frameworks".into(),
                    reason: "invalid_policy_glob".into(),
                    scope: "rule".into(),
                    path: Some(".autoreview/config.yaml".into()),
                    line: None,
                    rule: Some(rule.id.into()),
                    detail: format!("{setting} contains an invalid path glob ({error})."),
                });
                GlobSet::empty()
            })
        };
        Self {
            csrf: compile(&config.symfony_csrf_config_paths, &CSRF, CSRF_SETTING),
            cors: compile(&config.symfony_private_cors_paths, &CORS, CORS_SETTING),
        }
    }
}

pub(super) fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    program: Node<'_>,
    policy: &Policy,
) -> Vec<AgentFinding> {
    let csrf = policy.csrf.is_match(path);
    let cors = policy.cors.is_match(path);
    if !csrf && !cors {
        return Vec::new();
    }
    let Some(manifest) = composer_requirements(root, path) else {
        return Vec::new();
    };
    let has_package = |name| {
        manifest
            .get("require")
            .and_then(|entries| entries.get(name))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|version| !version.trim().is_empty())
    };
    let php = Php { source, program };
    let mut findings = Vec::new();
    if csrf && has_package("symfony/framework-bundle") && has_package("symfony/security-csrf") {
        if let Some((site, extension)) = csrf_disabled(&php) {
            findings.push(CSRF.finding(
                location(path, site, source),
                vec![location(path, extension, source)],
            ));
        }
    }
    if cors && has_package("symfony/http-foundation") {
        findings.extend(
            children(program)
                .filter(|node| node.kind() == "function_definition")
                .filter_map(|function| {
                    let (site, returned) = wildcard_response(&php, function)?;
                    Some(CORS.finding(
                        location(path, site, source),
                        vec![location(path, returned, source)],
                    ))
                }),
        );
    }
    findings
}

fn composer_requirements(root: &Path, path: &str) -> Option<serde_json::Value> {
    let directory = Path::new(path).parent()?;
    let project = root.canonicalize().ok()?;
    let manifest = directory
        .ancestors()
        .map(|directory| directory.join("composer.json"))
        .find(|candidate| project.join(candidate).symlink_metadata().is_ok())?;
    serde_json::from_str(&read_snapshot_file(&project, &manifest)?).ok()
}

struct Php<'source, 'tree> {
    source: &'source str,
    program: Node<'tree>,
}

impl<'tree> Php<'_, 'tree> {
    fn resolves(&self, class: Node<'tree>, qualified: &str) -> bool {
        let name = text(class, self.source);
        if let Some(full) = name.strip_prefix('\\') {
            return full.eq_ignore_ascii_case(qualified);
        }
        let mut imports = children(self.program)
            .filter(|node| node.kind() == "namespace_use_declaration")
            .flat_map(children)
            .filter(|node| {
                node.kind() == "namespace_use_clause" && node.child_by_field_name("type").is_none()
            })
            .filter_map(|clause| {
                let target = children(clause).find(|node| !node.is_extra())?;
                let full = text(target, self.source).trim_start_matches('\\');
                let alias = clause
                    .child_by_field_name("alias")
                    .map(|node| text(node, self.source))
                    .or_else(|| full.rsplit('\\').next())?;
                alias.eq_ignore_ascii_case(name).then_some(full)
            });
        imports
            .next()
            .is_some_and(|target| target.eq_ignore_ascii_case(qualified))
            && imports.next().is_none()
    }

    fn entry(
        &self,
        array: Node<'tree>,
        matches_key: &impl Fn(&str) -> bool,
    ) -> Option<Option<(Node<'tree>, Node<'tree>)>> {
        (array.kind() == "array_creation_expression")
            .then(|| effective_entry(array, matches_key, self.source, false, 12))?
    }

    fn variable_matches(&self, var: Node<'tree>, expected: Node<'tree>) -> bool {
        var.kind() == "variable_name" && text(var, self.source) == text(expected, self.source)
    }

    fn member_call(
        &self,
        call: Node<'tree>,
        name: &str,
    ) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
        if call.kind() != "member_call_expression"
            || !text(call.child_by_field_name("name")?, self.source).eq_ignore_ascii_case(name)
        {
            return None;
        }
        Some((
            call.child_by_field_name("object")?,
            arguments(call.child_by_field_name("arguments")?)?,
        ))
    }
}

fn csrf_disabled<'tree>(php: &Php<'_, 'tree>) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut program = children(php.program).filter(|node| {
        !node.is_extra() && !matches!(node.kind(), "php_tag" | "namespace_use_declaration")
    });
    let returned = program.next()?;
    if program.next().is_some() || returned.kind() != "return_statement" {
        return None;
    }
    let function = single_child(returned)?;
    if function.kind() != "anonymous_function" {
        return None;
    }
    let parameter = single_child(function.child_by_field_name("parameters")?)?;
    if !php.resolves(parameter.child_by_field_name("type")?, CONTAINER) {
        return None;
    }
    let call = single_child(single_child(function.child_by_field_name("body")?)?)?;
    let (owner, args) = php.member_call(call, "extension")?;
    let [framework, options] = args.as_slice() else {
        return None;
    };
    if !php.variable_matches(owner, parameter.child_by_field_name("name")?)
        || literal_string(*framework, php.source, 8).as_deref() != Some("framework")
        || php.entry(*options, &|name| name == "test")?.is_some()
    {
        return None;
    }
    let (mut site, mut value) = php.entry(*options, &|name| name == "csrf_protection")??;
    if value.kind() == "array_creation_expression" {
        (site, value) = php.entry(value, &|name| name == "enabled")??;
    }
    literal_false(value, php.source).then_some((site, call))
}

fn wildcard_response<'tree>(
    php: &Php<'_, 'tree>,
    function: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut statements = children(function.child_by_field_name("body")?)
        .filter(|node| !node.is_extra())
        .collect::<Vec<_>>();
    let returned = statements.pop()?;
    if returned.kind() != "return_statement" {
        return None;
    }
    let value = expression(single_child(returned)?)?;
    let (response, header_assign, writes, owner) = if value.kind() == "variable_name" {
        let (first, rest) = statements.split_first()?;
        let (assigned, response) = assignment(*first)?;
        if !php.variable_matches(value, assigned) {
            return None;
        }
        (response, None, rest, Some(assigned))
    } else {
        let binding = match statements.as_slice() {
            [] => None,
            [statement] => Some(assignment(*statement)?),
            _ => return None,
        };
        (value, binding, &[][..], None)
    };
    if response.kind() != "object_creation_expression" {
        return None;
    }
    let mut components = children(response).filter(|node| !node.is_extra());
    if !php.resolves(components.next()?, RESPONSE) {
        return None;
    }
    let args = arguments(components.next()?)?;
    if args.len() > 3 {
        return None;
    }
    let mut header = if let Some(headers) = args.get(2) {
        let mut headers = *headers;
        if headers.kind() == "variable_name" {
            let (name, initializer) = header_assign?;
            if !php.variable_matches(headers, name) {
                return None;
            }
            headers = initializer;
        }
        php.entry(headers, &origin_header)?
    } else {
        None
    };
    for write in writes {
        let call = single_child(*write)?;
        let (bag, args) = php.member_call(call, "set")?;
        if bag.kind() != "member_access_expression"
            || !php.variable_matches(bag.child_by_field_name("object")?, owner?)
            || text(bag.child_by_field_name("name")?, php.source) != "headers"
        {
            return None;
        }
        let [name, value] = args.as_slice() else {
            return None;
        };
        if origin_header(&literal_string(*name, php.source, 8)?) {
            header = Some((call, *value));
        }
    }
    let (setting, value) = header?;
    (literal_string(value, php.source, 8).as_deref() == Some("*")).then_some((setting, returned))
}

fn origin_header(name: &str) -> bool {
    name.replace('_', "-")
        .eq_ignore_ascii_case("access-control-allow-origin")
}

fn assignment(statement: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let assignment = single_child(statement)?;
    if statement.kind() != "expression_statement" || assignment.kind() != "assignment_expression" {
        return None;
    }
    let target = assignment.child_by_field_name("left")?;
    let value = expression(assignment.child_by_field_name("right")?)?;
    (target.kind() == "variable_name").then_some((target, value))
}

fn single_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = children(node).filter(|node| !node.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn arguments(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    children(node)
        .filter(|node| !node.is_extra())
        .map(|argument| {
            if argument.kind() != "argument" || argument.child_by_field_name("name").is_some() {
                return None;
            }
            let value = expression(single_child(argument)?)?;
            (value.kind() != "variadic_unpacking").then_some(value)
        })
        .collect()
}
