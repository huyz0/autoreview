use std::collections::HashSet;
use std::ops::Range;

use autoreview_langsupport::{parser_for, Language};
use tree_sitter::Node;

use crate::analyzers::framework_checks::children;

pub(super) fn literal_min_sdk(source: &str) -> Option<(u32, Range<usize>)> {
    let tree = parser_for(Language::Kotlin)?.parse(source, None)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut top_level = statements(root);
    let plugins = block(top_level.next()?, "plugins", source)?;
    let android = block(top_level.next()?, "android", source)?;
    if top_level.next().is_some() || !is_application_plugin(plugins, source) {
        return None;
    }

    // A variant, source-set declaration, or arbitrary executable statement can
    // change the relationship between defaultConfig and the merged manifest.
    let mut defaults = None;
    let mut android_settings = HashSet::new();
    for statement in statements(android) {
        if let Some(config) = block(statement, "defaultConfig", source) {
            if defaults.replace(config).is_some() {
                return None;
            }
        } else {
            let (name, value) = assignment(statement, source)?;
            if !android_settings.insert(name) || !android_literal(name, value, source) {
                return None;
            }
        }
    }

    let mut min_sdk = None;
    let mut default_settings = HashSet::new();
    for statement in statements(defaults?) {
        let (name, value) = assignment(statement, source)?;
        if !default_settings.insert(name) {
            return None;
        }
        match name {
            "minSdk" => min_sdk = Some((decimal(value, source)?, value.byte_range())),
            "targetSdk" | "versionCode" => {
                decimal(value, source)?;
            }
            "applicationId" | "versionName" => {
                plain_string(value, source)?;
            }
            _ => return None,
        }
    }
    min_sdk
}

fn statements(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|child| !child.is_extra())
}

fn block<'tree>(node: Node<'tree>, name: &str, source: &str) -> Option<Node<'tree>> {
    if node.kind() != "call_expression" {
        return None;
    }
    let mut call = statements(node);
    let callee = call.next()?;
    let body = call.next()?;
    if call.next().is_some()
        || callee.kind() != "identifier"
        || &source[callee.byte_range()] != name
        || body.kind() != "annotated_lambda"
    {
        return None;
    }
    let mut lambda = statements(body);
    let body = lambda.next()?;
    let has_parameters = body
        .children(&mut body.walk())
        .any(|child| child.kind() == "->");
    (lambda.next().is_none() && body.kind() == "lambda_literal" && !has_parameters).then_some(body)
}

fn is_application_plugin(plugins: Node<'_>, source: &str) -> bool {
    let mut declarations = statements(plugins);
    let Some(mut plugin) = declarations.next() else {
        return false;
    };
    if declarations.next().is_some() {
        return false;
    }
    if plugin.kind() == "infix_expression" {
        let mut versioned = statements(plugin);
        let (Some(call), Some(operator), Some(version)) =
            (versioned.next(), versioned.next(), versioned.next())
        else {
            return false;
        };
        if versioned.next().is_some()
            || &source[operator.byte_range()] != "version"
            || !plain_string(version, source).is_some_and(|version| !version.is_empty())
        {
            return false;
        }
        plugin = call;
    }
    if plugin.kind() != "call_expression" {
        return false;
    }
    let mut call = statements(plugin);
    let (Some(function), Some(arguments)) = (call.next(), call.next()) else {
        return false;
    };
    if call.next().is_some()
        || function.kind() != "identifier"
        || &source[function.byte_range()] != "id"
        || arguments.kind() != "value_arguments"
    {
        return false;
    }
    let mut arguments = statements(arguments);
    let Some(argument) = arguments.next() else {
        return false;
    };
    arguments.next().is_none() && &source[argument.byte_range()] == "\"com.android.application\""
}

fn assignment<'source, 'tree>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(&'source str, Node<'tree>)> {
    if node.kind() != "assignment" || node.child_by_field_name("operator")?.kind() != "=" {
        return None;
    }
    let setting = node.child_by_field_name("left")?;
    (setting.kind() == "identifier").then_some(())?;
    Some((
        &source[setting.byte_range()],
        node.child_by_field_name("right")?,
    ))
}

fn android_literal(name: &str, value: Node<'_>, source: &str) -> bool {
    match name {
        "compileSdk" => decimal(value, source).is_some(),
        "namespace" => plain_string(value, source).is_some(),
        _ => false,
    }
}

fn decimal(node: Node<'_>, source: &str) -> Option<u32> {
    let value = &source[node.byte_range()];
    if node.kind() != "number_literal"
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    u32::try_from(value.parse::<i32>().ok()?).ok()
}

fn plain_string<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    if node.kind() != "string_literal" {
        return None;
    }
    let value = source[node.byte_range()]
        .strip_prefix('"')?
        .strip_suffix('"')?;
    (!value.contains(['$', '"', '\\', '\r', '\n'])).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::literal_min_sdk;

    const APP: &str = r#"
plugins {
    id("com.android.application") version "8.8.0"
}
android {
    namespace = "com.example.app"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.example.app"
        minSdk = 24
        targetSdk = 35
    }
}
"#;

    #[test]
    fn proves_literal_min_sdk_for_simple_application() {
        let (floor, range) = literal_min_sdk(APP).unwrap();
        assert_eq!(floor, 24);
        assert_eq!(&APP[range], "24");

        let simple = APP.replace(" version \"8.8.0\"", "");
        assert_eq!(literal_min_sdk(&simple).map(|(min, _)| min), Some(24));
    }

    #[test]
    fn abstains_when_the_app_or_sdk_evidence_is_ambiguous() {
        for (before, after) in [
            ("com.android.application", "com.android.library"),
            (
                "id(\"com.android.application\") version \"8.8.0\"",
                "alias(libs.plugins.android.application)",
            ),
            ("minSdk = 24", "minSdk = libs.versions.minSdk.get().toInt()"),
            ("minSdk = 24", "minSdk = 24\n        minSdk = 23"),
            ("minSdk = 24", "minSdk = 0x18"),
            ("minSdk = 24", "minSdk += 24"),
            ("defaultConfig {", "sourceSets { }\n    defaultConfig {"),
            ("defaultConfig {", "productFlavors { }\n    defaultConfig {"),
            (
                "defaultConfig {",
                "defaultConfig { minSdk = 23 }\n    defaultConfig {",
            ),
        ] {
            assert_eq!(
                literal_min_sdk(&APP.replace(before, after)),
                None,
                "{after}"
            );
        }
        assert_eq!(literal_min_sdk(&format!("{APP}\nconfigureSdk()")), None);
    }
}
