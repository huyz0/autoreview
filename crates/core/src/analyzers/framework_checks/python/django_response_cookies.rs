use std::net::IpAddr;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{call_arguments, integer_literal, literal_has_content, plain_string};
use super::compatibility::imported;
use super::{PythonBindings, Rule, children, location, text, unparenthesized};

pub(super) const COOKIE_SECURITY_POLICY: Rule = Rule {
    id: "python-django-response-cookie-security-policy",
    category: "security",
    subcategories: &["web.cookies"],
    title: "Django response cookie does not meet the repository policy",
    message: "Apply the repository policy for this Django response cookie.",
    reference: "https://docs.djangoproject.com/en/5.2/ref/request-response/#django.http.HttpResponse.set_cookie",
};

#[derive(Clone, Copy, Default)]
pub(super) struct Requirements {
    pub secure: bool,
    pub http_only: bool,
    pub same_site: bool,
}

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    selected: impl FnOnce(&str) -> Requirements,
) -> Vec<AgentFinding> {
    let Some((factory, name, flags)) = response_cookie(file, call) else {
        return Vec::new();
    };
    let requirements = selected(name);
    let same_site = same_site_setting(flags.same_site, file.source);
    if same_site == SameSite::Invalid {
        return Vec::new();
    }
    [
        (
            requirements.secure && known_false_flag(flags.secure, file.source),
            flags.secure,
            "Set secure=True for this scoped Django response cookie.",
        ),
        (
            requirements.http_only && known_false_flag(flags.http_only, file.source),
            flags.http_only,
            "Set httponly=True for this scoped Django response cookie.",
        ),
        (
            requirements.same_site && same_site == SameSite::OutsidePolicy,
            flags.same_site,
            "Set samesite to Lax or Strict for this scoped Django response cookie.",
        ),
    ]
    .into_iter()
    .filter(|(violates, _, _)| *violates)
    .map(|(_, argument, message)| {
        // A call or constructor may include a cookie value or other sensitive data.
        let mut anchor = location(file.path, argument.unwrap_or(call), file.source);
        anchor.snippet = "Django set_cookie".into();
        let mut origin = location(file.path, factory, file.source);
        origin.snippet = "Django response construction".into();
        let mut finding = COOKIE_SECURITY_POLICY.finding(anchor, vec![origin]);
        finding.message = message.into();
        finding
    })
    .collect()
}

struct Flags<'tree> {
    secure: Option<Node<'tree>>,
    http_only: Option<Node<'tree>>,
    same_site: Option<Node<'tree>>,
}

fn response_cookie<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    call: Node<'tree>,
) -> Option<(Node<'tree>, &'file str, Flags<'tree>)> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    if callee.kind() != "attribute"
        || text(callee.child_by_field_name("attribute")?, file.source) != "set_cookie"
        || nondeployment_file(file.path)
    {
        return None;
    }
    let bound = set_cookie_arguments(file, call)?;
    let [
        Some(key),
        _,
        max_age,
        _,
        _,
        domain,
        secure,
        http_only,
        same_site,
    ] = bound
    else {
        return None;
    };
    let name = plain_string(key, file.source).filter(|name| !name.is_empty())?;
    if domain
        .and_then(|value| plain_string(value, file.source))
        .is_some_and(loopback_domain)
        || max_age
            .map(unparenthesized)
            .is_some_and(|age| integer_literal(age, file.source) == Some(0))
        || in_test_case(file, call)
    {
        return None;
    }
    let receiver = unparenthesized(callee.child_by_field_name("object")?);
    if file
        .bindings
        .writes_through_object_alias(receiver, |_| true)
    {
        return None;
    }
    let (factory, _) = file.bindings.call_origin(receiver)?;
    let origin = unparenthesized(factory.child_by_field_name("function")?);
    if file.bindings.has_alias_member_write(origin) {
        return None;
    }
    if !matches!(
        imported(file, origin).as_deref(),
        Some(
            "django.http.HttpResponse"
                | "django.http.response.HttpResponse"
                | "django.http.JsonResponse"
                | "django.http.response.JsonResponse"
        )
    ) {
        return None;
    }
    Some((
        factory,
        name,
        Flags {
            secure,
            http_only,
            same_site,
        },
    ))
}

const SET_COOKIE_PARAMETERS: [&str; 9] = [
    "key", "value", "max_age", "expires", "path", "domain", "secure", "httponly", "samesite",
];

fn set_cookie_arguments<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<[Option<Node<'tree>>; SET_COOKIE_PARAMETERS.len()]> {
    let (positionals, keywords) = call_arguments(file.source, call)?;
    let mut bound = [None; SET_COOKIE_PARAMETERS.len()];
    for (index, position) in positionals.into_iter().enumerate() {
        *bound.get_mut(index)? = Some(position);
    }
    for (name, value) in keywords {
        let index = SET_COOKIE_PARAMETERS.iter().position(|&key| key == name)?;
        if bound[index].replace(value).is_some() {
            return None;
        }
    }
    Some(bound)
}

fn known_false_flag(node: Option<Node<'_>>, source: &str) -> bool {
    node.is_none_or(|node| {
        let node = unparenthesized(node);
        matches!(node.kind(), "false" | "none")
            || integer_literal(node, source) == Some(0)
            || literal_has_content(node, source) == Some(false)
    })
}

#[derive(PartialEq, Eq)]
enum SameSite {
    OutsidePolicy,
    Allowed,
    Unknown,
    Invalid,
}

fn same_site_setting(node: Option<Node<'_>>, source: &str) -> SameSite {
    if known_false_flag(node, source) {
        return SameSite::OutsidePolicy;
    }
    let Some(node) = node.map(unparenthesized) else {
        return SameSite::OutsidePolicy;
    };
    match plain_string(node, source) {
        Some(setting) if setting.eq_ignore_ascii_case("none") => SameSite::OutsidePolicy,
        Some(setting)
            if ["lax", "strict"]
                .iter()
                .any(|mode| setting.eq_ignore_ascii_case(mode)) =>
        {
            SameSite::Allowed
        }
        Some(_) => SameSite::Invalid,
        None if matches!(node.kind(), "true" | "integer" | "float") => SameSite::Invalid,
        None => SameSite::Unknown,
    }
}

fn nondeployment_file(path: &str) -> bool {
    path.ends_with(".pyi")
        || path.split('/').any(|component| {
            matches!(
                component,
                "tests" | "test" | "fixtures" | "conftest.py" | "tests.py"
            ) || component.ends_with(".py")
                && (component.starts_with("test_") || component.ends_with("_test.py"))
        })
}

fn loopback_domain(domain: &str) -> bool {
    let domain = domain.trim_matches('.').to_ascii_lowercase();
    domain == "localhost"
        || domain.ends_with(".localhost")
        || domain.parse::<IpAddr>().is_ok_and(|address| match address {
            IpAddr::V4(address) => address.is_loopback(),
            IpAddr::V6(address) => {
                address.is_loopback()
                    || address
                        .to_ipv4_mapped()
                        .is_some_and(|mapped| mapped.is_loopback())
            }
        })
}

fn in_test_case<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> bool {
    std::iter::successors(call.parent(), Node::parent)
        .filter(|node| node.kind() == "class_definition")
        .filter_map(|class| class.child_by_field_name("superclasses"))
        .flat_map(children)
        .filter_map(|base| imported(file, base))
        .any(|base| {
            let name = base
                .strip_prefix("django.test.testcases.")
                .or_else(|| base.strip_prefix("django.test."));
            matches!(
                name,
                Some("TestCase" | "SimpleTestCase" | "TransactionTestCase" | "LiveServerTestCase")
            ) || matches!(
                base.as_str(),
                "unittest.TestCase" | "unittest.case.TestCase"
            )
        })
}
