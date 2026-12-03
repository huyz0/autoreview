use super::{
    argument, children, descendants, is_hmac_algorithm, is_shared_key, jwt_algorithms,
    literal_property, resolve_scalar, string_literal, AgentFinding, BindingWrites, CallSite, Node,
    NodeCalls, Rule, SensitiveExcerpts, SESSION_SECRET,
};
use crate::analyzers::framework_checks::web::{is_function, node_calls::unparenthesized};

pub(super) const MODULES: &[&str] = &["passport-jwt", "passport-facebook"];

pub(super) const JWT_RULE: Rule = Rule {
    id: "node-passport-jwt-hardcoded-secret",
    title: "Passport JWT uses a hardcoded symmetric verification key",
    message: "Load the JWT verification key from a configured secret source and rotate the key that was committed to source.",
    reference: "https://github.com/mikenicholson/passport-jwt#configure-strategy",
    ..SESSION_SECRET
};

pub(super) const FACEBOOK_RULE: Rule = Rule {
    id: "node-passport-facebook-hardcoded-secret",
    title: "Passport Facebook uses a hardcoded OAuth client secret",
    message: "Load the OAuth client secret from a configured secret source and rotate the secret that was committed to source.",
    reference: "https://github.com/jaredhanson/passport-facebook#configure-strategy",
    ..SESSION_SECRET
};

pub(super) fn inspect<'tree>(
    site: &CallSite<'tree, '_>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Option<AgentFinding> {
    let constructor = unparenthesized(site.call.child_by_field_name("constructor")?)?;
    let (package, constructor) = calls
        .stable_api_reference(constructor, MODULES, writes)
        .or_else(|| {
            calls.stable_api_reference(
                calls.file_initializer(constructor, writes)?,
                MODULES,
                writes,
            )
        })?;
    let input = unparenthesized(argument(site.call, 0)?)?;
    let options = strategy_options(input, site.call, calls, writes)?;
    let (rule, option) = match (package, constructor) {
        ("passport-jwt", "Strategy") => {
            if literal_property(options, "secretOrKeyProvider", site.source)?.is_some() {
                return None;
            }
            if let Some(algorithms) = literal_property(options, "algorithms", site.source)? {
                if !jwt_algorithms(algorithms, site.source)?
                    .into_iter()
                    .any(is_hmac_algorithm)
                {
                    return None;
                }
            }
            (&JWT_RULE, "secretOrKey")
        }
        ("passport-facebook", "Strategy" | "default") => (&FACEBOOK_RULE, "clientSecret"),
        _ => return None,
    };
    let secret = literal_property(options, option, site.source)??;
    let resolve = |value| {
        resolve_scalar(value, |node| {
            calls
                .stable_initializer(node, writes)
                .or_else(|| calls.file_initializer(node, writes))
        })
    };
    let first = resolve(secret)?;
    let literal = if let Some(value) = assigned_this_value(first, calls) {
        resolve(value)?
    } else {
        first
    };
    let key = string_literal(literal, site.source)?;
    if key.trim().is_empty() || package == "passport-jwt" && !is_shared_key(key) {
        return None;
    }
    Some(site.hardcoded_jwt_key(rule, literal, Some(options), sensitive))
}

fn strategy_options<'tree>(
    mut value: Node<'tree>,
    call: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    for _ in 0..12 {
        value = unparenthesized(value)?;
        match value.kind() {
            "object" => return Some(value),
            "member_expression" => {
                return assigned_this_value(value, calls).filter(|node| node.kind() == "object")
            }
            "identifier" => {
                let binding = calls.unique_binding(value)?;
                let scope = calls.binding_scope(value)?;
                if writes.member_changed(binding, |_| true)
                    || descendants(scope).any(|reference| {
                        reference.start_byte() > value.end_byte()
                            && reference.start_byte() < call.start_byte()
                            && calls.unique_binding(reference) == Some(binding)
                    })
                {
                    return None;
                }
                value = calls.unescaped_const_initializer(value, call)?;
            }
            _ => return None,
        }
    }
    None
}

fn assigned_this_value<'tree>(
    value: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
) -> Option<Node<'tree>> {
    let (receiver, member) = calls.member(unparenthesized(value)?)?;
    if receiver.kind() != "this" {
        return None;
    }
    let statement = std::iter::successors(Some(value), Node::parent)
        .take_while(|node| !is_function(*node))
        .find(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "statement_block")
        })?;
    for previous in std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
    {
        if previous.kind() == "expression_statement" {
            let expression = children(previous).find(|node| node.kind() != "comment")?;
            if expression.kind() == "assignment_expression" {
                let left = expression.child_by_field_name("left")?;
                if calls
                    .member(left)
                    .is_some_and(|(receiver, field)| receiver.kind() == "this" && field == member)
                {
                    return expression.child_by_field_name("right");
                }
            }
        }
        if descendants(previous)
            .any(|node| matches!(node.kind(), "this" | "call_expression" | "new_expression"))
        {
            return None;
        }
    }
    None
}
