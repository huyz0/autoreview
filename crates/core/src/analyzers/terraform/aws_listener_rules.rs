use std::collections::{BTreeMap, BTreeSet};

use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::aws_lb_listener::{
    forwarding_action, listener_protocol, Protocol, LB_LISTENER_HTTP_FORWARD,
};
use super::module_context::direct_reference;
use super::syntax::{Resource, Source};
use super::{location, resource_finding};

type Address = (String, String);

#[derive(Default)]
pub(super) struct Module {
    listeners: BTreeMap<Address, Option<HttpListener>>,
    rules: BTreeMap<Address, Option<ForwardingRule>>,
}

struct HttpListener {
    protocol: Location,
    certificate: Option<Location>,
    selected: bool,
}

struct ForwardingRule {
    listener: Address,
    finding: AgentFinding,
    selected: bool,
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        selected: bool,
    ) {
        if !matches!(
            kind,
            "aws_lb_listener"
                | "aws_alb_listener"
                | "aws_lb_listener_rule"
                | "aws_alb_listener_rule"
        ) {
            return;
        }
        let Some(name) = source.key_name(resource.name) else {
            return;
        };
        let address = (kind.to_owned(), name);
        match kind {
            "aws_lb_listener" | "aws_alb_listener" => {
                self.listeners
                    .entry(address)
                    .and_modify(|entry| *entry = None)
                    .or_insert_with(|| http_listener(path, source, resource, selected));
            }
            _ => {
                self.rules
                    .entry(address)
                    .and_modify(|entry| *entry = None)
                    .or_insert_with(|| forwarding_rule(path, source, resource, selected));
            }
        }
    }

    pub(super) fn needs_siblings(&self) -> bool {
        self.listeners.values().any(Option::is_some) || self.rules.values().any(Option::is_some)
    }

    pub(super) fn findings(self) -> impl Iterator<Item = AgentFinding> {
        let Self { listeners, rules } = self;
        rules.into_values().flatten().filter_map(move |mut rule| {
            let listener = listeners.get(&rule.listener)?.as_ref()?;
            if !listener.selected && !rule.selected {
                return None;
            }
            let related = rule.finding.related_locations.get_or_insert_default();
            related.extend(listener.certificate.iter().cloned());
            related.push(listener.protocol.clone());
            Some(rule.finding)
        })
    }
}

fn http_listener(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    selected: bool,
) -> Option<HttpListener> {
    if source.has_field(resource.body, "count") || source.has_field(resource.body, "for_each") {
        return None;
    }
    let (Protocol::Http, site, inferred) = listener_protocol(source, resource)? else {
        return None;
    };
    Some(HttpListener {
        protocol: location(
            path,
            site,
            if inferred {
                "ALB with default HTTP protocol"
            } else {
                "HTTP listener protocol"
            },
        ),
        certificate: inferred
            .then(|| source.field(resource.body, "certificate_arn"))
            .flatten()
            .map(|field| location(path, field.site, "Certificate setting for protocol default")),
        selected,
    })
}

fn forwarding_rule(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    selected: bool,
) -> Option<ForwardingRule> {
    if source
        .field(resource.body, "count")
        .is_some_and(|field| source.unsigned_integer(field.value) == Some(0))
        || source
            .field(resource.body, "for_each")
            .is_some_and(|field| source.literal_collection_nonempty(field.value) == Some(false))
    {
        return None;
    }
    let reference = source.field(resource.body, "listener_arn")?;
    let listener = listener_address(&source.reference_text(reference.value)?)?;
    let (action, action_body) = forwarding_action(source, resource.body, "action")?;
    let conditions = source.complete_blocks(resource.body, "condition")?;
    if conditions.is_empty() {
        return None;
    }
    let mut exclusive = BTreeSet::new();
    for condition in &conditions {
        let kind = valid_condition(source, *condition)?;
        if !matches!(kind, "http_header" | "query_string") && !exclusive.insert(kind) {
            return None;
        }
    }
    let mut finding = resource_finding(
        &LB_LISTENER_HTTP_FORWARD,
        path,
        resource,
        action,
        "Forwarding action on a linked HTTP listener",
        "This rule is configured to forward matching requests received over HTTP. Matching listener rules are evaluated before the default action. Attach the forwarding rule to an HTTPS listener and redirect HTTP traffic to HTTPS.",
    );
    let related = finding.related_locations.get_or_insert_default();
    related.extend([
        location(path, reference.site, "Listener ARN reference"),
        location(path, action_body, "Forwarding action configuration"),
    ]);
    related.extend(
        conditions
            .into_iter()
            .map(|node| location(path, node, "Listener rule condition")),
    );
    Some(ForwardingRule {
        listener,
        finding,
        selected,
    })
}

fn listener_address(reference: &str) -> Option<Address> {
    let (kind, name, field) = direct_reference(reference)?;
    (matches!(kind, "aws_lb_listener" | "aws_alb_listener") && matches!(field, "arn" | "id"))
        .then(|| (kind.into(), name.into()))
}

fn valid_condition(source: &Source<'_>, condition: Node<'_>) -> Option<&'static str> {
    const TYPES: &[(&str, bool)] = &[
        ("host_header", true),
        ("http_header", true),
        ("http_request_method", false),
        ("path_pattern", true),
        ("source_ip", false),
    ];
    let mut family = None;
    for &(kind, regex_supported) in TYPES {
        let blocks = source.complete_blocks(condition, kind)?;
        let block = match blocks.as_slice() {
            [] => continue,
            [block] => *block,
            _ => return None,
        };
        if family.replace(kind).is_some() {
            return None;
        }
        if kind == "http_header" {
            let name = source.field(block, "http_header_name")?;
            source.could_be_nonempty_string(name.value).then_some(())?;
        }
        let key = match (
            source.has_field(block, "values"),
            source.has_field(block, "regex_values"),
        ) {
            (true, false) => "values",
            (false, true) if regex_supported => "regex_values",
            _ => return None,
        };
        let values = source.literal_sequence(source.field(block, key)?.value)?;
        (!values.is_empty()
            && values
                .into_iter()
                .all(|value| source.could_be_nonempty_string(value)))
        .then_some(())?;
    }
    let queries = source.complete_blocks(condition, "query_string")?;
    if !queries.is_empty() {
        if family.replace("query_string").is_some() {
            return None;
        }
        for query in queries {
            let value = source.field(query, "value")?;
            source.could_be_nonempty_string(value.value).then_some(())?;
        }
    }
    family
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn links_conditional_forwarding_rules_to_http_listeners_in_the_same_module() {
        let listeners = r#"{
  "resource": {
    "aws_lb_listener": {
      "web": {"protocol":"HTTP","default_action":[{"type":"redirect","redirect":[{"protocol":"HTTPS","status_code":"HTTP_301"}]}]},
      "https": {"protocol":"HTTPS","ssl_policy":"ELBSecurityPolicy-TLS13-1-2-Res-2021-06","default_action":[{"type":"forward","target_group_arn":"${var.target}"}]},
      "indexed": {"protocol":"HTTP","count":1,"default_action":[{"type":"redirect","redirect":[{"protocol":"HTTPS","status_code":"HTTP_301"}]}]}
    },
    "aws_alb_listener": {
      "alias": {"protocol":"HTTP","default_action":[{"type":"redirect","redirect":[{"protocol":"HTTPS","status_code":"HTTP_301"}]}]}
    }
  }
}
"#;
        let routes = r#"resource "aws_lb_listener_rule" "web" {
  listener_arn = aws_lb_listener.web.arn
  action {
    type = "forward" # expected
    target_group_arn = var.target
  }
  condition {
    path_pattern { values = ["/docs/*"] }
  }
}
resource "aws_alb_listener_rule" "exact_alias" {
  listener_arn = aws_alb_listener.alias.id
  action {
    type = "forward" # expected
    target_group_arn = var.target
  }
  condition {
    host_header { values = ["docs.example.invalid"] }
  }
}
resource "aws_alb_listener_rule" "wrong_alias" {
  listener_arn = aws_alb_listener.web.arn
  action {
    type = "forward"
    target_group_arn = var.target
  }
  condition {
    path_pattern { values = ["/docs/*"] }
  }
}
resource "aws_lb_listener_rule" "https" {
  listener_arn = aws_lb_listener.https.arn
  action {
    type = "forward"
    target_group_arn = var.target
  }
  condition {
    path_pattern { values = ["/docs/*"] }
  }
}
resource "aws_lb_listener_rule" "indexed" {
  listener_arn = aws_lb_listener.indexed[0].arn
  action {
    type = "forward"
    target_group_arn = var.target
  }
  condition {
    path_pattern { values = ["/docs/*"] }
  }
}
resource "aws_lb_listener_rule" "unconditional" {
  listener_arn = aws_lb_listener.web.arn
  action {
    type = "forward"
    target_group_arn = var.target
  }
}
"#;
        let json_rule = r#"{
  "resource": {
    "aws_lb_listener_rule": {
      "valid": {"listener_arn":"${aws_lb_listener.web.arn}","action":{"type":"forward","target_group_arn":"${var.target}"},"condition":[{"path_pattern":{"values":["/public/*"]}}]},
      "wrong_directory": {"listener_arn":"${aws_lb_listener.child.arn}","action":{"type":"forward","target_group_arn":"${var.target}"},"condition":[{"path_pattern":{"values":["/public/*"]}}]},
      "mixed_actions": {"listener_arn":"${aws_lb_listener.web.arn}","action":[{"type":"forward","target_group_arn":"${var.target}"},null],"condition":[{"path_pattern":{"values":["/public/*"]}}]},
      "missing_values": {"listener_arn":"${aws_lb_listener.web.arn}","action":{"type":"forward","target_group_arn":"${var.target}"},"condition":[{"path_pattern":{"values":[]}}]},
      "fixed_response": {"listener_arn":"${aws_lb_listener.web.arn}","action":{"type":"fixed-response","fixed_response":{"content_type":"text/plain"}},"condition":[{"path_pattern":{"values":["/public/*"]}}]},
      "multi_family": {"listener_arn":"${aws_lb_listener.web.arn}","action":{"type":"forward","target_group_arn":"${var.target}"},"condition":[{"host_header":{"values":["test.invalid"]},"path_pattern":{"values":["/public/*"]}}]},
      "duplicate_condition_family": {"listener_arn":"${aws_lb_listener.web.arn}","action":{"type":"forward","target_group_arn":"${var.target}"},"condition":[{"path_pattern":{"values":["/public/*"]}},{"path_pattern":{"values":["/docs/*"]}}]},
      "conflicting_values": {"listener_arn":"${aws_lb_listener.web.arn}","action":{"type":"forward","target_group_arn":"${var.target}"},"condition":[{"path_pattern":{"values":["/public/*"],"regex_values":["^/public/"]}}]},
      "missing_header": {"listener_arn":"${aws_lb_listener.web.arn}","action":{"type":"forward","target_group_arn":"${var.target}"},"condition":[{"http_header":{"http_header_name":null,"values":["example"]}}]},
      "disabled_rule": {"count":0,"listener_arn":"${aws_lb_listener.web.arn}","action":{"type":"forward","target_group_arn":"${var.target}"},"condition":[{"path_pattern":{"values":["/public/*"]}}]}
    }
  }
}
"#;
        let child = r#"resource "aws_lb_listener" "child" {
  protocol = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      protocol = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
"#;
        let changed_protocol_override =
            r#"resource "aws_lb_listener" "web" { protocol = "HTTPS" }"#;
        let duplicate_listener = r#"resource "aws_lb_listener" "web" { protocol = "HTTP" }"#;
        let directory = tempfile::tempdir().unwrap();
        for (file, text) in [
            ("listeners.tf.json", listeners),
            ("rules.tf", routes),
            ("rules.tf.json", json_rule),
            ("child/listeners.tf", child),
            ("override/listeners.tf.json", listeners),
            ("override/rules.tf", routes),
            ("override/override.tf", changed_protocol_override),
            ("duplicate/listeners.tf.json", listeners),
            ("duplicate/rules.tf.json", json_rule),
            ("duplicate/other.tf", duplicate_listener),
        ] {
            let path = directory.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let check = |paths: &[&str]| {
            let paths = paths
                .iter()
                .map(|path| (*path).to_owned())
                .collect::<Vec<_>>();
            let review = run(directory.path(), &paths, |category| category == "security").unwrap();
            assert!(review.coverage.is_empty(), "{:?}", review.coverage);
            let mut actual = review
                .findings
                .into_iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(LB_LISTENER_HTTP_FORWARD.id))
                .map(|hit| {
                    let parent = hit.related_locations.as_ref().unwrap().last().unwrap();
                    (
                        hit.location.path,
                        hit.location.range.start_line,
                        parent.path.clone(),
                        parent.range.start_line,
                    )
                })
                .collect::<Vec<_>>();
            actual.sort_unstable();
            actual
        };
        let expected = [
            ("rules.tf".to_owned(), 4, "listeners.tf.json".to_owned(), 4),
            ("rules.tf".to_owned(), 14, "listeners.tf.json".to_owned(), 9),
            (
                "rules.tf.json".to_owned(),
                4,
                "listeners.tf.json".to_owned(),
                4,
            ),
        ];
        assert_eq!(check(&["listeners.tf.json"]), expected);
        assert_eq!(check(&["rules.tf", "rules.tf.json"]), expected);
        assert!(check(&["override/rules.tf", "duplicate/rules.tf.json"]).is_empty());
    }
}
