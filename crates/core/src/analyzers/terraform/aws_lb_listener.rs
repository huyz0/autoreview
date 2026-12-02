use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Resource, Source};
use super::{location, resource_finding, TOOL};
use crate::analyzers::artifact_policy::Rule;

pub(in crate::analyzers) const LB_LISTENER_LEGACY_TLS: Rule = Rule {
    id: "terraform-aws-load-balancer-legacy-tls-policy",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "AWS load balancer listener allows legacy TLS versions",
    reference:
        "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html",
    enabled_by: "Terraform AWS Application and Network Load Balancer listeners",
};

pub(in crate::analyzers) const LB_LISTENER_HTTP_FORWARD: Rule = Rule {
    id: "terraform-aws-load-balancer-http-plaintext-forward",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "AWS Application Load Balancer forwards requests received over HTTP",
    reference:
        "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/rule-action-types.html",
    enabled_by: "Terraform AWS Application Load Balancer listeners",
};

const DEFAULT_POLICY: &str = "ELBSecurityPolicy-2016-08";

#[derive(Clone, Copy)]
pub(super) enum Protocol {
    Http,
    Https,
    Tls,
}

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
) -> Option<AgentFinding> {
    let (protocol, site, from_default) = listener_protocol(source, resource)?;
    match protocol {
        Protocol::Https => legacy_policy(path, source, resource, site, false),
        Protocol::Tls => legacy_policy(path, source, resource, site, true),
        Protocol::Http => http_forward(path, source, resource, site, from_default),
    }
}

pub(super) fn listener_protocol<'tree>(
    source: &Source<'_>,
    resource: &Resource<'tree>,
) -> Option<(Protocol, Node<'tree>, bool)> {
    let (configured, protocol_site) = string_setting(source, resource.body, "protocol")?;
    if let Some(protocol) = configured {
        let protocol = match protocol.as_str() {
            "HTTPS" => Protocol::Https,
            "TLS" => Protocol::Tls,
            "HTTP" => Protocol::Http,
            _ => return None,
        };
        return Some((protocol, protocol_site?, false));
    }

    // The provider infers the protocol from the ALB ARN and certificate on create.
    let arn = source.field(resource.body, "load_balancer_arn")?;
    let arn_value = source.string(arn.value)?;
    let parts = arn_value.splitn(6, ':').collect::<Vec<_>>();
    let ["arn", partition, "elasticloadbalancing", region, account, resource_id] = parts.as_slice()
    else {
        return None;
    };
    if partition.is_empty()
        || region.is_empty()
        || account.is_empty()
        || !resource_id.starts_with("loadbalancer/app/")
    {
        return None;
    }
    let (certificate, _) = string_setting(source, resource.body, "certificate_arn")?;
    let protocol = if certificate.is_some() {
        Protocol::Https
    } else {
        Protocol::Http
    };
    Some((protocol, arn.site, true))
}

fn string_setting<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    key: &str,
) -> Option<(Option<String>, Option<Node<'tree>>)> {
    match source.field(body, key) {
        Some(field) if source.is_null(field.value) => Some((None, Some(field.site))),
        Some(field) => {
            let value = source.string(field.value)?;
            Some(((!value.is_empty()).then_some(value), Some(field.site)))
        }
        None if !source.has_field(body, key) => Some((None, None)),
        _ => None,
    }
}

fn legacy_policy(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    protocol_site: Node<'_>,
    network_listener: bool,
) -> Option<AgentFinding> {
    let (configured_policy, site) = string_setting(source, resource.body, "ssl_policy")?;
    let site = site.unwrap_or(protocol_site);

    let policy = configured_policy.as_deref().unwrap_or(DEFAULT_POLICY);
    // Use AWS's published protocol tables. Policy names and suffixes alone
    // do not establish which TLS versions are supported.
    let minimum = match policy {
        "ELBSecurityPolicy-2015-05" if network_listener => "1.0",
        DEFAULT_POLICY
        | "ELBSecurityPolicy-FS-2018-06"
        | "ELBSecurityPolicy-TLS13-1-0-2021-06"
        | "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"
        | "ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04"
        | "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09" => "1.0",
        "ELBSecurityPolicy-FS-1-1-2019-08"
        | "ELBSecurityPolicy-TLS-1-1-2017-01"
        | "ELBSecurityPolicy-TLS13-1-1-2021-06"
        | "ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04" => "1.1",
        _ => return None,
    };
    let evidence = if configured_policy.is_some() {
        format!("{policy} allows TLS {minimum}")
    } else {
        format!("New listeners without an explicit ssl_policy default to {policy}, which allows TLS {minimum}")
    };
    Some(resource_finding(
        &LB_LISTENER_LEGACY_TLS,
        path,
        resource,
        site,
        &evidence,
        &format!(
            "{evidence}. Configure a listener security policy that requires TLS 1.2 or later."
        ),
    ))
}

fn http_forward(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    protocol_site: Node<'_>,
    uses_default_protocol: bool,
) -> Option<AgentFinding> {
    let (action_site, _) = forwarding_action(source, resource.body, "default_action")?;
    let mut finding = resource_finding(
        &LB_LISTENER_HTTP_FORWARD,
        path,
        resource,
        protocol_site,
        if uses_default_protocol {
            "Application Load Balancer defaults to HTTP with a forwarding default_action"
        } else {
            "protocol = HTTP with a forwarding default_action"
        },
        "Clients can send application requests to this listener without TLS. Forward application traffic on an HTTPS listener and use the HTTP listener to redirect to HTTPS.",
    );
    finding
        .related_locations
        .get_or_insert_default()
        .push(location(path, action_site, "default forwarding action"));
    Some(finding)
}

pub(super) fn forwarding_action<'tree>(
    source: &Source<'_>,
    body: Node<'tree>,
    block: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let actions = source.complete_blocks(body, block)?;
    let [action] = actions.as_slice() else {
        return None;
    };
    let action_type = source.field(*action, "type")?;
    if source.string(action_type.value)?.as_str() != "forward"
        || !source.complete_blocks(*action, "redirect")?.is_empty()
        || !source
            .complete_blocks(*action, "fixed_response")?
            .is_empty()
        || !has_forward_target(source, *action)
    {
        return None;
    }
    Some((action_type.site, *action))
}

fn has_forward_target(source: &Source<'_>, action: Node<'_>) -> bool {
    let direct = source.field(action, "target_group_arn");
    if direct.is_none() && source.has_field(action, "target_group_arn") {
        return false;
    }
    let direct = direct.filter(|field| !source.is_null(field.value));
    let Some(forward) = source.complete_blocks(action, "forward") else {
        return false;
    };
    match forward.as_slice() {
        [] => direct.is_some_and(|field| source.could_be_nonempty_string(field.value)),
        [weighted] => {
            let Some(groups) = source.complete_blocks(*weighted, "target_group") else {
                return false;
            };
            if !(1..=5).contains(&groups.len()) {
                return false;
            }
            let Some(arns) = groups
                .into_iter()
                .map(|target| {
                    let value = source.field(target, "arn")?.value;
                    source.could_be_nonempty_string(value).then_some(value)
                })
                .collect::<Option<Vec<_>>>()
            else {
                return false;
            };
            match (direct, arns.as_slice()) {
                (None, _) => true,
                (Some(field), [arn]) => same_arn(source, field.value, *arn),
                _ => false,
            }
        }
        _ => false,
    }
}

fn same_arn(source: &Source<'_>, left: Node<'_>, right: Node<'_>) -> bool {
    if let Some(value) = source.string(left) {
        return source.string(right).as_deref() == Some(value.as_str());
    }
    source.reference_text(left).is_some_and(|reference| {
        reference.contains('.')
            && reference.split('.').all(|part| {
                let mut bytes = part.bytes();
                bytes
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                    && bytes.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            })
            && source.reference_text(right).as_deref() == Some(reference.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn listener_transport_checks_distinguish_tls_policy_and_http_forwarding() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "aws_lb_listener" "direct" {
  protocol = "HTTP" # forward
  default_action {
    type = "forward"
    target_group_arn = var.group
  }
}
resource "aws_lb_listener" "weighted" {
  protocol = "HTTP" # forward
  default_action {
    type = "forward"
    forward {
      target_group { arn = var.blue }
      target_group { arn = var.green }
    }
  }
}
resource "aws_alb_listener" "import_shape" {
  protocol = "HTTP" # forward
  default_action {
    type = "forward"
    target_group_arn = var.group
    forward {
      target_group { arn = var.group }
    }
  }
}
resource "aws_lb_listener" "redirect" {
  protocol = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      protocol = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
resource "aws_lb_listener" "fixed" {
  protocol = "HTTP"
  default_action {
    type = "fixed-response"
    fixed_response { content_type = "text/plain" }
  }
}
resource "aws_lb_listener" "empty_sibling" {
  protocol = "HTTP"
  default_action {
    type = "forward"
    target_group_arn = var.group
  }
  default_action {}
}
resource "aws_lb_listener" "dynamic_sibling" {
  protocol = "HTTP"
  default_action {
    type = "forward"
    target_group_arn = var.group
  }
  dynamic "default_action" {
    for_each = var.actions
    content { type = default_action.value }
  }
}
resource "aws_lb_listener" "missing_target" {
  protocol = "HTTP"
  default_action { type = "forward" }
}
resource "aws_lb_listener" "conflicting_targets" {
  protocol = "HTTP"
  default_action {
    type = "forward"
    target_group_arn = var.group
    forward {
      target_group { arn = var.other_group }
    }
  }
}
resource "aws_lb_listener" "malformed_target" {
  protocol = "HTTP"
  default_action {
    type = "forward"
    target_group_arn = {}
  }
}
resource "aws_lb_listener" "legacy" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08" # legacy
}
resource "aws_alb_listener" "legacy_fips_pq" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09" # legacy
}
resource "aws_lb_listener" "network_only_legacy" {
  protocol = "TLS"
  ssl_policy = "ELBSecurityPolicy-2015-05" # legacy
}
resource "aws_lb_listener" "not_network" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2015-05"
}
resource "aws_lb_listener" "default" {
  protocol = "TLS" # legacy
}
resource "aws_lb_listener" "implicit_http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example/1234" # forward
  default_action {
    type = "forward"
    target_group_arn = var.group
  }
}
resource "aws_lb_listener" "implicit_https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example/1234" # legacy
  certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/example"
  default_action {
    type = "forward"
    target_group_arn = var.group
  }
}
resource "aws_lb_listener" "unresolved_family" {
  load_balancer_arn = var.lb_arn
  default_action {
    type = "forward"
    target_group_arn = var.group
  }
}
resource "aws_lb_listener" "unresolved_certificate" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example/1234"
  certificate_arn = var.certificate
  default_action {
    type = "forward"
    target_group_arn = var.group
  }
}
resource "aws_lb_listener" "modern_fips_pq" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"
}
resource "aws_lb_listener" "modern_tls12" {
  protocol = "TLS"
  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"
}
resource "aws_lb_listener" "unknown" {
  protocol = "TLS"
  ssl_policy = var.policy
}
resource "aws_lb_listener" "ambiguous" {
  protocol = "TLS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"
}
resource "aws_lb_listener" "tcp" {
  protocol = "TCP"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "aws_lb_target_group" "backend" {
  protocol = "HTTP"
}
"#;
        let json = r#"{
  "resource": {
    "aws_lb_listener": {
      "object": {"protocol":"HTTP", "default_action":{"type":"forward","target_group_arn":"${var.group}"}},
      "array": {"protocol":"HTTP", "default_action":[{"type":"forward","forward":[{"target_group":[{"arn":"${var.group}"}]}]}]},
      "mixed_array": {"protocol":"HTTP", "default_action":[{"type":"forward","target_group_arn":"${var.group}"}, null]},
      "duplicate_type": {"protocol":"HTTP", "default_action":{"type":"forward","type":"redirect","target_group_arn":"${var.group}"}},
      "unknown_protocol": {"protocol":"${var.protocol}", "default_action":{"type":"forward","target_group_arn":"${var.group}"}},
      "known_tls": {"protocol":"TLS", "ssl_policy":"ELBSecurityPolicy-FS-1-1-2019-08"},
      "null_policy": {"protocol":"HTTPS", "ssl_policy":null},
      "empty_policy": {"protocol":"HTTPS", "ssl_policy":""},
      "unknown_policy": {"protocol":"HTTPS", "ssl_policy":"${var.policy}"},
      "redirect": {"protocol":"HTTP", "default_action":{"type":"redirect","redirect":{"protocol":"HTTPS"}}},
      "malformed_target": {"protocol":"HTTP", "default_action":{"type":"forward","target_group_arn":[]}},
      "malformed_dynamic": {"protocol":"HTTP", "default_action":{"type":"forward","target_group_arn":"${var.group}"}, "dynamic":{}}
    }
  }
}
"#;
        let paths = ["listener.tf".to_owned(), "listener.tf.json".to_owned()];
        std::fs::write(directory.path().join(&paths[0]), hcl).unwrap();
        std::fs::write(directory.path().join(&paths[1]), json).unwrap();
        let review = run(directory.path(), &paths, |aspect| aspect == "security").unwrap();
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        let mut actual = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        actual.sort_unstable();
        let mut expected = hcl
            .lines()
            .enumerate()
            .filter_map(|(index, line)| {
                let id = if line.ends_with("# forward") {
                    LB_LISTENER_HTTP_FORWARD.id
                } else if line.ends_with("# legacy") {
                    LB_LISTENER_LEGACY_TLS.id
                } else {
                    return None;
                };
                Some(("listener.tf", index as u32 + 1, id))
            })
            .collect::<Vec<_>>();
        expected.extend([
            ("listener.tf.json", 4, LB_LISTENER_HTTP_FORWARD.id),
            ("listener.tf.json", 5, LB_LISTENER_HTTP_FORWARD.id),
            ("listener.tf.json", 9, LB_LISTENER_LEGACY_TLS.id),
            ("listener.tf.json", 10, LB_LISTENER_LEGACY_TLS.id),
            ("listener.tf.json", 11, LB_LISTENER_LEGACY_TLS.id),
        ]);
        assert_eq!(actual, expected);
    }
}
