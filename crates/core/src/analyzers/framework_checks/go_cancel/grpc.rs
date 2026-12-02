use std::net::IpAddr;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, Rule};
use super::package::{local_names, package_alias, File};
use super::package_calls::{selector, string};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-grpc-client-insecure-transport",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go gRPC client selects plaintext transport for a remote target",
    message: "Configure TLS transport credentials with a trusted server certificate and the expected server identity. Keep plaintext credentials for connections whose local transport is intentional.",
    reference: "https://pkg.go.dev/google.golang.org/grpc/credentials/insecure",
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    let Some(grpc) = package_alias(file, "google.golang.org/grpc", "grpc") else {
        return Vec::new();
    };
    if peers.iter().any(|peer| {
        peer.source.contains("AddGlobalDialOptions")
            || peer.source.contains("AddGlobalPerTargetDialOptions")
            || peer.source.contains("SetDefaultScheme")
    }) {
        return Vec::new();
    }
    let insecure = package_alias(
        file,
        "google.golang.org/grpc/credentials/insecure",
        "insecure",
    );
    let source = &file.source;
    file.functions()
        .flat_map(|function| {
            let locals = local_names(function, source);
            let grpc = (!locals.contains(grpc)).then_some(grpc);
            let insecure = insecure.filter(|alias| !locals.contains(alias));
            descendants(function).filter_map(move |call| {
                let grpc = grpc?;
                let callee = call.child_by_field_name("function")?;
                let (owner, name) = selector(callee, source)?;
                if owner != grpc || !matches!(name, "NewClient" | "Dial" | "DialContext") {
                    return None;
                }
                let mut args = call_arguments(call)?;
                let destination = args.nth(usize::from(name == "DialContext"))?;
                if !remote_target(&string(destination, source)?) {
                    return None;
                }
                let option = transport_option(source, args, grpc, insecure)?;
                let mut finding = RULE.finding(
                    location(&file.path, option, source),
                    vec![location(&file.path, callee, source)],
                );
                if let Some(meta) = &mut finding.meta {
                    meta.insert("cwe".into(), serde_json::json!(["CWE-319"]));
                }
                Some(finding)
            })
        })
        .collect()
}

fn call_arguments(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    if call.kind() != "call_expression" {
        return None;
    }
    Some(children(call.child_by_field_name("arguments")?).filter(|node| node.kind() != "comment"))
}

fn transport_option<'t>(
    source: &str,
    options: impl Iterator<Item = Node<'t>>,
    grpc: &str,
    insecure: Option<&str>,
) -> Option<Node<'t>> {
    let mut effective = None;
    for option in options {
        let (owner, name) = selector(option.child_by_field_name("function")?, source)?;
        if owner != grpc {
            return None;
        }
        let mut arguments = call_arguments(option)?;
        let first = arguments.next();
        let second = arguments.next();
        match name {
            "WithInsecure" if first.is_none() => effective = Some(option),
            "WithTransportCredentials" => {
                let credential = first?;
                if second.is_some() {
                    return None;
                }
                let clears_transport = insecure.is_some_and(|alias| {
                    credential
                        .child_by_field_name("function")
                        .and_then(|callee| selector(callee, source))
                        == Some((alias, "NewCredentials"))
                        && call_arguments(credential).is_some_and(|mut args| args.next().is_none())
                });
                effective = clears_transport.then_some(option);
            }
            "WithBlock" | "WithDisableRetry" | "WithDisableServiceConfig" if first.is_none() => {}
            "WithAuthority"
            | "WithConnectParams"
            | "WithIdleTimeout"
            | "WithStatsHandler"
            | "WithStreamInterceptor"
            | "WithUnaryInterceptor"
            | "WithUserAgent"
                if first.is_some() && second.is_none() => {}
            "WithDefaultCallOptions"
                if first
                    .into_iter()
                    .chain(second)
                    .chain(arguments.by_ref())
                    .all(|call| harmless_default_call_option(call, source, grpc)) => {}
            "WithChainStreamInterceptor" | "WithChainUnaryInterceptor" => {}
            // Unknown options can replace credentials, change the dialer or resolver,
            // require transport security, or invalidate the client configuration.
            _ => return None,
        }
    }
    effective
}

fn harmless_default_call_option(call: Node<'_>, source: &str, grpc: &str) -> bool {
    let candidate = call
        .child_by_field_name("function")
        .and_then(|callee| selector(callee, source));
    let Some((owner, name)) = candidate else {
        return false;
    };
    owner == grpc
        && matches!(
            name,
            "WaitForReady"
                | "MaxCallRecvMsgSize"
                | "MaxCallSendMsgSize"
                | "CallContentSubtype"
                | "UseCompressor"
        )
        && call_arguments(call).is_some_and(|arguments| arguments.count() == 1)
}

fn remote_target(target: &str) -> bool {
    let address = target
        .strip_prefix("dns:///")
        .or_else(|| target.strip_prefix("passthrough:///"))
        .unwrap_or(target);
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    if !port.bytes().all(|digit| digit.is_ascii_digit())
        || !port.parse::<u16>().is_ok_and(|port| port > 0)
    {
        return false;
    }
    if let Some(ipv6) = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        return ipv6.parse::<std::net::Ipv6Addr>().is_ok_and(|addr| {
            remote_ip(addr.to_ipv4_mapped().map_or(IpAddr::V6(addr), IpAddr::V4))
        });
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return remote_ip(ip);
    }
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    !name.is_empty()
        && name != "localhost"
        && !name.ends_with(".localhost")
        && !name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn remote_ip(addr: IpAddr) -> bool {
    !addr.is_loopback() && !addr.is_unspecified() && !addr.is_multicast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_reports_effective_plaintext_options_only_for_bound_remote_clients() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"package remote
import (
  "context"
  rpc "google.golang.org/grpc"
  insecure "google.golang.org/grpc/credentials/insecure"
  credentials "google.golang.org/grpc/credentials"
)
func clients(ctx context.Context, target string, custom rpc.DialOption) {
  rpc.Dial("api.example.test:7443", rpc.WithInsecure()) // warn
  rpc.NewClient("dns:///api.example.test:7443", rpc.WithUserAgent("fixture"),
    rpc.WithTransportCredentials(insecure.NewCredentials())) // warn
  rpc.DialContext(ctx, "192.0.2.10:7443",
    rpc.WithTransportCredentials(credentials.NewTLS(nil)), rpc.WithInsecure()) // warn
  rpc.Dial("api.example.test:7443", rpc.WithInsecure(), rpc.WithTransportCredentials(credentials.NewTLS(nil)))
  rpc.Dial("api.example.test:7443", rpc.WithInsecure(),
    rpc.WithDefaultCallOptions(rpc.PerRPCCredentials(requestCredentials)))
  rpc.Dial("api.example.test:7443", rpc.WithDefaultCallOptions(rpc.WaitForReady(true)),
    rpc.WithInsecure()) // warn
  rpc.Dial("api.example.test:7443", rpc.WithInsecure(), custom)
  rpc.Dial("api.example.test:7443", rpc.WithInsecure(), rpc.WithCredentialsBundle(nil))
  rpc.Dial("api.example.test:7443", rpc.WithInsecure(), rpc.WithContextDialer(dial))
  rpc.NewClient("api.example.test:7443")
  rpc.Dial(target, rpc.WithInsecure())
  rpc.Dial("localhost:7443", rpc.WithInsecure())
  rpc.Dial("dns:///service.localhost:7443", rpc.WithInsecure())
  rpc.Dial("127.0.0.1:7443", rpc.WithInsecure())
  rpc.Dial("[::ffff:127.0.0.1]:7443", rpc.WithInsecure())
  rpc.Dial("unix:///tmp/service.socket", rpc.WithInsecure())
}
func shadow(rpc Custom) {
  rpc.Dial("api.example.test:7443", rpc.WithInsecure())
}
"#;
        std::fs::write(directory.path().join("grpc.go"), source).unwrap();
        let findings = crate::run_framework_checks(directory.path(), &["grpc.go".into()]);
        let actual: Vec<_> = findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .map(|finding| {
                let related = &finding.related_locations.as_ref().unwrap()[0];
                assert!(matches!(
                    related.snippet.as_str(),
                    "rpc.Dial" | "rpc.DialContext" | "rpc.NewClient"
                ));
                finding.location.range.start_line
            })
            .collect();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("// warn"))
            .map(|(offset, _)| offset as u32 + 1)
            .collect();
        assert_eq!(actual, expected);
    }
}
