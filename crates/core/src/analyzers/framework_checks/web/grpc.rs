use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::node_calls::{string_literal, unparenthesized, BindingWrites, NodeCalls};
use crate::analyzers::framework_checks::{children, descendants, grpc_target, location, Rule};

const MODULES: &[&str] = &["@grpc/grpc-js"];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "node-grpc-client-insecure-transport",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Node gRPC client selects plaintext transport for a remote target",
    message: "Use gRPC channel credentials that verify the remote service's certificate and identity. Reserve createInsecure for deployments with intentionally local transport.",
    reference: "https://github.com/grpc/grpc-node/blob/master/packages/grpc-js/src/channel-credentials.ts",
};

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("@grpc/grpc-js") || !source.contains("createInsecure") || root.has_error() {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    if has_opaque_module_use(root, &calls, &writes) {
        return Vec::new();
    }
    descendants(root)
        .filter(|call| call.kind() == "new_expression")
        .filter_map(|call| {
            let (_, "Client") = calls.stable_api_method(call, MODULES, &writes)? else {
                return None;
            };
            let mut args = arguments(call)?;
            let target = string_literal(args.next()?, source)?;
            let credential = args.next()?;
            if !remote_target(target) {
                return None;
            }
            if args.next().is_some_and(|options| {
                options.kind() != "object" || parts(options).next().is_some()
            }) || args.next().is_some()
            {
                return None;
            }
            let factory = insecure_factory(&calls, &writes, credential, call)?;
            let callee = call.child_by_field_name("constructor")?;
            let mut constructor_evidence = location(path, callee, source);
            constructor_evidence.snippet = "gRPC Client".into();
            let mut evidence = vec![constructor_evidence];
            if credential != factory {
                evidence.push(location(path, credential, source));
            }
            let mut factory_evidence = location(path, factory, source);
            factory_evidence.snippet = "createInsecure()".into();
            let mut finding = RULE.finding(factory_evidence, evidence);
            if let Some(meta) = &mut finding.meta {
                meta.insert("cwe".into(), serde_json::json!(["CWE-319"]));
            }
            Some(finding)
        })
        .collect()
}

fn remote_target(target: &str) -> bool {
    if let Some(address) = target.strip_prefix("dns:///") {
        return grpc_target::remote_tcp_endpoint(address);
    }
    let Some((host, _)) = target.split_once(':') else {
        return false;
    };
    !matches!(host, "dns" | "unix" | "unix-abstract" | "ipv4" | "ipv6")
        && grpc_target::remote_tcp_endpoint(target)
}

fn insecure_factory<'t>(
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    credential: Node<'t>,
    client: Node<'t>,
) -> Option<Node<'t>> {
    let factory = if credential.kind() == "identifier" {
        let binding = calls.unique_reference_binding(credential)?;
        if writes.member_changed(binding, |_| true) {
            return None;
        }
        calls.unescaped_const_initializer(credential, client)?
    } else {
        credential
    };
    if factory.kind() != "call_expression" || arguments(factory)?.next().is_some() {
        return None;
    }
    let (_, receiver, method) = calls.stable_api_export_method(factory, MODULES, writes)?;
    (matches!(receiver, "credentials" | "ChannelCredentials") && method == "createInsecure")
        .then_some(factory)
}

fn has_opaque_module_use<'t>(
    root: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> bool {
    let is_grpc_api = |value| {
        calls
            .stable_namespace(value, MODULES, "Client", writes)
            .is_some()
            || calls
                .stable_api_reference(value, MODULES, writes)
                .is_some_and(|(_, member)| {
                    matches!(
                        member,
                        "Client" | "credentials" | "ChannelCredentials" | "experimental"
                    )
                })
    };
    descendants(root).any(|node| match node.kind() {
        "call_expression" | "new_expression" => {
            let experimental_call = node
                .child_by_field_name("function")
                .and_then(unparenthesized)
                .and_then(|callee| callee.child_by_field_name("object"))
                .and_then(|receiver| calls.stable_api_reference(receiver, MODULES, writes))
                .is_some_and(|(_, export)| export == "experimental");
            experimental_call || arguments(node).is_some_and(|mut args| args.any(is_grpc_api))
        }
        "as_expression" | "satisfies_expression" | "non_null_expression" => {
            parts(node).next().is_some_and(is_grpc_api)
        }
        "type_assertion" => parts(node).next_back().is_some_and(is_grpc_api),
        "assignment_expression" | "augmented_assignment_expression" => {
            node.child_by_field_name("right").is_some_and(is_grpc_api)
        }
        "variable_declarator"
            if node
                .child_by_field_name("name")
                .is_some_and(|name| name.kind() == "object_pattern") =>
        {
            node.child_by_field_name("value").is_some_and(|value| {
                // A direct require destructure has named export bindings that BindingWrites can track.
                value.kind() != "call_expression" && is_grpc_api(value)
            })
        }
        "return_statement" | "spread_element" | "array" => parts(node).any(is_grpc_api),
        "pair" => node.child_by_field_name("value").is_some_and(is_grpc_api),
        "shorthand_property_identifier" => is_grpc_api(node),
        _ => false,
    })
}

fn arguments(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(parts(call.child_by_field_name("arguments")?))
}

fn parts(node: Node<'_>) -> impl DoubleEndedIterator<Item = Node<'_>> {
    children(node).filter(|part| part.kind() != "comment")
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn node_grpc_requires_effective_remote_client_credentials_and_stable_bindings() {
        let sources = [
            r#"
const grpc = require("@grpc/grpc-js");
new grpc.Client("service.example:443", grpc.credentials.createInsecure());
const insecure = grpc.ChannelCredentials.createInsecure();
new grpc.Client("dns:///service.example:443", insecure, {});
new grpc.Client("service.example:443", grpc.credentials.createSsl());
new grpc.Client("localhost:443", grpc.credentials.createInsecure());
new grpc.Client("passthrough:///service.example:443", grpc.credentials.createInsecure());
new grpc.Client("ipv4:443", grpc.credentials.createInsecure());
new grpc.Client(target, grpc.credentials.createInsecure());
new grpc.Client("service.example:443", grpc.credentials.createInsecure(), overrides);
const escaped = grpc.credentials.createInsecure();
check(escaped);
new grpc.Client("service.example:443", escaped);
"#,
            r#"
import { Client, credentials as credentialsApi } from "@grpc/grpc-js";
new Client("service.example:443", credentialsApi.createInsecure());
function other(Client) {
    new Client("service.example:443", credentialsApi.createInsecure());
}
"#,
            r#"
const { Client: GrpcClient, credentials } = require("@grpc/grpc-js");
new GrpcClient("service.example:443", credentials.createInsecure());
"#,
            r#"
const grpc = require("@grpc/grpc-js");
grpc.credentials.createInsecure = makeSecure;
new grpc.Client("service.example:443", grpc.credentials.createInsecure());
"#,
            r#"
const grpc = require("@grpc/grpc-js");
Object.assign(grpc.credentials, otherMethods);
new grpc.Client("service.example:443", grpc.credentials.createInsecure());
"#,
            r#"
const grpc = require("@grpc/grpc-js");
new grpc.Server("service.example:443", grpc.ServerCredentials.createInsecure());
"#,
            r#"
const grpc = require("@grpc/grpc-js");
grpc.experimental.registerResolver("dns", Resolver);
new grpc.Client("service.example:443", grpc.credentials.createInsecure());
"#,
            r#"
const grpc = require("@grpc/grpc-js");
Object.assign(grpc.credentials as unknown as object, otherMethods);
new grpc.Client("service.example:443", grpc.credentials.createInsecure());
"#,
            r#"
const grpc = require("@grpc/grpc-js");
(grpc! as any).credentials.createInsecure = makeSecure;
new grpc.Client("service.example:443", grpc.credentials.createInsecure());
"#,
            r#"
import { Client, ChannelCredentials } from "@grpc/grpc-js";
const creds: ChannelCredentials = ChannelCredentials.createInsecure(/* private endpoint: test */);
new Client("service.example:443", creds);
"#,
        ];

        for (source, (filename, lines, related_counts)) in sources.iter().zip([
            ("grpc-client.js", &[3, 4][..], &[1, 2][..]),
            ("grpc-client.js", &[3][..], &[1][..]),
            ("grpc-client.js", &[3][..], &[1][..]),
            ("grpc-client.js", &[][..], &[][..]),
            ("grpc-client.js", &[][..], &[][..]),
            ("grpc-client.js", &[][..], &[][..]),
            ("grpc-client.js", &[][..], &[][..]),
            ("grpc-client.ts", &[][..], &[][..]),
            ("grpc-client.ts", &[][..], &[][..]),
            ("grpc-client.ts", &[3][..], &[2][..]),
        ]) {
            let directory = tempfile::tempdir().unwrap();
            std::fs::write(directory.path().join(filename), source).unwrap();
            let findings: Vec<_> = run_framework_checks(directory.path(), &[filename.into()])
                .into_iter()
                .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
                .collect();
            assert_eq!(
                findings
                    .iter()
                    .map(|finding| finding.location.range.start_line)
                    .collect::<Vec<_>>(),
                lines,
                "{source}",
            );
            assert_eq!(
                findings
                    .iter()
                    .map(|finding| finding.related_locations.as_ref().map_or(0, Vec::len))
                    .collect::<Vec<_>>(),
                related_counts,
                "{source}",
            );
            let evidence = format!("{findings:?}");
            assert!(!evidence.contains("service.example"));
            assert!(!evidence.contains("private endpoint"));
        }
    }
}
