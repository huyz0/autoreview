use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, jdk, jdk_transport,
    transport::{arguments, constructor_of, endpoint_text, local_origin, one_argument},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::Rule;

const CLIENT: &str = "org.springframework.web.client.RestTemplate";
const HTTP_METHOD: &str = "org.springframework.http.HttpMethod";
const URI: &str = "java.net.URI";
const STRING: &str = "java.lang.String";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-spring-resttemplate-cleartext-request",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Spring RestTemplate sends a request to a remote cleartext HTTP destination",
    message: "Use an HTTPS destination to protect the request and response in transit.",
    reference: "https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/client/RestTemplate.html",
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    if types.declares_type(CLIENT) {
        return Vec::new();
    }
    descendants(java.root)
        .filter(|call| call.kind() == "method_invocation" && !call.has_error())
        .filter_map(|call| request(java, types, call))
        .collect()
}

fn request<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let method = call.child_by_field_name("name")?;
    let name = java.text(method);
    let arity = match name {
        "delete" | "headForHeaders" | "optionsForAllow" => 1,
        "getForEntity" | "getForObject" | "postForLocation" | "put" => 2,
        "postForEntity" | "postForObject" => 3,
        "exchange" => 4,
        _ => return None,
    };
    let mut args = arguments(call)?;
    let url = args.next()?;
    let (count, http_verb) = if name == "exchange" {
        let verb = args.next()?;
        if verb.kind() != "field_access"
            || !matches!(
                java.field(verb, "field"),
                Some("GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "TRACE")
            )
        {
            return None;
        }
        let owner = verb.child_by_field_name("object")?;
        if types.declares_type(HTTP_METHOD)
            || !jdk::standard_receiver(java, types, owner, HTTP_METHOD)
        {
            return None;
        }
        (args.count() + 2, Some(verb))
    } else {
        (args.count() + 1, None)
    };
    if count < arity {
        return None;
    }
    let (client, client_binding) = local_origin(java, call.child_by_field_name("object")?, true)?;
    if !declared_as(java, types, client_binding, CLIENT)
        || !constructor_of(java, types, client, CLIENT)
        || arguments(client)?.next().is_some()
    {
        return None;
    }
    let (endpoint, endpoint_binding) = local_origin(java, url, false)?;
    let (literal, literal_binding, uri_owner) =
        if let Some((literal, binding)) = endpoint_text(java, types, url) {
            if !declared_as(java, types, endpoint_binding, STRING) {
                return None;
            }
            (
                literal,
                binding.filter(|binding| Some(*binding) != endpoint_binding),
                None,
            )
        } else {
            if count != arity || !declared_as(java, types, endpoint_binding, URI) {
                return None;
            }
            let created = constructor_of(java, types, endpoint, URI);
            let uri_owner = if created {
                endpoint.child_by_field_name("type")?
            } else {
                let owner = endpoint.child_by_field_name("object")?;
                if endpoint.kind() != "method_invocation"
                    || java.field(endpoint, "name") != Some("create")
                    || !jdk::standard_receiver(java, types, owner, URI)
                {
                    return None;
                }
                owner
            };
            let (value, binding) = endpoint_text(java, types, one_argument(endpoint)?)?;
            if !declared_as(java, types, binding, STRING) {
                return None;
            }
            (value, binding, Some(uri_owner))
        };
    if !jdk_transport::remote_http_literal(java, literal)
        && !(uri_owner.is_none()
            && count > arity
            && jdk::literal(java, literal).is_some_and(remote_path_template))
    {
        return None;
    }

    let mut anchor = java.location(method);
    anchor.snippet = "RestTemplate sends a cleartext HTTP request".into();
    let mut related = Vec::new();
    for (node, label) in [
        (Some(client), "Standard RestTemplate is constructed here"),
        (
            client_binding
                .filter(|binding| binding.start_position().row != client.start_position().row),
            "RestTemplate binding",
        ),
        (Some(literal), "Remote HTTP destination [redacted]"),
        (
            uri_owner.map(|_| endpoint),
            "Standard URI is constructed here [redacted]",
        ),
        (endpoint_binding, "Endpoint binding [redacted]"),
        (literal_binding, "URL binding [redacted]"),
        (
            uri_owner.and_then(|owner| jdk::binding_import(java, owner, URI)),
            "Standard URI resolves through this import",
        ),
        (http_verb, "Stock request method is selected here"),
        (
            http_verb
                .and_then(|verb| verb.child_by_field_name("object"))
                .and_then(|owner| jdk::binding_import(java, owner, HTTP_METHOD)),
            "Spring HTTP method resolves through this import",
        ),
        (
            client
                .child_by_field_name("type")
                .and_then(|ty| jdk::binding_import(java, ty, CLIENT)),
            "Spring RestTemplate resolves through this import",
        ),
    ] {
        let Some(node) = node else { continue };
        let mut evidence = java.location(node);
        evidence.snippet = label.into();
        related.push(evidence);
    }
    Some(RULE.finding(anchor, related))
}

fn remote_path_template(value: &str) -> bool {
    let Some((_, remainder)) = value.split_once("://") else {
        return false;
    };
    let Some((authority, path)) = remainder.split_once('/') else {
        return false;
    };
    if authority.contains(['{', '}']) || !path.contains('{') {
        return false;
    }
    let mut reduced = value[..value.len() - path.len()].to_owned();
    let mut remaining = path;
    while let Some((prefix, variable)) = remaining.split_once('{') {
        let Some((name, tail)) = variable.split_once('}') else {
            return false;
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return false;
        }
        reduced.push_str(prefix);
        reduced.push('x');
        remaining = tail;
    }
    reduced.push_str(remaining);
    jdk_transport::remote_http_destination(&reduced)
}

fn declared_as(
    java: &Java<'_>,
    types: &Hierarchy,
    binding: Option<Node<'_>>,
    expected: &str,
) -> bool {
    binding.is_none_or(|binding| {
        let declaration = if binding.kind() == "variable_declarator" {
            binding.parent()
        } else {
            Some(binding)
        };
        declaration
            .and_then(|node| node.child_by_field_name("type"))
            .is_some_and(|ty| {
                java.text(ty) == "var" || jdk::type_name_is(java, types, ty, expected)
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_stock_resttemplate_and_the_resolved_nonlocal_url_argument() {
        let directory = tempfile::tempdir().unwrap();
        let path = "Client.java";
        let root = directory.path();
        let source = r#"import org.springframework.web.client.RestTemplate;
import java.net.URI;
class Client {
    String text() {
        var client = new RestTemplate();
        String url = "http://catalog.example.invalid/items";
        return client.getForObject(url, String.class);
    }
    void uri() {
        URI endpoint = URI.create("http://catalog.example.invalid/items");
        new RestTemplate().delete(endpoint);
    }
    void quiet() {
        new RestTemplate().delete("http://localhost/items");
        new RestTemplate().delete("http://catalog.example.invalid/{id}");
        var client = new RestTemplate();
        configure(client);
        client.delete("http://catalog.example.invalid/items");
    }
}
"#;
        std::fs::write(root.join(path), source).unwrap();
        let hits: Vec<_> = super::super::run(root, &[path.into()])
            .into_iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [7, 11],
        );
        for (hit, expected) in hits.iter().zip([[1, 5, 6], [1, 10, 11]]) {
            let origins = hit.related_locations.as_ref().unwrap();
            assert!(expected
                .into_iter()
                .all(|line| origins.iter().any(|origin| origin.range.start_line == line)));
            assert!(origins
                .iter()
                .all(|origin| !origin.snippet.contains("catalog.example.invalid")));
        }
    }
}
