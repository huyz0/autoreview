use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants, jdk,
    raw_socket::remote_endpoint,
    transport::{adjacent_local_origin, arguments, constructor_of, local_origin},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::{location, Rule};

const FTP: Rule = Rule {
    id: "java-commons-net-ftp-cleartext-connection",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Apache Commons Net opens a cleartext FTP connection",
    message: "Use SFTP or verified FTPS for the remote connection.",
    reference: "https://commons.apache.org/proper/commons-net/apidocs/org/apache/commons/net/ftp/FTPClient.html",
};

const TELNET: Rule = Rule {
    id: "java-commons-net-telnet-cleartext-connection",
    title: "Apache Commons Net opens a cleartext Telnet connection",
    message: "Use an SSH client that verifies the remote server identity.",
    reference: "https://commons.apache.org/proper/commons-net/apidocs/org/apache/commons/net/telnet/TelnetClient.html",
    ..FTP
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 2] = [&FTP, &TELNET];

const CLIENTS: [(&str, &Rule, &str); 2] = [
    ("org.apache.commons.net.ftp.FTPClient", &FTP, "21"),
    ("org.apache.commons.net.telnet.TelnetClient", &TELNET, "23"),
];

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| {
            node.kind() == "method_invocation" && java.field(*node, "name") == Some("connect")
        })
        .filter_map(|call| connect(java, types, call))
        .collect()
}

fn connect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    if call.has_error() {
        return None;
    }
    let creation = adjacent_local_origin(java, call.child_by_field_name("object")?, call)?;
    let (qualified, rule, default_port) = CLIENTS.into_iter().find(|(qualified, _, _)| {
        !types.declares_type(qualified) && constructor_of(java, types, creation, qualified)
    })?;
    if arguments(creation)?.next().is_some() {
        return None;
    }
    let mut args = arguments(call)?;
    let (host, host_binding) = local_origin(java, args.next()?, false)?;
    let host_name = jdk::literal(java, host)?;
    if host_binding.is_some_and(|binding| {
        declared_type(binding).is_none_or(|ty| {
            java.text(ty) != "var" && !jdk::type_name_is(java, types, ty, "java.lang.String")
        })
    }) {
        return None;
    }
    let (port, port_binding) = if let Some(port_argument) = args.next() {
        let (port, binding) = local_origin(java, port_argument, false)?;
        if port.kind() != "decimal_integer_literal"
            || binding.is_some_and(|binding| {
                declared_type(binding).is_none_or(|ty| !matches!(java.text(ty), "int" | "var"))
            })
        {
            return None;
        }
        (java.text(port), binding)
    } else {
        (default_port, None)
    };
    if args.next().is_some() || !remote_endpoint(host_name, port) {
        return None;
    }
    let mut related = vec![location(java.path, creation, java.source)];
    related.extend(
        [host_binding, port_binding]
            .into_iter()
            .flatten()
            .map(|origin| location(java.path, origin, java.source)),
    );
    if let Some(import) = creation
        .child_by_field_name("type")
        .and_then(|ty| jdk::binding_import(java, ty, qualified))
    {
        related.push(location(java.path, import, java.source));
    }
    Some(rule.finding(
        location(java.path, call.child_by_field_name("name")?, java.source),
        related,
    ))
}

fn declared_type(binding: Node<'_>) -> Option<Node<'_>> {
    let owner = if binding.kind() == "variable_declarator" {
        binding.parent()?
    } else {
        binding
    };
    owner.child_by_field_name("type")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_literal_connections_on_the_bound_commons_net_type() {
        let directory = tempfile::tempdir().unwrap();
        let path = "Transfer.java";
        let root = directory.path();
        let source = r#"import org.apache.commons.net.ftp.FTPClient;
class Transfer {
    void send() throws Exception {
        String host = "ftp.example.invalid";
        int port = 21;
        FTPClient transfer = new FTPClient();
        transfer.connect(host, port);
    }
}
"#;
        std::fs::write(root.join(path), source).unwrap();
        let findings = super::super::run(root, &[path.into()]);
        let hit = findings
            .iter()
            .find(|hit| hit.source.rule_id.as_deref() == Some(FTP.id))
            .unwrap();
        assert_eq!(hit.location.range.start_line, 7);
        let origins: Vec<_> = hit
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .map(|location| location.range.start_line)
            .collect();
        assert_eq!(origins, [6, 4, 5, 1]);

        std::fs::write(
            root.join("FTPClient.java"),
            "package org.apache.commons.net.ftp; public class FTPClient { public void connect(String host, int port) {} }",
        )
        .unwrap();
        assert!(super::super::run(root, &[path.into()]).iter().all(|hit| hit
            .source
            .rule_id
            .as_deref()
            != Some(FTP.id)));
    }
}
