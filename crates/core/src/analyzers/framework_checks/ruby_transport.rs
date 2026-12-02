use std::{collections::HashSet, net::IpAddr};

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, location,
    ruby_syntax::{
        constant_path, import_applies, imports_library, literal_string, modifies_namespace,
    },
    text, Rule,
};
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

const FTP: Rule = Rule {
    id: "ruby-net-ftp-cleartext-login",
    category: "security",
    subcategories: &["web.insecure-transport"],
    title: "Ruby Net::FTP logs in over cleartext",
    message: "Use a transfer client with authenticated encryption, such as SFTP or FTPS with TLS verification.",
    reference: "https://github.com/ruby/net-ftp/blob/master/lib/net/ftp.rb",
};

const TELNET: Rule = Rule {
    id: "ruby-net-telnet-cleartext-connection",
    title: "Ruby Net::Telnet connects without encryption",
    message: "Use an authenticated SSH connection when connecting to a remote host.",
    reference: "https://github.com/ruby/net-telnet/blob/master/lib/net/telnet.rb",
    ..FTP
};

pub(super) const RULES: [&Rule; 2] = [&FTP, &TELNET];

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    if root.has_error()
        || !(source.contains("net/ftp") || source.contains("net/telnet"))
        || modifies_namespace(root, source, "Net")
    {
        return Vec::new();
    }
    let mut calls = Vec::new();
    let mut ftp_imports = Vec::new();
    let mut telnet_imports = Vec::new();
    for node in descendants(root).filter(|node| node.kind() == "call") {
        if imports_library(node, source, "net/ftp") {
            ftp_imports.push(node);
        } else if imports_library(node, source, "net/telnet") {
            telnet_imports.push(node);
        } else if let Some(receiver) = node.child_by_field_name("receiver") {
            if changes_net_library(node, receiver, source) {
                return Vec::new();
            }
            calls.push((node, receiver));
        }
    }
    calls
        .into_iter()
        .filter_map(|(call, receiver)| {
            let method = call.child_by_field_name("method")?;
            let name = text(method, source);
            let args = arguments(call);
            if constant_path(receiver, &["Net", "FTP"], source) && matches!(name, "new" | "open") {
                let import = ftp_imports
                    .iter()
                    .find(|import| import_applies(**import, call))?;
                if !plain_ftp_target(&args, source) {
                    return None;
                }
                let login = ftp_login(call, name, source)?;
                let mut login_point = location(path, login, source);
                sensitive.add(path, login_point.range.clone());
                login_point.snippet = "Login on the same cleartext FTP connection".into();
                let mut options = location(path, call.child_by_field_name("arguments")?, source);
                options.snippet = "FTP destination and TLS settings".into();
                return Some(FTP.finding(
                    transport_anchor(path, source, receiver, method),
                    vec![location(path, *import, source), options, login_point],
                ));
            }
            if constant_path(receiver, &["Net", "Telnet"], source)
                && name == "new"
                && direct_telnet_target(&args, source)
            {
                let import = telnet_imports
                    .iter()
                    .find(|import| import_applies(**import, call))?;
                let mut options = location(path, call.child_by_field_name("arguments")?, source);
                options.snippet = "Direct Telnet destination and options".into();
                return Some(TELNET.finding(
                    transport_anchor(path, source, receiver, method),
                    vec![location(path, *import, source), options],
                ));
            }
            None
        })
        .collect()
}

fn transport_anchor(
    path: &str,
    source: &str,
    receiver: Node<'_>,
    method: Node<'_>,
) -> autoreview_schema::Location {
    let mut point = location(path, method, source);
    point.snippet = source[receiver.start_byte()..method.end_byte()].into();
    point
}

fn arguments(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .into_iter()
        .flat_map(children)
        .filter(|arg| !arg.is_extra())
        .collect()
}

fn plain_ftp_target(args: &[Node<'_>], source: &str) -> bool {
    let Some((host, options)) = args.split_first() else {
        return false;
    };
    if !literal_string(*host, source).is_some_and(remote_host) {
        return false;
    }
    let [setting] = options else {
        return options.is_empty();
    };
    let pair = if setting.kind() == "hash" {
        let mut pairs = children(*setting).filter(|item| !item.is_extra());
        let first = pairs.next();
        first.filter(|_| pairs.next().is_none())
    } else {
        Some(*setting)
    };
    pair.and_then(|pair| {
        (pair.kind() == "pair").then_some((
            pair.child_by_field_name("key")?,
            pair.child_by_field_name("value")?,
        ))
    })
    .is_some_and(|(key, value)| {
        matches!(text(key, source), "ssl" | ":ssl") && value.kind() == "false"
    })
}

fn ftp_login<'tree>(call: Node<'tree>, name: &str, source: &str) -> Option<Node<'tree>> {
    let block = call.child_by_field_name("block");
    let (binding, login) = match (name, block) {
        ("new", None) => {
            let assignment = call.parent().filter(|item| item.kind() == "assignment")?;
            if assignment.child_by_field_name("right")? != call
                || !matches!(
                    assignment.parent()?.kind(),
                    "program" | "body_statement" | "block_body"
                )
            {
                return None;
            }
            let login =
                std::iter::successors(assignment.next_named_sibling(), Node::next_named_sibling)
                    .find(|item| !item.is_extra())?;
            (assignment.child_by_field_name("left")?, login)
        }
        ("open", Some(block)) => {
            let mut params =
                children(block.child_by_field_name("parameters")?).filter(|item| !item.is_extra());
            let binding = params.next()?;
            if params.next().is_some() {
                return None;
            }
            let login =
                children(block.child_by_field_name("body")?).find(|item| !item.is_extra())?;
            (binding, login)
        }
        _ => return None,
    };
    if binding.kind() != "identifier"
        || login.kind() != "call"
        || login.child_by_field_name("block").is_some()
    {
        return None;
    }
    let receiver = login.child_by_field_name("receiver")?;
    let login_method = login.child_by_field_name("method")?;
    (receiver.kind() == "identifier"
        && text(receiver, source) == text(binding, source)
        && text(login_method, source) == "login"
        && arguments(login).iter().all(|argument| {
            argument.kind() == "identifier" || literal_string(*argument, source).is_some()
        }))
    .then_some(login)
}

fn direct_telnet_target(args: &[Node<'_>], source: &str) -> bool {
    let pairs = if let [hash] = args {
        if hash.kind() == "hash" {
            children(*hash).filter(|item| !item.is_extra()).collect()
        } else {
            args.to_vec()
        }
    } else {
        args.to_vec()
    };
    let mut seen = HashSet::new();
    let mut remote = false;
    for pair in pairs {
        if pair.kind() != "pair" {
            return false;
        }
        let Some(key) = pair
            .child_by_field_name("key")
            .and_then(|key| literal_string(key, source))
        else {
            return false;
        };
        let Some(value) = pair.child_by_field_name("value") else {
            return false;
        };
        if !seen.insert(key) {
            return false;
        }
        match key {
            "Host" => remote = literal_string(value, source).is_some_and(remote_host),
            "Port" if value.kind() == "integer" => {
                if !text(value, source)
                    .parse::<u16>()
                    .is_ok_and(|port| port > 0)
                {
                    return false;
                }
            }
            "Telnetmode" if value.kind() == "true" => {}
            _ => return false,
        }
    }
    remote
}

fn remote_host(host: &str) -> bool {
    if let Ok(address) = host.parse::<IpAddr>() {
        return !address.is_loopback() && !address.is_unspecified();
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.contains('.')
        && !host.ends_with(".localhost")
        && host != "localhost.localdomain"
        && host
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix.bytes().any(|byte| byte.is_ascii_alphabetic()))
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn changes_net_library(call: Node<'_>, receiver: Node<'_>, source: &str) -> bool {
    let name = call
        .child_by_field_name("method")
        .map(|name| text(name, source));
    matches!(
        name,
        Some(
            "const_set"
                | "remove_const"
                | "class_eval"
                | "module_eval"
                | "define_method"
                | "define_singleton_method"
                | "prepend"
                | "extend"
                | "include"
        )
    ) && (constant_path(receiver, &["Net"], source)
        || constant_path(receiver, &["Net", "FTP"], source)
        || constant_path(receiver, &["Net", "Telnet"], source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn requires_owned_plain_transport_and_same_ftp_login() {
        let source = r#"require "net/ftp"
require "net/telnet"
def transfers
  ftp = Net::FTP.new("files.example.invalid")
  ftp.login
  Net::FTP.open("files.example.invalid", ssl: false) do |session|
    session.login
  end
  tls = Net::FTP.new("files.example.invalid", ssl: true)
  tls.login
  other = Net::FTP.new("files.example.invalid")
  tls.login
end
Net::Telnet::new("Host" => "console.example.invalid")
Net::Telnet.new("Host" => "console.example.invalid", "Proxy" => tunnel)
Net::Telnet.new("Host" => "localhost")
"#;
        let tree = parser_for(Language::Ruby)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let mut sensitive = SensitiveExcerpts::default();
        let hits = inspect("fixture.rb", source, tree.root_node(), &mut sensitive);
        assert_eq!(
            hits.iter()
                .map(|hit| (hit.location.range.start_line, hit.source.rule_id.as_deref()))
                .collect::<Vec<_>>(),
            [(4, Some(FTP.id)), (6, Some(FTP.id)), (14, Some(TELNET.id))],
        );
    }
}
