mod apache;
mod auth0_jwt;
mod bindings;
mod commons_net;
mod smtp_session;
mod conditions;
mod constructor;
mod decompression;
mod digest;
mod executor_shutdown;
mod expression_evaluators;
mod fixed_size_list;
mod future_close;
mod hibernate;
mod jackson_policy;
mod hierarchy;
mod http_body;
mod jca;
mod jca_data;
mod jdbc_results;
mod jdk;
mod jdk_transport;
mod jjwt;
mod jsse;
mod ldap;
mod lifecycle;
mod mongodb;
mod nio_transfer;
mod nullability;
mod otel;
pub use nullability::run as run_nullability_regressions;
pub(super) use nullability::RULE as NULLABILITY_REGRESSION_RULE;
mod pagination;
mod posix_permissions;
mod raw_socket;
mod regex;
mod sdk_credentials;
mod repeated_queries;
mod servlet_cookie;
mod servlet_cors;
mod spel;
mod spring;
mod spring_request_mapping;
mod spring_transport;
mod sql;
mod transport;
mod unirest;
mod trust_callbacks;
mod xml_factory;
mod webflux_buffer;

use std::{collections::HashMap, path::Path};

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::{Node, Tree};

use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

use super::{children, descendants, location, parse_source, text};
use hierarchy::Hierarchy;

pub(super) use apache::{
    CLEARTEXT as APACHE_CLEARTEXT, DEPRECATED as APACHE_DEPRECATED,
    OLD_PROTOCOL as APACHE_OLD_PROTOCOL,
};
pub(super) use auth0_jwt::RULES as AUTH0_JWT_RULES;
pub(super) use commons_net::RULES as COMMONS_NET_RULES;
pub(super) use smtp_session::RULE as SMTP_SESSION_RULE;
pub(super) use conditions::{ASSIGNED_CONDITION_RULE, CONSTANT_CONDITION_RULE, SELF_COMPARISON_RULE};
pub(super) use constructor::RULE as CONSTRUCTOR_RULE;
pub(super) use decompression::RULE as DECOMPRESSION_RULE;
pub(super) use regex::RULE as REGEX_PARAMETER_RULE;
pub(super) use digest::{PASSWORD_MD5 as SPRING_PASSWORD_MD5_RULE, RULE as WEAK_HASH_RULE};
pub(super) use digest::digest_224_findings;
pub(super) use executor_shutdown::RULE as EXECUTOR_SHUTDOWN_RULE;
pub(super) use lifecycle::{CACHED_FAILURE, CLOSE_FROM_TASK};
pub(super) use jackson_policy::STALE_READER;
pub(super) const EXPRESSION_EVALUATOR_RULES: [&super::Rule; 2] = [
    &expression_evaluators::SCRIPT_RULE,
    &expression_evaluators::EL_RULE,
];
pub(super) use fixed_size_list::RULE as FIXED_SIZE_LIST_RULE;
pub(super) use future_close::RULE as FUTURE_CLOSE_RULE;
pub(super) use hibernate::RULE as HIBERNATE_RULE;
pub(super) use http_body::RULE as HTTP_BODY_OWNERSHIP;
pub(super) use webflux_buffer::RULE as WEBFLUX_BUFFER_OWNERSHIP;
pub(super) use jca::inspect_kotlin as inspect_kotlin_jca;
pub(super) use jca::FIXED_PARAMETER_RULES;
pub(super) use jca::{
    CIPHER_DEFAULT_AES_RULE, CIPHER_ECB_RULE, CIPHER_WEAK_RULE, DESEDE_RULE, DES_RULE,
    RSA_NO_PADDING_RULE, SSL_CONTEXT_OBSOLETE_RULE,
};
pub(super) use jca::{
    KOTLIN_APACHE_DEPRECATED, KOTLIN_COMMONS_DIGEST, KOTLIN_DIGEST_HEX, KOTLIN_NULL_CIPHER,
    KOTLIN_RSA_KEY_SIZE,
};
pub(super) use jca_data::{
    BLOWFISH_KEY_SIZE_RULE, DIGEST_HEX_RULE, NULL_CIPHER_RULE, RSA_KEY_SIZE_RULE,
};
pub(super) use jdbc_results::kotlin::{
    inspect as inspect_kotlin_jdbc, NULL_CHECK as KOTLIN_JDBC_NULL_CHECK,
    REEXECUTION as KOTLIN_JDBC_REEXECUTION,
};
pub(super) use jdbc_results::{REEXECUTED as JDBC_REEXECUTED, WRONG_COLUMN as JDBC_WRONG_COLUMN};
pub(super) use jdk_transport::RULES as JDK_TRANSPORT_RULES;
pub(super) use jjwt::RULES as JJWT_RULES;
pub(super) use jsse::{LEGACY_PROTOCOLS_RULE, UNSAFE_RENEGOTIATION_RULE};
pub(super) use ldap::{
    ANONYMOUS_PRINCIPAL as JNDI_ANONYMOUS_PRINCIPAL,
    EMPTY_SIMPLE_PASSWORD as JNDI_EMPTY_SIMPLE_PASSWORD, RULE as JNDI_CONSTRUCTED_FILTER_RULE,
};
pub(super) use mongodb::RULE as MONGODB_NOSQLI_RULE;
pub(super) use nio_transfer::{ACTIVE_VIEW as NIO_ACTIVE_VIEW, PARTIAL_WRITE as NIO_PARTIAL_WRITE};
pub(super) use otel::RULE as OTEL_RULE;
pub(super) use pagination::RULE as PAGINATION_RULE;
pub(super) use posix_permissions::RULE as POSIX_PERMISSIONS_RULE;
pub(super) use raw_socket::RULES as JVM_PLAIN_SOCKET_RULES;
pub(super) use servlet_cookie::{
    HTTP_ONLY as SERVLET_COOKIE_HTTP_ONLY, SECURE as SERVLET_COOKIE_SECURE,
};
pub(super) use servlet_cors::RULE as SERVLET_CORS_RULE;
pub(super) use spel::RULE as SPEL_RULE;
pub(super) use spring::RULE as SPRING_RULE;
pub(super) use spring_request_mapping::RULE as SPRING_REQUEST_MAPPING_RULE;
pub(super) use spring_transport::RULE as SPRING_RESTTEMPLATE_RULE;
pub(super) use unirest::RULE as UNIREST_TRANSPORT_RULE;
pub(super) use sql::{CONSTRUCTED as SQL_CONSTRUCTED, RUNTIME as SQL_RUNTIME};
pub(in crate::analyzers) use trust_callbacks::TrustCallbacks;
pub(super) use xml_factory::RULE as XML_FACTORY_RULE;

#[cfg(test)]
pub(super) fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let mut sensitive = SensitiveExcerpts::default();
    let mut findings = run_with_cookie_names(root, paths, &[], &mut sensitive, None);
    sensitive.redact(&mut findings);
    findings
}

pub(super) fn run_with_cookie_names(
    root: &Path,
    paths: &[String],
    session_cookie_names: &[String],
    sensitive: &mut SensitiveExcerpts,
    mut coverage: Option<&mut Vec<AnalysisCoverageIssue>>,
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    let Some(mut parser) = parser_for(Language::Java) else {
        return findings;
    };
    let mut entity_index = None;
    let mut hierarchy = None;
    let mut queries = coverage.is_some().then(|| repeated_queries::Queries::new(root));
    for path in paths.iter().filter(|path| path.ends_with(".java")) {
        let Some((source, tree)) = parse_source(&mut parser, &root.join(path)) else {
            continue;
        };
        let java = Java::new(path, &source, &tree);
        findings.extend(conditions::findings(&java));
        let types = hierarchy.get_or_insert_with(|| Hierarchy::load(root));
        findings.extend(sdk_credentials::findings(&java, types, sensitive));
        if let (Some(queries), Some(coverage)) = (&mut queries, coverage.as_deref_mut()) {
            findings.extend(queries.findings(&java, types, coverage));
        }
        if source.contains("ResultSet") && (source.contains("wasNull") || source.contains("executeQuery")) {
            findings.extend(jdbc_results::findings(&java, types));
        }
        if source.contains("ByteBuffer") && source.contains("hasRemaining") {
            findings.extend(nio_transfer::findings(&java, types));
        }
        if source.contains("AsynchronousFileChannel") && source.contains("isDone") {
            findings.extend(nio_transfer::async_findings(&java, types));
        }
        if source.contains("readAllBytes") && source.contains("readNBytes") {
            findings.extend(decompression::findings(&java, types));
        }
        if source.contains("ofInputStream") && source.contains("statusCode") {
            findings.extend(http_body::findings(&java, types));
        }
        findings.extend(webflux_buffer::findings(&java, types));
        findings.extend(lifecycle::findings(&java, types));
        findings.extend(jackson_policy::findings(&java, types));
        if source.contains("supplyAsync") && source.contains("cancel") && source.contains("close") {
            findings.extend(future_close::findings(&java, types));
        }
        if source.contains("asList") {
            findings.extend(fixed_size_list::findings(&java, types));
        }
        if source.contains("org.apache.http") || source.contains("org.apache.hc.client5") {
            findings.extend(apache::findings(&java, types));
        }
        if source.contains("com.auth0.jwt") && source.contains("sign") {
            findings.extend(auth0_jwt::findings(&java, types, sensitive));
        }
        if source.contains("com.auth0.jwt") && source.contains("setAuthentication") {
            findings.extend(auth0_jwt::unverified_authentication(&java, types));
        }
        if source.contains("io.jsonwebtoken")
            && (source.contains("compact") || source.contains("unsecured"))
        {
            findings.extend(jjwt::findings(&java, types));
        }
        findings.extend(regex::findings(&java, types));
        findings.extend(expression_evaluators::findings(&java));
        if (source.contains("HttpClient") && source.contains("send"))
            || source.contains("openConnection")
            || source.contains("openStream")
        {
            findings.extend(jdk_transport::findings(&java, types));
        }
        if source.contains("Socket")
            && source.contains("getOutputStream")
            && !source.contains("setSocketImplFactory")
        {
            findings.extend(raw_socket::java_findings(&java, types));
        }
        if source.contains("org.apache.commons.net") && source.contains("connect") {
            findings.extend(commons_net::findings(&java, types));
        }
        if source.contains("org.apache.commons.mail") && source.contains("setMailSession") {
            findings.extend(smtp_session::findings(&java, types));
        }
        if source.contains("kong.unirest") {
            findings.extend(unirest::findings(&java, types));
        }
        if source.contains("RestTemplate") {
            findings.extend(spring_transport::findings(&java, types));
        }
        if source.contains("setProperty") {
            findings.extend(jsse::findings(&java, types));
        }
        if source.contains("getInstance") {
            findings.extend(jca::findings(&java, types));
            if source.contains("ENCRYPT_MODE")
                && (source.contains("IvParameterSpec") || source.contains("GCMParameterSpec"))
            {
                findings.extend(jca::fixed_parameter_findings(&java, types));
            }
        }
        if ["MessageDigest", "DigestUtils", "Hashing"]
            .iter()
            .any(|owner| source.contains(owner))
        {
            findings.extend(digest::findings(&java, types));
        }
        if source.contains("NullCipher")
            || (source.contains("MessageDigest") && source.contains("toHexString"))
            || (source.contains("init")
                && (source.contains("KeyPairGenerator") || source.contains("KeyGenerator")))
        {
            findings.extend(jca_data::findings(&java, types));
        }
        if sql::candidate_source(&source) {
            findings.extend(sql::findings(&java, types));
        }
        if source.contains("javax.naming") && source.contains("search") {
            findings.extend(ldap::findings(&java, types));
        }
        if source.contains("javax.naming") && source.contains("InitialDirContext") {
            findings.extend(ldap::bind_findings(&java, types));
        }
        if source.contains("com.mongodb") || source.contains("BasicDBObject") {
            findings.extend(mongodb::findings(&java, types));
        }
        if source.contains("setPosixFilePermissions") {
            findings.extend(posix_permissions::findings(&java, types));
        }
        if source.contains("addCookie") {
            findings.extend(servlet_cookie::findings(&java, types, session_cookie_names));
        }
        if ["setHeader", "addHeader", "allowedOrigins", "addAllowedOrigin"]
            .iter()
            .any(|method| source.contains(method))
        {
            findings.extend(servlet_cors::findings(&java, types));
        }
        findings.extend(constructor::findings(&java, types));
        findings.extend(spring::findings(&java, types));
        if source.contains("RequestMapping") && source.contains("JdbcTemplate") {
            findings.extend(spring_request_mapping::findings(&java, types));
        }
        if source.contains("addShutdownHook") {
            findings.extend(executor_shutdown::findings(&java));
        }
        if source.contains("unpaged") {
            findings.extend(pagination::findings(&java));
        }
        if source.contains("makeCurrent") {
            findings.extend(otel::findings(&java));
        }
        if source.contains("parseExpression") {
            findings.extend(spel::findings(&java));
        }
        findings.extend(xml_factory::findings(&java, types));
        if source.contains("getResultList") {
            let entities = entity_index.get_or_insert_with(|| hibernate::index(root));
            findings.extend(hibernate::findings(&java, entities));
        }
    }
    findings
}

pub(super) struct Java<'a> {
    path: &'a str,
    source: &'a str,
    root: Node<'a>,
    package: &'a str,
    imports: HashMap<&'a str, &'a str>,
    wildcards: Vec<&'a str>,
}

impl<'a> Java<'a> {
    fn new(path: &'a str, source: &'a str, tree: &'a Tree) -> Self {
        let root = tree.root_node();
        let mut java = Self {
            path,
            source,
            root,
            package: "",
            imports: HashMap::new(),
            wildcards: Vec::new(),
        };
        for node in children(root) {
            match node.kind() {
                "package_declaration" => {
                    java.package = node.named_child(0).map_or("", |name| java.text(name))
                }
                "import_declaration" => java.import(node),
                _ => {}
            }
        }
        java
    }

    fn import(&mut self, node: Node<'a>) {
        let name = self.import_name(node);
        if name.starts_with("static ") {
            return;
        }
        if let Some(pkg) = name.strip_suffix(".*") {
            self.wildcards.push(pkg);
        } else if let Some((_, short)) = name.rsplit_once('.') {
            self.imports.insert(short, name);
        }
    }

    fn import_name(&self, node: Node<'_>) -> &'a str {
        self.text(node)
            .trim_start_matches("import")
            .trim_end_matches(';')
            .trim()
    }

    fn text(&self, node: Node<'_>) -> &'a str {
        text(node, self.source)
    }

    fn field(&self, node: Node<'_>, name: &str) -> Option<&'a str> {
        node.child_by_field_name(name).map(|node| self.text(node))
    }

    fn resolves(&self, actual: &str, qualified: &str) -> bool {
        if actual == qualified {
            return true;
        }
        let Some((package, name)) = qualified.rsplit_once('.') else {
            return false;
        };
        name == actual
            && self.imports.get(actual).map_or_else(
                || self.wildcards.contains(&package),
                |import| *import == qualified,
            )
    }

    fn annotation(&self, node: Node<'a>, qualified: &str) -> Option<Node<'a>> {
        annotations(node).find(|annotation| {
            self.field(*annotation, "name")
                .is_some_and(|name| self.resolves(name, qualified))
        })
    }

    fn location(&self, node: Node<'_>) -> autoreview_schema::Location {
        location(self.path, node, self.source)
    }

    fn parsed_nodes(&self, kind: &'static str) -> impl Iterator<Item = Node<'a>> {
        std::iter::once(self.root)
            .filter(|root| !root.has_error())
            .flat_map(descendants)
            .filter(move |node| node.kind() == kind)
    }

    fn finding(
        &self,
        rule: &super::Rule,
        anchor: Node<'a>,
        evidence: impl IntoIterator<Item = Node<'a>>,
    ) -> AgentFinding {
        rule.finding_at(self.path, self.source, anchor, evidence)
    }
}

fn annotations(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node)
        .find(|node| node.kind() == "modifiers")
        .into_iter()
        .flat_map(children)
        .filter(|node| matches!(node.kind(), "annotation" | "marker_annotation"))
}

fn class_members(class: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    class
        .child_by_field_name("body")
        .into_iter()
        .flat_map(children)
}

fn containing<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    std::iter::successors(node.parent(), |node| node.parent()).find(|node| node.kind() == kind)
}

fn modifiers(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let Some(modifiers) = children(node).find(|child| child.kind() == "modifiers") else {
        return Vec::new().into_iter();
    };
    let mut cursor = modifiers.walk();
    modifiers
        .children(&mut cursor)
        .collect::<Vec<_>>()
        .into_iter()
}

fn source_files(root: &Path) -> Vec<std::path::PathBuf> {
    let mut pending = vec![root.to_owned()];
    let mut java = Vec::new();
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() && source_directory(&entry.file_name()) {
                pending.push(path);
            } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "java") {
                java.push(path);
            }
        }
    }
    java
}

fn source_directory(name: &std::ffi::OsStr) -> bool {
    !name.to_string_lossy().starts_with('.')
        && !matches!(
            name.to_str(),
            Some("target" | "build" | "node_modules" | "vendor" | "out")
        )
}
