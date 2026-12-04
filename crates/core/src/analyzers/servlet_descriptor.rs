use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    path::Path,
};

use anyhow::Result;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location};
use roxmltree::{Document, Node};

use super::artifact_policy::{read_xml_snapshot, source_lines, Rule};

const TOOL: &str = "autoreview-servlet-descriptor";
const NAMESPACES: &[&str] = &[
    "http://java.sun.com/xml/ns/j2ee",
    "http://java.sun.com/xml/ns/javaee",
    "http://xmlns.jcp.org/xml/ns/javaee",
    "https://jakarta.ee/xml/ns/jakartaee",
];

pub(super) const UNCOVERED_METHODS: Rule = Rule {
    id: "java-servlet-uncovered-http-methods",
    category: "security",
    subcategory: "auth.authorization",
    tool: TOOL,
    title: "Servlet descriptor leaves HTTP methods uncovered for a URL pattern",
    reference: "https://jakarta.ee/specifications/servlet/6.0/jakarta-servlet-spec-6.0#uncovered-http-protocol-methods",
    enabled_by: "WEB-INF/web.xml",
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    let mut paths = paths
        .iter()
        .filter(|path| Path::new(path).ends_with("WEB-INF/web.xml"))
        .peekable();
    if paths.peek().is_none() {
        return Ok(Review::default());
    }
    let root = root.canonicalize()?;
    let mut review = Review::default();
    for path in paths {
        let Some(source) = read_xml_snapshot(&root, Path::new(path)) else {
            if root.join(path).symlink_metadata().is_ok() {
                review.coverage.push(issue(path, "read_failed", None));
            }
            continue;
        };
        match Document::parse(&source) {
            Ok(document) => review
                .findings
                .extend(inspect(path, &source, document.root_element())),
            Err(error) => review
                .coverage
                .push(issue(path, "parse_failed", Some(error.pos().row))),
        }
    }
    Ok(review)
}

fn issue(path: &str, reason: &str, line: Option<u32>) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.into()),
        line,
        rule: Some(UNCOVERED_METHODS.id.into()),
        detail: "Could not read or parse the Servlet deployment descriptor".into(),
    }
}

#[derive(Default)]
struct Coverage<'a> {
    includes: BTreeSet<&'a str>,
    omissions: Option<BTreeSet<&'a str>>,
}

impl<'a> Coverage<'a> {
    fn extend(&mut self, names: &BTreeSet<&'a str>, has_omissions: bool) {
        if names.is_empty() {
            self.omissions = Some(BTreeSet::new());
        } else if has_omissions {
            // A method is excluded from the union only if every omission
            // list excludes it and no explicit list includes it.
            match &mut self.omissions {
                Some(previous) => previous.retain(|method| names.contains(method)),
                None => self.omissions = Some(names.clone()),
            }
        } else {
            self.includes.extend(names);
        }
    }

    fn contains(&self, method: &str) -> bool {
        self.includes.contains(method)
            || self
                .omissions
                .as_ref()
                .is_some_and(|omissions| !omissions.contains(method))
    }

    fn extends_beyond(&self, other: &Self) -> bool {
        self.includes.iter().any(|method| !other.contains(method))
            || self.omissions.as_ref().is_some_and(|omissions| {
                other.omissions.as_ref().is_none_or(|excluded| {
                    excluded.iter().any(|method| {
                        !omissions.contains(method) && !other.includes.contains(method)
                    })
                })
            })
    }
}

#[derive(Clone, Copy)]
enum Authorization {
    Permit,
    Roles,
    Deny,
}

struct Protection {
    authorization: Authorization,
    transport: bool,
}

#[derive(Default)]
struct Methods<'a> {
    anchor: Range<usize>,
    evidence: Vec<Range<usize>>,
    covered: Coverage<'a>,
    permitted: Coverage<'a>,
    role_required: Coverage<'a>,
    cleartext: Coverage<'a>,
    protected_transport: Coverage<'a>,
    denies_access: bool,
    ambiguous: bool,
}

impl Methods<'_> {
    fn new(anchor: Range<usize>) -> Self {
        Self {
            anchor,
            ..Self::default()
        }
    }

    fn has_protection(&self) -> bool {
        // A denying constraint takes precedence. Role requirements and
        // protected transport can be relaxed by overlapping constraints.
        self.denies_access
            || self.role_required.extends_beyond(&self.permitted)
            || self.protected_transport.extends_beyond(&self.cleartext)
    }
}

fn constraint_protection(constraint: Node<'_, '_>, namespace: &str) -> Option<Protection> {
    let mut authorization = None;
    let mut transport = None;
    for node in constraint.children() {
        if node.has_tag_name((namespace, "auth-constraint")) {
            let mut requires_role = false;
            for child in node.children() {
                if child.is_comment() || child.has_tag_name((namespace, "description")) {
                    continue;
                }
                if child.has_tag_name((namespace, "role-name")) {
                    plain_value(child)?;
                    requires_role = true;
                } else if !child.is_text()
                    || !child.text().is_some_and(|text| text.trim().is_empty())
                {
                    return None;
                }
            }
            let value = if requires_role {
                Authorization::Roles
            } else {
                Authorization::Deny
            };
            if authorization.replace(value).is_some() {
                return None;
            }
        } else if node.has_tag_name((namespace, "user-data-constraint")) {
            let mut guarantees = node
                .children()
                .filter(|child| child.has_tag_name((namespace, "transport-guarantee")));
            let value = match plain_value(guarantees.next()?)? {
                "NONE" => false,
                "INTEGRAL" | "CONFIDENTIAL" => true,
                _ => return None,
            };
            if guarantees.next().is_some() || transport.replace(value).is_some() {
                return None;
            }
        }
    }
    Some(Protection {
        authorization: authorization.unwrap_or(Authorization::Permit),
        transport: transport.unwrap_or(false),
    })
}

fn inspect(path: &str, source: &str, app: Node<'_, '_>) -> Vec<AgentFinding> {
    let Some(namespace) = app
        .tag_name()
        .namespace()
        .filter(|namespace| NAMESPACES.contains(namespace))
    else {
        return Vec::new();
    };
    if app.tag_name().name() != "web-app"
        || app
            .children()
            .any(|node| node.has_tag_name((namespace, "deny-uncovered-http-methods")))
    {
        return Vec::new();
    }

    let mut patterns = BTreeMap::new();
    for constraint in app
        .children()
        .filter(|node| node.has_tag_name((namespace, "security-constraint")))
    {
        let protection = constraint_protection(constraint, namespace);
        for collection in constraint
            .children()
            .filter(|node| node.has_tag_name((namespace, "web-resource-collection")))
        {
            let method_nodes = collection
                .children()
                .filter(|node| {
                    node.has_tag_name((namespace, "http-method"))
                        || node.has_tag_name((namespace, "http-method-omission"))
                })
                .collect::<Vec<_>>();
            let has_omissions = method_nodes
                .iter()
                .any(|node| node.tag_name().name() == "http-method-omission");
            let mixed = has_omissions
                && method_nodes
                    .iter()
                    .any(|node| node.tag_name().name() == "http-method");
            let names = method_nodes
                .iter()
                .map(|node| method_name(*node))
                .collect::<Option<BTreeSet<_>>>();
            for pattern in collection
                .children()
                .filter(|node| node.has_tag_name((namespace, "url-pattern")))
            {
                let Some(value) = plain_value(pattern).filter(|value| is_url_pattern(value)) else {
                    continue;
                };
                let state = patterns
                    .entry(value)
                    .or_insert_with(|| Methods::new(pattern.range()));
                let (Some(names), Some(protection)) =
                    (names.as_ref().filter(|_| !mixed), &protection)
                else {
                    state.ambiguous = true;
                    continue;
                };
                state
                    .evidence
                    .extend(method_nodes.iter().map(|node| node.range()));
                state.covered.extend(names, has_omissions);
                match protection.authorization {
                    Authorization::Permit => state.permitted.extend(names, has_omissions),
                    Authorization::Roles => state.role_required.extend(names, has_omissions),
                    Authorization::Deny => state.denies_access = true,
                }
                if protection.transport {
                    state.protected_transport.extend(names, has_omissions);
                } else {
                    state.cleartext.extend(names, has_omissions);
                }
            }
        }
    }

    let mut findings = Vec::new();
    for (_, state) in patterns {
        if state.ambiguous || !state.has_protection() {
            continue;
        }
        let message = if let Some(omissions) = &state.covered.omissions {
            let uncovered = omissions
                .difference(&state.covered.includes)
                .copied()
                .collect::<Vec<_>>();
            if uncovered.is_empty() {
                continue;
            }
            format!(
                "The combined constraints for this URL pattern leave {} uncovered in this descriptor. Cover those methods or deny uncovered methods where supported.",
                uncovered.join(", ")
            )
        } else {
            "The combined constraints for this URL pattern cover only the listed methods in this descriptor. Cover the remaining methods or deny uncovered methods where supported.".into()
        };
        let mut finding = UNCOVERED_METHODS.finding(
            path,
            source_lines(source, &state.anchor),
            "Servlet security constraint URL pattern",
            message,
        );
        finding.related_locations = Some(
            state
                .evidence
                .iter()
                .map(|span| Location {
                    range: source_lines(source, span),
                    snippet: "HTTP method declaration".into(),
                    ..finding.location.clone()
                })
                .collect(),
        );
        findings.push(finding);
    }
    findings.sort_by_key(|finding| finding.location.range.start_line);
    findings
}

fn plain_value<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    let mut children = node.children().filter(|node| !node.is_comment());
    let text = children.next().filter(Node::is_text)?.text()?.trim();
    (children.next().is_none() && !text.is_empty()).then_some(text)
}

fn method_name<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    let value = plain_value(node)?;
    value
        .bytes()
        .all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        .then_some(value)
}

fn is_url_pattern(value: &str) -> bool {
    (value.starts_with('/') || value.starts_with("*."))
        && !value.contains(['$', '{', '}', '\\', '?', '#'])
        && !value.chars().any(char::is_whitespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servlet_method_coverage_unions_lists_and_intersects_omissions_per_pattern() {
        let source = r#"<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">
<security-constraint>
  <web-resource-collection><url-pattern>/admin/*</url-pattern><http-method>GET</http-method></web-resource-collection>
  <web-resource-collection><url-pattern>/admin/*</url-pattern><http-method>POST</http-method></web-resource-collection>
  <web-resource-collection><url-pattern>/*</url-pattern></web-resource-collection>
  <auth-constraint><role-name>reporter</role-name></auth-constraint>
</security-constraint>
<security-constraint>
  <web-resource-collection><url-pattern>/full/*</url-pattern><http-method-omission>OPTIONS</http-method-omission></web-resource-collection>
  <web-resource-collection><url-pattern>/full/*</url-pattern><http-method>OPTIONS</http-method></web-resource-collection>
  <web-resource-collection><url-pattern>/omits/*</url-pattern><http-method-omission>OPTIONS</http-method-omission><http-method-omission>HEAD</http-method-omission></web-resource-collection>
  <web-resource-collection><url-pattern>/omits/*</url-pattern><http-method-omission>OPTIONS</http-method-omission></web-resource-collection>
  <web-resource-collection><url-pattern>/unknown/*</url-pattern><http-method>GET</http-method><http-method-omission>OTHER</http-method-omission></web-resource-collection>
  <auth-constraint><role-name>reporter</role-name></auth-constraint>
</security-constraint>
</web-app>"#;
        let root = Document::parse(source).unwrap();
        let results = inspect("WEB-INF/web.xml", source, root.root_element());
        assert_eq!(
            results
                .iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [3, 11]
        );
        assert_eq!(results[0].related_locations.as_ref().unwrap().len(), 2);
        assert!(results[1].message.contains("OPTIONS uncovered"));
        assert!(!results[1].message.contains("HEAD"));

        let denied = source.replace("</web-app>", "<deny-uncovered-http-methods/></web-app>");
        let root = Document::parse(&denied).unwrap();
        assert!(inspect("WEB-INF/web.xml", &denied, root.root_element()).is_empty());
    }

    #[test]
    fn servlet_method_coverage_requires_effective_protection() {
        let source = r#"<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">
<security-constraint>
  <web-resource-collection><url-pattern>/reports</url-pattern><http-method>GET</http-method></web-resource-collection>
  <auth-constraint><role-name>reporter</role-name></auth-constraint>
  <user-data-constraint><transport-guarantee>CONFIDENTIAL</transport-guarantee></user-data-constraint>
</security-constraint>
<security-constraint>
  <web-resource-collection><url-pattern>/reports</url-pattern><http-method>GET</http-method></web-resource-collection>
  <user-data-constraint><transport-guarantee>NONE</transport-guarantee></user-data-constraint>
</security-constraint>
</web-app>"#;
        let root = Document::parse(source).unwrap();
        assert!(inspect("WEB-INF/web.xml", source, root.root_element()).is_empty());

        let denied = source.replace(
            "<auth-constraint><role-name>reporter</role-name></auth-constraint>",
            "<auth-constraint/>",
        );
        let root = Document::parse(&denied).unwrap();
        assert_eq!(
            inspect("WEB-INF/web.xml", &denied, root.root_element()).len(),
            1
        );

        let overlap_only = source.replacen(
            "<http-method>GET</http-method>",
            "<http-method-omission>POST</http-method-omission>",
            1,
        );
        let root = Document::parse(&overlap_only).unwrap();
        let results = inspect("WEB-INF/web.xml", &overlap_only, root.root_element());
        assert_eq!(results.len(), 1);
        assert!(results[0].message.contains("POST uncovered"));
    }
}
