use std::path::Path;

use autoreview_schema::{Location, LocationRange, Side};
use roxmltree::{Document, Node};

use super::access::BootAccessProfile;
use crate::analyzers::{artifact_policy::read_xml_snapshot, spring_config::application_module};

pub(super) struct Declaration {
    pub(super) profile: BootAccessProfile,
    pub(super) modern_only: bool,
    pub(super) evidence: Location,
}

pub(super) fn declared(root: &Path, application: &Path) -> Option<Declaration> {
    let manifest = application_module(application)?.join("pom.xml");
    let source = read_xml_snapshot(root, &manifest)?;
    let document = Document::parse(&source).ok()?;
    let project = document.root_element();
    if project.tag_name().name() != "project"
        || children(project, "profiles").next().is_some()
        || children(project, "dependencyManagement").next().is_some()
        || children(project, "properties").any(|properties| {
            properties
                .children()
                .filter(Node::is_element)
                .any(|property| {
                    matches!(
                        property.tag_name().name(),
                        "spring-boot.version" | "spring.boot.version"
                    )
                })
        })
        || children(project, "packaging").next().is_some() && field(project, "packaging")? != "jar"
    {
        return None;
    }
    let parent = child(project, "parent")?;
    if field(parent, "groupId")? != "org.springframework.boot"
        || field(parent, "artifactId")? != "spring-boot-starter-parent"
    {
        return None;
    }
    let version = child(parent, "version")?;
    if version.children().any(|node| node.is_element()) {
        return None;
    }
    let release = version.text()?.trim();
    let mut components = release.split('.').map(str::parse::<u32>);
    let major = components.next()?.ok()?;
    let minor = components.next()?.ok()?;
    components.next()?.ok()?;
    if components.next().is_some()
        || !release
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    let profile = match (major, minor) {
        (3, 0..=3) => BootAccessProfile::Legacy,
        (3, 4) => BootAccessProfile::Boot34,
        (3, 5) | (4, 0) => BootAccessProfile::HeapDumpOptIn,
        _ => return None,
    };
    let dependencies = child(project, "dependencies")?;
    let mut actuator = false;
    let mut web = false;
    for dependency in children(dependencies, "dependency") {
        if field(dependency, "groupId") != Some("org.springframework.boot") {
            continue;
        }
        let artifact = field(dependency, "artifactId")?;
        if children(dependency, "version").next().is_some()
            || children(dependency, "exclusions").next().is_some()
        {
            return None;
        }
        if matches!(field(dependency, "scope"), Some(scope) if scope != "compile" && scope != "runtime")
            || matches!(field(dependency, "type"), Some(kind) if kind != "jar")
        {
            continue;
        }
        actuator |= artifact == "spring-boot-starter-actuator";
        web |= matches!(
            artifact,
            "spring-boot-starter-web"
                | "spring-boot-starter-webflux"
                | "spring-boot-starter-webmvc"
        );
    }
    if !actuator || !web {
        return None;
    }
    let line = document.text_pos_at(version.range().start).row;
    Some(Declaration {
        profile,
        modern_only: major == 4,
        evidence: Location {
            path: manifest.to_string_lossy().replace('\\', "/"),
            range: LocationRange {
                start_line: line,
                end_line: Some(line),
                ..Default::default()
            },
            snippet: format!("Spring Boot parent {release}"),
            side: Side::New,
        },
    })
}

fn children<'a, 'input>(
    node: Node<'a, 'input>,
    name: &'static str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.is_element() && child.tag_name().name() == name)
}

fn child<'a, 'input>(node: Node<'a, 'input>, name: &'static str) -> Option<Node<'a, 'input>> {
    let mut matches = children(node, name);
    let item = matches.next()?;
    matches.next().is_none().then_some(item)
}

fn field<'a>(node: Node<'a, '_>, name: &'static str) -> Option<&'a str> {
    Some(child(node, name)?.text()?.trim())
}
