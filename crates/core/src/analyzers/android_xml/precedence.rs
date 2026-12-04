use std::{
    collections::BTreeSet,
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

use autoreview_schema::{AgentFinding, Location, Side};
use globset::GlobSet;
use roxmltree::{Attribute, Document, Node};

use super::{
    finding, missing_pin_expiration, named, read_xml_snapshot, source_lines, Rule, ANDROID,
    MANIFEST_CLEARTEXT, TOOLS,
};
use crate::analyzers::artifact_policy::snapshot_file_path;

mod gradle;

pub(in crate::analyzers) const MANIFEST_CLEARTEXT_IGNORED: Rule = Rule {
    id: "android-manifest-cleartext-ignored-by-network-security-config",
    title: "Android Network Security Config overrides the manifest cleartext setting",
    enabled_by: "Android manifest, Network Security Config, and minimum API level",
    ..MANIFEST_CLEARTEXT
};

const MAIN_MANIFEST: &str = "src/main/AndroidManifest.xml";

pub(super) fn candidate_manifests(paths: &[String]) -> BTreeSet<PathBuf> {
    paths
        .iter()
        .filter_map(|path| owning_module(Path::new(path)))
        .map(|module| module.join(MAIN_MANIFEST))
        .collect()
}

fn owning_module(path: &Path) -> Option<&Path> {
    if !path
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
    {
        return None;
    }
    let parent = path.parent()?;
    let name = path.file_name()?.to_str()?;
    if matches!(name, "build.gradle.kts" | "build.gradle") {
        return Some(parent);
    }
    let source_set = if name == "AndroidManifest.xml" {
        parent
    } else {
        let qualifier = parent.file_name()?.to_str()?;
        let res = parent.parent()?;
        if path.extension()? != "xml" || !xml_directory(qualifier) || res.file_name()? != "res" {
            return None;
        }
        res.parent()?
    };
    let src = source_set.parent()?;
    if src.file_name()? != "src" {
        return None;
    }
    src.parent()
}

pub(super) fn inspect(
    root: &Path,
    manifests: &BTreeSet<PathBuf>,
    pin_expiration: &GlobSet,
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    for manifest in manifests {
        inspect_manifest(root, manifest, pin_expiration, &mut findings);
    }
    findings
}

fn inspect_manifest(
    root: &Path,
    manifest: &Path,
    pin_expiration: &GlobSet,
    findings: &mut Vec<AgentFinding>,
) -> Option<()> {
    let module = manifest.parent()?.parent()?.parent()?;
    let manifest_source = read_xml_snapshot(root, manifest)?;
    let document = Document::parse(&manifest_source).ok()?;
    let manifest_node = document.root_element();
    if !named(manifest_node, "manifest") {
        return None;
    }
    let application = unique_child(manifest_node, "application")?;
    if application.attributes().any(|attribute| {
        attribute.namespace() == Some(TOOLS) && matches!(attribute.name(), "node" | "remove")
    }) {
        return None;
    }
    let cleartext = android_attribute(application, "usesCleartextTraffic")
        .filter(|attribute| matches!(attribute.value(), "true" | "false"));
    let linked = android_attribute(application, "networkSecurityConfig")?;
    let name = linked.value().strip_prefix("@xml/")?;
    if name.is_empty()
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }
    let filename = format!("{name}.xml");
    let config = module.join("src/main/res/xml").join(&filename);
    let expiration_required = pin_expiration.is_match(&config);
    if cleartext.is_none() && !expiration_required {
        return None;
    }
    let config_source = read_xml_snapshot(root, &config)?;
    let config_document = Document::parse(&config_source).ok()?;
    let config_node = config_document.root_element();
    if !named(config_node, "network-security-config")
        || !unambiguous_source_sets(root, module, &filename)?
    {
        return None;
    }
    let sdk = sdk_evidence(root, module, manifest, &manifest_source, manifest_node)?;
    let reference = location(
        manifest,
        &manifest_source,
        linked.range(),
        "Network Security Config reference",
    );
    if let Some(cleartext) = cleartext {
        let mut result = finding(
            &MANIFEST_CLEARTEXT_IGNORED,
            &portable(manifest),
            &manifest_source,
            cleartext,
            "The linked Network Security Config controls cleartext traffic at the declared minimum Android API level and above. Define the policy there and remove the redundant manifest attribute.",
        );
        result.related_locations = Some(vec![
            reference.clone(),
            location(
                &config,
                &config_source,
                config_node.range(),
                "Linked Network Security Config",
            ),
            sdk.clone(),
        ]);
        findings.push(result);
    }
    if expiration_required {
        let expired_pins = missing_pin_expiration(&portable(&config), &config_source, config_node);
        findings.extend(expired_pins.into_iter().map(|mut finding| {
            finding.related_locations = Some(vec![reference.clone(), sdk.clone()]);
            finding
        }));
    }
    Some(())
}

fn sdk_evidence(
    root: &Path,
    module: &Path,
    manifest: &Path,
    manifest_source: &str,
    node: Node<'_, '_>,
) -> Option<Location> {
    if present(&root.join(module).join("build.gradle"))?
        || module.ancestors().skip(1).any(|ancestor| {
            ["build.gradle", "build.gradle.kts"]
                .iter()
                .any(|name| present(&root.join(ancestor).join(name)) != Some(false))
        })
    {
        return None;
    }
    let script = module.join("build.gradle.kts");
    if present(&root.join(&script))? {
        let source = fs::read_to_string(snapshot_file_path(root, &script)?).ok()?;
        let (minimum, range) = gradle::literal_min_sdk(&source)?;
        return (minimum >= 24).then(|| {
            location(
                &script,
                &source,
                range,
                "Declared Gradle minimum Android API",
            )
        });
    }
    let minimum = android_attribute(unique_child(node, "uses-sdk")?, "minSdkVersion")?;
    decimal_min_sdk(minimum.value()).filter(|value| *value >= 24)?;
    Some(location(
        manifest,
        manifest_source,
        minimum.range(),
        "Declared manifest minimum Android API",
    ))
}

fn decimal_min_sdk(value: &str) -> Option<u32> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    u32::try_from(value.parse::<i32>().ok()?).ok()
}

fn unique_child<'a, 'source>(node: Node<'a, 'source>, name: &str) -> Option<Node<'a, 'source>> {
    let mut matches = node.children().filter(|child| named(*child, name));
    let child = matches.next()?;
    matches.next().is_none().then_some(child)
}

fn android_attribute<'a, 'source>(
    node: Node<'a, 'source>,
    name: &str,
) -> Option<Attribute<'a, 'source>> {
    node.attributes()
        .find(|item| item.name() == name && item.namespace() == Some(ANDROID))
}

fn xml_directory(name: &str) -> bool {
    name == "xml" || name.starts_with("xml-")
}

fn unambiguous_source_sets(root: &Path, module: &Path, filename: &str) -> Option<bool> {
    for set in snapshot_dir(root, &module.join("src"))?? {
        let set = set.ok()?;
        let set_name = set.file_name();
        let set_name = set_name.to_str()?;
        let kind = set.file_type().ok()?;
        if matches!(set_name, "test" | "androidTest") || kind.is_file() {
            continue;
        }
        let relative = module.join("src").join(set_name);
        if !kind.is_dir()
            || (set_name != "main" && present(&root.join(&relative).join("AndroidManifest.xml"))?)
        {
            return Some(false);
        }
        let Some(directories) = snapshot_dir(root, &relative.join("res"))? else {
            continue;
        };
        for directory in directories {
            let directory = directory.ok()?;
            let name = directory.file_name();
            let name = name.to_str()?;
            if !xml_directory(name) {
                continue;
            }
            let kind = directory.file_type().ok()?;
            if kind.is_symlink()
                || (kind.is_dir()
                    && !(set_name == "main" && name == "xml")
                    && present(&directory.path().join(filename))?)
            {
                return Some(false);
            }
        }
    }
    Some(true)
}

fn snapshot_dir(root: &Path, relative: &Path) -> Option<Option<fs::ReadDir>> {
    let path = root.join(relative);
    if !present(&path)? {
        return Some(None);
    }
    let canonical = path.canonicalize().ok()?;
    if !canonical.starts_with(root) || !path.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    fs::read_dir(canonical).ok().map(Some)
}

fn present(path: &Path) -> Option<bool> {
    match path.symlink_metadata() {
        Ok(_) => Some(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn portable(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn location(path: &Path, source: &str, range: std::ops::Range<usize>, snippet: &str) -> Location {
    Location {
        path: portable(path),
        range: source_lines(source, &range),
        snippet: snippet.into(),
        side: Side::New,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_resource_only_changes_to_the_manifest_and_sdk_evidence() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let manifest = "app/src/main/AndroidManifest.xml";
        let resource = "app/src/main/res/xml/network_security_config.xml";
        fs::create_dir_all(root.join(resource).parent().unwrap()).unwrap();
        fs::write(
            root.join(manifest),
            format!(
                r#"<manifest xmlns:a="{ANDROID}">
  <uses-sdk a:minSdkVersion="24" />
  <application a:usesCleartextTraffic="true"
      a:networkSecurityConfig="@xml/network_security_config" />
</manifest>"#
            ),
        )
        .unwrap();
        fs::write(root.join(resource), "<network-security-config />").unwrap();

        let review = super::super::run(root, &[resource.into()]).unwrap();
        assert!(review.coverage.is_empty());
        let [hit] = review.findings.as_slice() else {
            panic!("expected one manifest finding");
        };
        assert_eq!(
            hit.source.rule_id.as_deref(),
            Some(MANIFEST_CLEARTEXT_IGNORED.id)
        );
        assert_eq!(
            (hit.location.path.as_str(), hit.location.range.start_line),
            (manifest, 3)
        );
        let [link, config, sdk] = hit.related_locations.as_deref().unwrap() else {
            panic!("expected link, resource, and minimum SDK evidence");
        };
        assert_eq!((link.path.as_str(), link.range.start_line), (manifest, 4));
        assert_eq!(
            (config.path.as_str(), config.range.start_line),
            (resource, 1)
        );
        assert_eq!((sdk.path.as_str(), sdk.range.start_line), (manifest, 2));

        fs::create_dir_all(root.join("app/src/debug")).unwrap();
        fs::write(
            root.join("app/src/debug/AndroidManifest.xml"),
            "<manifest />",
        )
        .unwrap();
        let review = super::super::run(root, &[manifest.into()]).unwrap();
        let [hit] = review.findings.as_slice() else {
            panic!("expected the explicit cleartext declaration finding");
        };
        assert_eq!(hit.source.rule_id.as_deref(), Some(MANIFEST_CLEARTEXT.id));
    }
}
