use std::{
    collections::BTreeSet,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use semver::Version;
use serde_yaml::Value;
use tree_sitter::Node;

use super::{read_snapshot_file, source_lines, Rule};

const GEMFILE: &str = "Gemfile";
const GEMFILE_LOCK: &str = "Gemfile.lock";
const GEMS: &str = "gems.rb";
const GEMS_LOCK: &str = "gems.locked";

pub(super) const RULE: Rule = Rule {
    id: "bundler-public-source-short-cooldown",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-bundler",
    title: "Public RubyGems source declares a cooldown below seven days",
    reference: "https://blog.rubygems.org/2026/06/03/cooldown-let-new-gems-be-vetted.html",
    enabled_by:
        "Gemfile or gems.rb paired with a stable Bundler 4.0.13+ lockfile within major version 4",
};

pub(super) fn changed_manifests(changed: &[String]) -> BTreeSet<PathBuf> {
    let mut manifests = BTreeSet::new();
    for path in changed.iter().map(Path::new) {
        if !path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
            || path.components().any(|part| part.as_os_str() == "vendor")
        {
            continue;
        }
        let (Some(parent), Some(name)) = (
            path.parent(),
            path.file_name().and_then(|name| name.to_str()),
        ) else {
            continue;
        };
        if parent
            .components()
            .any(|part| part.as_os_str() == ".bundle")
        {
            if name == "config" && parent.file_name().is_some_and(|dir| dir == ".bundle") {
                if let Some(project) = parent
                    .parent()
                    .filter(|dir| !dir.components().any(|part| part.as_os_str() == ".bundle"))
                {
                    manifests.extend([project.join(GEMFILE), project.join(GEMS)]);
                }
            }
            continue;
        }
        match name {
            GEMFILE | GEMFILE_LOCK => manifests.insert(parent.join(GEMFILE)),
            GEMS | GEMS_LOCK => manifests.insert(parent.join(GEMS)),
            _ => continue,
        };
    }
    manifests
}

pub(super) fn inspect(root: &Path, manifest: &Path) -> Option<AgentFinding> {
    let directory = manifest.parent()?;
    let (alternative, lock_name) = match manifest.file_name()?.to_str()? {
        GEMFILE => (GEMS, GEMFILE_LOCK),
        GEMS => (GEMFILE, GEMS_LOCK),
        _ => return None,
    };
    if root
        .join(directory.join(alternative))
        .symlink_metadata()
        .is_ok()
    {
        return None;
    }
    let lockfile = directory.join(lock_name);
    let lock = read_snapshot_file(root, &lockfile)?;
    let version = supported_pin(&lock)?;
    let config = config_evidence(root, &directory.join(".bundle").join("config"))?;
    let source = read_snapshot_file(root, manifest)?;
    let tree = parser_for(Language::Ruby)?.parse(&source, None)?;
    let syntax = tree.root_node();
    if syntax.has_error() || custom_source_dsl(syntax, &source) {
        return None;
    }
    let mut declarations = children(syntax).filter_map(|call| public_source(call, &source));
    let cooldown = declarations.next()??;
    if declarations.next().is_some() {
        return None;
    }
    let days = text(cooldown, &source).parse::<u8>().ok()?;
    if cooldown.kind() != "integer" || days > 6 {
        return None;
    }
    let mut finding = RULE.finding(
        &repo_path(manifest),
        source_lines(&source, &cooldown.byte_range()),
        &format!("cooldown: {days}"),
        "Set the public source cooldown to at least seven days if this project uses a seven-day release-age policy.".into(),
    );
    let mut related = vec![point(
        &lockfile,
        version,
        "Supported Bundler version in this lockfile",
    )];
    related.extend(config);
    finding.related_locations = Some(related);
    Some(finding)
}

fn custom_source_dsl(root: Node<'_>, source: &str) -> bool {
    let mut nodes = vec![root];
    let mut cursor = root.walk();
    while let Some(node) = nodes.pop() {
        let declaration = match node.kind() {
            "method" | "singleton_method" => node.child_by_field_name("name"),
            "alias" => node.child_by_field_name("alias"),
            _ => None,
        };
        if declaration.is_some_and(|name| matches!(text(name, source), "source" | ":source")) {
            return true;
        }
        if node.kind() == "call" && node.child_by_field_name("receiver").is_none() {
            let name = node
                .child_by_field_name("method")
                .map(|method| text(method, source));
            if matches!(
                name,
                Some("lockfile" | "eval_gemfile" | "eval" | "instance_eval")
            ) {
                return true;
            }
            if name == Some("source") {
                let literal = node
                    .child_by_field_name("arguments")
                    .and_then(|args| children(args).next())
                    .is_some_and(|arg| {
                        arg.kind() == "string"
                            && children(arg).all(|part| part.kind() == "string_content")
                    });
                if node.parent() != Some(root) || !literal {
                    return true;
                }
            }
        }
        nodes.extend(
            node.named_children(&mut cursor)
                .filter(|child| !child.is_extra()),
        );
    }
    false
}

fn public_source<'tree>(call: Node<'tree>, source: &str) -> Option<Option<Node<'tree>>> {
    if call.kind() != "call"
        || call.child_by_field_name("receiver").is_some()
        || text(call.child_by_field_name("method")?, source) != "source"
    {
        return None;
    }
    let mut args = children(call.child_by_field_name("arguments")?);
    let url = args.next()?;
    if url.kind() != "string"
        || !matches!(
            text(url, source),
            "\"https://rubygems.org\""
                | "\"https://rubygems.org/\""
                | "'https://rubygems.org'"
                | "'https://rubygems.org/'"
        )
    {
        return None;
    }
    let rest: Vec<_> = args.collect();
    let pairs = match rest.as_slice() {
        [hash] if hash.kind() == "hash" => children(*hash).collect(),
        _ => rest,
    };
    let entire_cooldown = || {
        let [pair] = pairs.as_slice() else {
            return None;
        };
        if pair.kind() != "pair"
            || !matches!(
                text(pair.child_by_field_name("key")?, source),
                "cooldown" | ":cooldown"
            )
        {
            return None;
        }
        pair.child_by_field_name("value")
    };
    Some(entire_cooldown())
}

fn supported_pin(lockfile: &str) -> Option<LocationRange> {
    let mut headers = lockfile
        .lines()
        .enumerate()
        .filter(|(_, line)| *line == "BUNDLED WITH");
    let (header, _) = headers.next()?;
    if headers.next().is_some()
        || !lockfile.lines().nth(header.checked_sub(1)?)?.is_empty()
        || !lockfile.ends_with('\n')
    {
        return None;
    }
    let mut remaining = lockfile.lines().skip(header + 1);
    let line = remaining.next()?;
    let version_text = line.trim_start_matches([' ', '\t']);
    if line.len() - version_text.len() < 2 || remaining.any(|line| !line.trim().is_empty()) {
        return None;
    }
    let version = Version::parse(version_text).ok()?;
    if version.major != 4
        || (version.minor == 0 && version.patch < 13)
        || !version.pre.is_empty()
        || !version.build.is_empty()
    {
        return None;
    }
    Some(line_at(header + 2))
}

fn config_evidence(root: &Path, config: &Path) -> Option<Option<Location>> {
    match root.join(config).symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
        Ok(_) => {}
    }
    let source = read_snapshot_file(root, config)?;
    let document = serde_yaml::from_str::<Value>(&source).ok()?;
    let settings = document.as_mapping()?;
    if settings.get("BUNDLE_GEMFILE").is_some()
        || settings.get("BUNDLE_LOCKFILE").is_some()
        || settings.get("BUNDLE_IGNORE_CONFIG").is_some()
        || settings
            .get("BUNDLE_VERSION")
            .is_some_and(|version| version.as_str() != Some("lockfile"))
    {
        return None;
    }
    let Some(value) = settings.get("BUNDLE_COOLDOWN") else {
        return Some(Some(point(
            config,
            source_lines(&source, &(0..source.len())),
            "Checked-in Bundler configuration declares no cooldown override",
        )));
    };
    let days = value.as_u64().or_else(|| {
        let number = value.as_str()?;
        (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| number.parse().ok())
            .flatten()
    })?;
    if days >= 7 {
        return None;
    }
    let mut lines = source.lines().enumerate().filter(|(_, line)| {
        line.split_once(':').is_some_and(|(key, _)| {
            matches!(
                key,
                "BUNDLE_COOLDOWN" | "\"BUNDLE_COOLDOWN\"" | "'BUNDLE_COOLDOWN'"
            )
        })
    });
    let (index, _) = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    Some(Some(point(
        config,
        line_at(index + 1),
        "Checked-in Bundler cooldown override is below seven days",
    )))
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |index| node.named_child(index.try_into().ok()?))
        .filter(|child| !child.is_extra())
}

fn text<'source>(node: Node<'_>, source: &'source str) -> &'source str {
    &source[node.byte_range()]
}

fn repo_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn point(path: &Path, range: LocationRange, snippet: &str) -> Location {
    Location {
        path: repo_path(path),
        range,
        snippet: snippet.into(),
        side: Side::New,
    }
}

fn line_at(number: usize) -> LocationRange {
    LocationRange {
        start_line: number as u32,
        end_line: Some(number as u32),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_explicit_public_declarations_with_a_supported_lockfile() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir(root.join(".bundle")).unwrap();
        let write = |path, source| std::fs::write(root.join(path), source).unwrap();
        write(GEMFILE_LOCK, "GEM\n\nBUNDLED WITH\n   4.0.13\n");
        write(GEMFILE, "source 'https://rubygems.org/', cooldown: 0\n");
        let hits = super::super::run(root, &[GEMFILE_LOCK.into()]);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location.path, GEMFILE);
        assert_eq!(
            hits[0].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            4
        );
        write(".bundle/config", "---\nBUNDLE_COOLDOWN: '7'\n");
        assert!(super::super::run(root, &[GEMFILE.into()]).is_empty());
        write(".bundle/config", "---\nBUNDLE_COOLDOWN: '2'\n");
        assert_eq!(super::super::run(root, &[".bundle/config".into()]).len(), 1);
        write(GEMFILE, "source 'https://rubygems.org', cooldown: 7\n");
        assert!(super::super::run(root, &[GEMFILE.into()]).is_empty());
        write(GEMFILE, "source 'https://rubygems.org', cooldown: 3\n");
        write(GEMFILE_LOCK, "GEM\n\nBUNDLED WITH\n   4.0.12\n");
        assert!(super::super::run(root, &[GEMFILE_LOCK.into()]).is_empty());
        assert!(supported_pin("BUNDLED WITH\n   4.0.13\n").is_none());
        assert!(supported_pin("GEM\n\nBUNDLED WITH\n 4.0.13\n").is_none());
        assert!(supported_pin("GEM\n\nBUNDLED WITH\n   4.0.13").is_none());
    }
}
