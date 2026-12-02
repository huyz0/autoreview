use std::path::Path;

use autoreview_schema::{AgentFinding, LocationRange};
use toml_edit::Document;

use super::artifact_policy::{read_snapshot_file, source_lines, Rule};
use super::marked_yaml::document;

pub(super) const BASE_URL: Rule = Rule {
    id: "hugo-base-url-missing-scheme-or-host",
    category: "correctness",
    subcategory: "correctness.configuration",
    tool: "autoreview-hugo",
    title: "Hugo baseURL needs a scheme and host",
    reference: "https://gohugo.io/configuration/all/#baseurl",
    enabled_by: "Hugo site configuration",
};

pub fn run(root: &Path, changed: &[String]) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    changed.iter().filter_map(|path| {
        let file = Path::new(path);
        let format = config_format(&root, file)?;
        let source = read_snapshot_file(&root, file)?;
        let range = match format {
            "toml" => {
                let data = Document::parse(source.as_str()).ok()?;
                let mut matches = data.iter().filter(|(key, _)| key.eq_ignore_ascii_case("baseurl"));
                let (key, setting) = matches.next()?;
                if matches.next().is_some() || !missing_site_address(setting.as_str()?) {
                    return None;
                }
                let start = data.as_table().key(key)?.span()?.start;
                let end = setting.span()?.end;
                source_lines(&source, &(start..end))
            }
            "yaml" | "yml" | "json" => {
                if format == "json" {
                    serde_json::from_str::<serde_json::Value>(&source).ok()?;
                }
                let data = document(&source)?;
                if !data.has_unique_direct_fields() {
                    return None;
                }
                let mut matches = data.fields().iter().filter(|(key, _)| {
                    key.string_text().is_some_and(|key| key.eq_ignore_ascii_case("baseurl"))
                });
                let (key, setting) = matches.next()?;
                if key.is_tagged() || setting.is_tagged()
                    || matches.next().is_some() || !missing_site_address(setting.string_text()?)
                {
                    return None;
                }
                LocationRange {
                    start_line: key.line,
                    end_line: Some(setting.end_line.max(key.line)),
                    ..Default::default()
                }
            }
            _ => return None,
        };
        Some(BASE_URL.finding(
            path,
            range,
            "baseURL",
            "Set baseURL to the absolute address of the site, including the scheme and hostname.".into(),
        ))
    }).collect()
}

fn config_format<'a>(root: &Path, file: &'a Path) -> Option<&'a str> {
    let format = file.extension()?.to_str()?;
    if !matches!(format, "toml" | "yaml" | "yml" | "json") {
        return None;
    }
    let directory = file.parent()?;
    let stem = file.file_stem()?.to_str()?;
    if !matches!(stem, "hugo" | "config") || inside_site_resources(root, directory) {
        return None;
    }
    match stem {
        "hugo" => Some(format),
        "config" => {
            let project = directory
                .parent()
                .filter(|parent| parent.file_name().is_some_and(|name| name == "config"))
                .and_then(Path::parent)
                .unwrap_or(directory);
            has_hugo_layout(&root.join(project)).then_some(format)
        }
        _ => None,
    }
}

fn inside_site_resources(root: &Path, directory: &Path) -> bool {
    for ancestor in directory.ancestors() {
        if has_site_layout(&root.join(ancestor)) {
            return false;
        }
        if matches!(
            ancestor.file_name().and_then(|name| name.to_str()),
            Some(
                "archetypes"
                    | "assets"
                    | "content"
                    | "data"
                    | "i18n"
                    | "layouts"
                    | "public"
                    | "resources"
                    | "static"
                    | "themes"
            )
        ) && ancestor
            .parent()
            .is_some_and(|site| has_hugo_layout(&root.join(site)))
        {
            return true;
        }
    }
    false
}

fn has_hugo_layout(project: &Path) -> bool {
    let has_config = |directory: &Path| {
        ["hugo.toml", "hugo.yaml", "hugo.yml", "hugo.json"]
            .iter()
            .any(|name| directory.join(name).is_file())
    };
    has_config(project) || has_config(&project.join("config/_default")) || has_site_layout(project)
}

fn has_site_layout(project: &Path) -> bool {
    project.join("archetypes/default.md").is_file()
        && project.join("content").is_dir()
        && project.join("layouts").is_dir()
}

fn missing_site_address(value: &str) -> bool {
    if value.trim().is_empty() {
        return false;
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return true;
    };
    let mut scheme = scheme.bytes();
    if !scheme.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        || !scheme.all(|byte| byte.is_ascii_alphanumeric() || b"+.-".contains(&byte))
    {
        return true;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_and_port = authority.rsplit('@').next().unwrap_or_default();
    let host = if let Some(ipv6) = host_and_port.strip_prefix('[') {
        ipv6.split_once(']')
            .map(|(host, _)| host)
            .unwrap_or_default()
    } else {
        host_and_port.split(':').next().unwrap_or_default()
    };
    host.is_empty() || host.chars().any(char::is_whitespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_site_urls_and_leaves_preview_addresses_quiet() {
        for value in [
            "docs.example.org/",
            "//docs.example.org/",
            "/docs/",
            "https:/docs.example.org/",
            "https:///docs/",
            "https://:443/docs/",
            "https://name@/docs/",
        ] {
            assert!(missing_site_address(value), "{value}");
        }
        for value in [
            "",
            "https://docs.example.org",
            "http://localhost:1313/",
            "https://[2001:db8::1]:443/docs/",
        ] {
            assert!(!missing_site_address(value), "{value}");
        }
    }

    #[test]
    fn reports_only_the_top_level_setting_in_hugo_configs() {
        let root = tempfile::tempdir().unwrap();
        let files = [
            ("a/hugo.toml", "title = 'A'\nbaseURL = 'site.example.org'\n"),
            (
                "b/config/_default/hugo.yaml",
                "title: B\nbaseURL: //site.example.org/\n",
            ),
            ("c/hugo.json", "{\n  \"baseURL\": \"/docs/\"\n}\n"),
            ("d/config.yaml", "baseURL: /unrelated\n"),
            ("e/hugo.yaml", "params:\n  baseURL: /nested\n"),
            (
                "f/hugo.toml",
                "baseURL = '/invalid'\nbaseURL = '/duplicate'\n",
            ),
            ("g/hugo.toml", "baseURL = 'http://localhost:1313'\n"),
            ("h/hugo.toml", "baseURL = ''\n"),
            ("i/config.toml", "baseURL = '/legacy'\n"),
            ("i/archetypes/default.md", "---\n---\n"),
            ("i/content/_index.md", "# Content\n"),
            ("i/layouts/all.html", "<html></html>\n"),
            ("j/hugo.toml", "baseURL = 'https://docs.example.org/'\n"),
            ("j/data/hugo.yaml", "baseURL: product-label\n"),
            ("k/hugo.yaml", "baseURL: !!int not-a-number\n"),
        ];
        let mut paths = Vec::new();
        for (path, source) in files {
            let file = root.path().join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, source).unwrap();
            paths.push(path.into());
        }
        let findings = run(root.path(), &paths);
        let actual: Vec<_> = findings
            .iter()
            .map(|hit| (hit.location.path.as_str(), hit.location.range.start_line))
            .collect();
        assert_eq!(
            actual,
            [
                ("a/hugo.toml", 2),
                ("b/config/_default/hugo.yaml", 2),
                ("c/hugo.json", 2),
                ("i/config.toml", 1),
            ]
        );
    }

    #[test]
    fn includes_multiline_values_in_the_finding_range() {
        let root = tempfile::tempdir().unwrap();
        let paths = ["hugo.yaml".into(), "hugo.toml".into()];
        std::fs::write(
            root.path().join("hugo.yaml"),
            "baseURL: >-\n  /docs/\ntitle: Docs\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("hugo.toml"),
            "baseURL = '''\n/docs/'''\ntitle = 'Docs'\n",
        )
        .unwrap();
        let findings = run(root.path(), &paths);
        let ranges: Vec<_> = findings
            .iter()
            .map(|hit| (hit.location.range.start_line, hit.location.range.end_line))
            .collect();
        assert_eq!(ranges, [(1, Some(2)), (1, Some(2))]);
    }
}
