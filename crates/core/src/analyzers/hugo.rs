use std::{
    collections::BTreeSet,
    fs,
    io::ErrorKind,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

use autoreview_schema::{AgentFinding, LocationRange, Severity};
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

pub(super) const PRODUCTION_LOOPBACK: Rule = Rule {
    id: "hugo-production-base-url-loopback",
    title: "Public Hugo production build uses a loopback base URL",
    enabled_by: "artifactChecks.hugoPublicProductionSites",
    ..BASE_URL
};

const CONFIG_NAMES: [&str; 8] = [
    "hugo.toml",
    "hugo.yaml",
    "hugo.yml",
    "hugo.json",
    "config.toml",
    "config.yaml",
    "config.yml",
    "config.json",
];

struct BaseUrl {
    value: String,
    range: LocationRange,
}

pub fn run(root: &Path, changed: &[String]) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    changed.iter().filter_map(|path| {
        let file = Path::new(path);
        let format = config_format(&root, file)?;
        let source = read_snapshot_file(&root, file)?;
        let setting = base_url(&source, format).ok()??;
        if !missing_site_address(&setting.value) {
            return None;
        }
        Some(BASE_URL.finding(
            path,
            setting.range,
            "baseURL",
            "Set baseURL to the absolute address of the site, including the scheme and hostname.".into(),
        ))
    }).collect()
}

fn base_url(source: &str, format: &str) -> Result<Option<BaseUrl>, ()> {
    let setting = match format {
        "toml" => {
            let data = Document::parse(source).map_err(|_| ())?;
            let mut matches = data
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("baseurl"));
            let Some((key, setting)) = matches.next() else {
                return Ok(None);
            };
            if matches.next().is_some() {
                return Err(());
            }
            let start = data
                .as_table()
                .key(key)
                .and_then(|k| k.span())
                .ok_or(())?
                .start;
            let end = setting.span().ok_or(())?.end;
            BaseUrl {
                value: setting.as_str().ok_or(())?.to_owned(),
                range: source_lines(source, &(start..end)),
            }
        }
        "yaml" | "yml" | "json" => {
            if format == "json" {
                serde_json::from_str::<serde_json::Value>(source).map_err(|_| ())?;
            }
            let data = document(source).ok_or(())?;
            if !data.has_unique_direct_fields() {
                return Err(());
            }
            let mut matches = data.fields().iter().filter(|(key, _)| {
                key.string_text()
                    .is_some_and(|key| key.eq_ignore_ascii_case("baseurl"))
            });
            let Some((key, setting)) = matches.next() else {
                return Ok(None);
            };
            if key.is_tagged() || setting.is_tagged() || matches.next().is_some() {
                return Err(());
            }
            BaseUrl {
                value: setting.string_text().ok_or(())?.to_owned(),
                range: LocationRange {
                    start_line: key.line,
                    end_line: Some(setting.end_line.max(key.line)),
                    ..Default::default()
                },
            }
        }
        _ => return Err(()),
    };
    Ok(Some(setting))
}

pub fn public_production(root: &Path, changed: &[String], sites: &[String]) -> Vec<AgentFinding> {
    if sites.is_empty() {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let changed_sites: BTreeSet<_> = changed
        .iter()
        .filter_map(|path| {
            let file = Path::new(path);
            config_format(&root, file)?;
            let directory = file.parent()?;
            if let Some(config) = directory
                .parent()
                .filter(|parent| parent.file_name().is_some_and(|name| name == "config"))
            {
                let role = directory.file_name()?.to_str()?;
                return matches!(role, "_default" | "production")
                    .then(|| config.parent())
                    .flatten();
            }
            Some(directory)
        })
        .collect();
    changed_sites.into_iter().filter_map(|site| {
        let name = if site.as_os_str().is_empty() { "." } else { site.to_str()? };
        if !sites.iter().any(|selected| selected == name) {
            return None;
        }
        // The selected build uses the conventional root, shared and production roles.
        for directory in [site.join("config/production"), site.join("config/_default"), site.to_path_buf()] {
            let Some((path, setting)) = role_base_url(&root, site, &directory).ok()? else {
                continue;
            };
            if !loopback_http(&setting.value) {
                return None;
            }
            let mut finding = PRODUCTION_LOOPBACK.finding(
            &path,
            setting.range,
            "baseURL",
                "Set the production baseURL to the public address visitors use. Keep loopback addresses in the local development configuration.".into(),
            );
            finding.severity = Severity::Info;
            return Some(finding);
        }
        None
    }).collect()
}

fn role_base_url(
    root: &Path,
    site: &Path,
    directory: &Path,
) -> Result<Option<(String, BaseUrl)>, ()> {
    let mut config = None;
    let full_directory = root.join(directory);
    match full_directory.symlink_metadata() {
        Ok(kind) if kind.is_dir() => {}
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        _ => return Err(()),
    }
    let resolved = full_directory.canonicalize().map_err(|_| ())?;
    if resolved != full_directory {
        return Err(());
    }
    for entry in fs::read_dir(resolved).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(())?;
        if !CONFIG_NAMES.contains(&name) {
            if directory != site
                && Path::new(name).extension().is_some_and(|ext| {
                    matches!(ext.to_str(), Some("toml" | "yaml" | "yml" | "json"))
                })
            {
                return Err(());
            }
            continue;
        }
        if config.is_some() {
            return Err(());
        }
        config = Some(directory.join(name));
    }
    let Some(path) = config else {
        return Ok(None);
    };
    let format = config_format(root, &path).ok_or(())?;
    let source = read_snapshot_file(root, &path).ok_or(())?;
    Ok(base_url(&source, format)?
        .map(|setting| (path.to_string_lossy().replace('\\', "/"), setting)))
}

fn loopback_http(value: &str) -> bool {
    if value.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((host, suffix)) = ipv6.split_once(']') else {
            return false;
        };
        return host.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback())
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }
    let host = match authority.split_once(':') {
        Some((host, port)) if valid_port(port) => host,
        Some(_) => return false,
        None => authority,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

fn valid_port(port: &str) -> bool {
    port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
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
