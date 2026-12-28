//! What a build in the sandbox needs of the user's own Cargo settings: where
//! packages come from. The file itself stays hidden, as it can hold tokens.

use std::path::{Path, PathBuf};

use toml_edit::{Document, Item, TableLike};

/// The keys of a source that say where it is. Two of them are directories.
const SOURCE: &[&str] = &["registry", "replace-with", "local-registry", "directory", "git", "branch", "tag", "rev"];
const DIRECTORIES: &[&str] = &["local-registry", "directory"];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CargoSettings {
    /// A settings file for Cargo.
    pub text: String,
    /// Where packages are.
    pub directories: Vec<PathBuf>,
}

/// Those in `cargo_home`, such as `~/.cargo`, empty if there are none that a
/// build needs.
pub fn read(cargo_home: &Path) -> CargoSettings {
    // Cargo prefers the old name if both are there.
    let text = ["config", "config.toml"].iter().find_map(|name| std::fs::read_to_string(cargo_home.join(name)).ok());
    let base = cargo_home.parent().unwrap_or(cargo_home);
    let real = |path: &Path| path.canonicalize().ok();
    // Else all of the home directory would be visible, or the file with tokens.
    let home = dirs::home_dir().into_iter().flat_map(|home| [home.join(".cargo"), home]);
    let hidden: Vec<_> = home.chain([cargo_home.to_path_buf()]).filter_map(|dir| real(&dir)).collect();
    text.and_then(|text| reduce(&text, base, &hidden, real)).unwrap_or_default()
}

/// A named entry of a table, with the keys and values to pass on.
struct Entry<'a> {
    name: &'a str,
    values: Vec<(&'a str, String)>,
}

/// `base` is the directory that Cargo reads paths from. One with packages must
/// not have one of `hidden` in it. `real` gives the path of a directory without links,
/// which bwrap can't mount everywhere.
fn reduce(text: &str, base: &Path, hidden: &[PathBuf], real: impl Fn(&Path) -> Option<PathBuf>) -> Option<CargoSettings> {
    let all = Document::parse(text).ok()?;
    let mut settings = CargoSettings::default();
    let registries = entries(all.get("registries"), &["index", "protocol"], |_, value| Some(value.to_string()));
    let mut sources = entries(all.get("source"), SOURCE, |key, value| {
        if !DIRECTORIES.contains(&key) {
            return Some(value.to_string());
        }
        let directory = real(&base.join(value))?;
        // Cargo refuses the same directory twice.
        if hidden.iter().any(|hidden| hidden.starts_with(&directory)) || settings.directories.contains(&directory) {
            return None;
        }
        let text = directory.to_str()?.to_string();
        settings.directories.push(directory);
        Some(text)
    });
    // Cargo builds nothing if a source is replaced with one that isn't there.
    let is_there = |name: &String| sources.iter().chain(&registries).any(|entry| entry.name == name);
    let mut replacements = sources.iter().flat_map(|entry| &entry.values).filter(|(key, _)| *key == "replace-with");
    if !replacements.all(|(_, name)| is_there(name)) {
        sources.clear();
        settings.directories.clear();
    }
    for (kind, entry) in sources.iter().map(|entry| ("source", entry)).chain(registries.iter().map(|entry| ("registries", entry))) {
        settings.text.push_str(&format!("[{kind}.{}]\n", quoted(entry.name)));
        for (key, value) in &entry.values {
            settings.text.push_str(&format!("{key} = {}\n", quoted(value)));
        }
    }
    Some(settings)
}

/// The entries of `table` with those of `keys` that they have, as `pass_on`
/// gives them. Without those that hold a secret or that it refuses.
fn entries<'a>(table: Option<&'a Item>, keys: &[&'static str], mut pass_on: impl FnMut(&str, &str) -> Option<String>) -> Vec<Entry<'a>> {
    let named = table.and_then(Item::as_table_like).into_iter().flat_map(TableLike::iter);
    let entry = |(name, item): (&'a str, &'a Item)| {
        let table = item.as_table_like()?;
        let values = keys.iter().filter_map(|key| Some((*key, table.get(key)?.as_str()?)));
        let values = values.map(|(key, value)| Some((key, pass_on(key, value).filter(|_| !has_secret(value))?)));
        Some(Entry { name, values: values.collect::<Option<Vec<_>>>()? }).filter(|entry| !entry.values.is_empty())
    };
    named.filter_map(entry).collect()
}

/// Whether an address seems to hold a password or token: as the user, in the
/// query or as a part of the path. The user of SSH is only a name.
pub fn has_secret(address: &str) -> bool {
    let Some((scheme, rest)) = address.split_once("://") else { return false };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let user = host.rsplit_once('@').map(|(user, _)| user);
    let is_random = |text: &str| {
        // The last part of a UUID has 12, which can name a project.
        text.len() > 12 && text.contains(|c: char| c.is_ascii_digit()) && text.contains(|c: char| c.is_ascii_alphabetic())
    };
    user.is_some_and(|user| user.contains(':') || !scheme.ends_with("ssh"))
        || rest.contains('?')
        || path.split(|c: char| !c.is_ascii_alphanumeric()).any(is_random)
}

/// A string of JSON is one of TOML as well.
fn quoted(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> CargoSettings {
        reduce(text, Path::new("/home/me"), &["/home/me".into(), "/home/me/.cargo".into()], |path| (!path.ends_with("gone")).then(|| path.components().collect())).unwrap()
    }

    #[test]
    fn only_where_packages_come_from_is_kept() {
        let settings = parse(
            r#"
            [source.crates-io]
            replace-with = "our mirror"
            [source."our mirror"]
            registry = "sparse+https://mirror.example/index/"
            [registries.ours]
            index = "ssh://git@example.com/index"
            token = "secret"
            credential-provider = ["cargo:token-from-stdout", "secret"]
            [registry]
            token = "secret"
            [build]
            rustc-wrapper = "sccache"
            [http]
            proxy = "me:secret@proxy"
            "#,
        );
        let expected = "[source.\"crates-io\"]\nreplace-with = \"our mirror\"\n\
                        [source.\"our mirror\"]\nregistry = \"sparse+https://mirror.example/index/\"\n\
                        [registries.\"ours\"]\nindex = \"ssh://git@example.com/index\"\n";
        assert_eq!(settings, CargoSettings { text: expected.into(), directories: Vec::new() });
        assert!(Document::parse(expected).is_ok());
    }

    #[test]
    fn addresses_with_secrets_are_left_out() {
        let with_password = "index = \"https://me:secret@example.com/\"";
        let settings = parse(&format!("[registries]\nours = {{ {with_password} }}\nopen = {{ index = \"https://example.com/\" }}\n"));
        assert_eq!(settings.text, "[registries.\"open\"]\nindex = \"https://example.com/\"\n");
        for secret in ["https://token@example.com/x", "ssh://me:secret@example.com/", "https://example.com/x?key=1", "sparse+https://example.com/x/a1b2c3d4e5f6g7h8/index/", "https://example.com?token=1"] {
            assert!(has_secret(secret), "{secret}");
        }
        for open in ["ssh://git@example.com/x", "git@example.com:x", "sparse+https://example.com/artifactory/api/cargo/crates-io-remote2/index/", "https://example.com/a:b@c", "https://example.com/6f1e0c9a-0b1d-4c1e-9f3a-1a2b3c4d5e6f/x", "x"] {
            assert!(!has_secret(open), "{open}");
        }
    }

    #[test]
    fn nothing_names_a_source_that_is_left_out() {
        let replaced = "source.crates-io.replace-with = 'mirror'\n";
        for mirror in ["", "source.mirror.registry = 'https://me:secret@example.com/'", "registries.mirror.index = 'https://me:secret@example.com/'", "source.mirror.directory = 'gone'"] {
            assert_eq!(parse(&format!("{replaced}{mirror}")), CargoSettings::default(), "{mirror}");
        }
        let settings = parse(&format!("{replaced}registries.mirror.index = 'https://example.com/'\nsource.other.registry = 'https://me:secret@example.com/'"));
        assert_eq!(settings.text, "[source.\"crates-io\"]\nreplace-with = \"mirror\"\n[registries.\"mirror\"]\nindex = \"https://example.com/\"\n");
    }

    #[cfg(unix)]
    #[test]
    fn directories_are_named_in_full() {
        let settings = parse("source.a.directory = 'vendor'\nsource.b.local-registry = '/srv/crates'\n");
        assert_eq!(settings.text, "[source.\"a\"]\ndirectory = \"/home/me/vendor\"\n[source.\"b\"]\nlocal-registry = \"/srv/crates\"\n");
        assert_eq!(settings.directories, [PathBuf::from("/home/me/vendor"), "/srv/crates".into()]);
        for all_of_home in ["/home", ".", ".cargo"] {
            assert_eq!(parse(&format!("source.a.directory = '{all_of_home}'")), CargoSettings::default(), "{all_of_home}");
        }
        assert_eq!(parse("source.a.directory = 'x'\nsource.b.directory = './x'").directories.len(), 1);
    }
}
