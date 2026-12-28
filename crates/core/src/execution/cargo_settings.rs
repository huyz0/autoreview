//! What a build in the sandbox needs of the user's own Cargo settings: where
//! packages come from. The file itself stays hidden, as it can hold tokens.

use std::path::{Component, Path, PathBuf};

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

/// Those below `home`, empty if there are none that a build needs.
pub fn read(home: &Path) -> CargoSettings {
    // Cargo prefers the old name if both are there.
    let text = ["config", "config.toml"].iter().find_map(|name| std::fs::read_to_string(home.join(".cargo").join(name)).ok());
    text.and_then(|text| CargoSettings::parse(&text, home)).unwrap_or_default()
}

impl CargoSettings {
    fn parse(text: &str, home: &Path) -> Option<Self> {
        let all = Document::parse(text).ok()?;
        let mut settings = Self::default();
        // All sources or none, as they name each other.
        if let Some(sources) = Self::entries(all.get("source"), "source", SOURCE, home).into_iter().collect::<Option<Vec<_>>>() {
            settings.add(sources);
        }
        settings.add(Self::entries(all.get("registries"), "registries", &["index"], home).into_iter().flatten());
        Some(settings)
    }

    fn add(&mut self, more: impl IntoIterator<Item = Self>) {
        for one in more {
            self.text.push_str(&one.text);
            self.directories.extend(one.directories);
        }
    }

    /// Each entry of the table `kind` with those of `keys` that it has. None in
    /// place of one that can't be passed on.
    fn entries(table: Option<&Item>, kind: &str, keys: &[&str], home: &Path) -> Vec<Option<Self>> {
        let named = table.and_then(Item::as_table_like).into_iter().flat_map(TableLike::iter);
        let entry = |(name, item): (&str, &Item)| {
            let mut entry = Self { text: format!("[{kind}.{}]\n", quoted(name)), directories: Vec::new() };
            for (key, value) in keys.iter().filter_map(|key| Some((*key, item.as_table_like()?.get(key)?.as_str()?))) {
                let mut value = value.to_string();
                if has_secret(&value) {
                    return None;
                }
                if DIRECTORIES.contains(&key) {
                    // Cargo reads it from the directory with `.cargo`.
                    let directory = home.join(&value);
                    // Else all of the home directory could be visible.
                    if home.starts_with(&directory) || directory.components().any(|part| part == Component::ParentDir) {
                        return None;
                    }
                    value = directory.to_str()?.to_string();
                    entry.directories.push(directory);
                }
                entry.text.push_str(&format!("{key} = {}\n", quoted(&value)));
            }
            Some(entry)
        };
        named.map(entry).collect()
    }
}

/// Whether an address seems to hold a password or token: as the user, in the
/// query or as a part of the path. The user of SSH is only a name.
fn has_secret(address: &str) -> bool {
    let Some((scheme, rest)) = address.split_once("://") else { return false };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let user = host.rsplit_once('@').map(|(user, _)| user);
    let is_random = |text: &str| {
        text.len() >= 12 && text.contains(|c: char| c.is_ascii_digit()) && text.contains(|c: char| c.is_ascii_alphabetic())
    };
    user.is_some_and(|user| user.contains(':') || !scheme.ends_with("ssh"))
        || path.contains('?')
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
        CargoSettings::parse(text, Path::new("/home/me")).unwrap()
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
        for secret in ["https://token@example.com/x", "ssh://me:secret@example.com/", "https://example.com/x?key=1", "sparse+https://example.com/x/a1b2c3d4e5f6/index/"] {
            assert!(has_secret(secret), "{secret}");
        }
        for open in ["ssh://git@example.com/x", "git@example.com:x", "sparse+https://example.com/artifactory/api/cargo/crates-io-remote2/index/", "https://example.com/a:b@c", "x"] {
            assert!(!has_secret(open), "{open}");
        }
        // Without the mirror, nothing may name it.
        let mirror = "source.crates-io.replace-with = 'mirror'\nsource.mirror.registry = 'https://me:secret@example.com/'\n";
        assert_eq!(parse(mirror), CargoSettings::default());
    }

    #[cfg(unix)]
    #[test]
    fn directories_are_named_in_full() {
        let settings = parse("source.a.directory = 'vendor'\nsource.b.local-registry = '/srv/crates'\n");
        assert_eq!(settings.text, "[source.\"a\"]\ndirectory = \"/home/me/vendor\"\n[source.\"b\"]\nlocal-registry = \"/srv/crates\"\n");
        assert_eq!(settings.directories, [PathBuf::from("/home/me/vendor"), "/srv/crates".into()]);
        for all_of_home in ["..", "/home", ".", "x/../../me"] {
            assert_eq!(parse(&format!("source.a.directory = '{all_of_home}'")), CargoSettings::default(), "{all_of_home}");
        }
    }
}
