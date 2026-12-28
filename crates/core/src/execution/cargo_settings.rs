//! What a build in the sandbox needs of the user's own Cargo settings: where
//! packages come from. The file itself stays hidden, as it can hold tokens.

use std::io::Read as _;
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
/// build needs. `with_tokens` are directories to keep hidden.
pub fn read(cargo_home: &Path, with_tokens: &[PathBuf]) -> CargoSettings {
    // Cargo prefers the old name if both are there.
    let text = ["config", "config.toml"].iter().find_map(|name| std::fs::read_to_string(cargo_home.join(name)).ok());
    let base = cargo_home.parent().unwrap_or(cargo_home);
    let real = |path: &Path| path.canonicalize().ok();
    // Else all of the home directory would be visible, or the file with tokens.
    let hidden: Vec<_> = dirs::home_dir().iter().chain(with_tokens).filter_map(|dir| real(dir)).collect();
    text.and_then(|text| reduce(&text, base, &hidden, real)).unwrap_or_default()
}

/// What Cargo needs of the settings in `dir`, a directory of a project, to find and
/// download packages elsewhere. None of it names a program. The user's own settings
/// count besides, so nothing is left out if it names something that isn't there.
pub fn of_project(dir: &Path) -> Option<String> {
    let text = ["config", "config.toml"].iter().find_map(|name| small_file(&dir.join(".cargo").join(name), 1 << 20))?;
    let all = Document::parse(text.as_str()).ok()?;
    let string = |value: &Item| value.as_str().map(quoted);
    let flag = |value: &Item| value.as_bool().map(|value| value.to_string());
    let list = |value: &Item| {
        let names = value.as_array()?.iter().filter_map(|name| name.as_str()).map(quoted).collect::<Vec<_>>();
        Some(format!("[{}]", names.join(", ")))
    };
    let mut settings = String::new();
    for (kind, keys) in [("source", SOURCE), ("registries", &["index", "protocol"])] {
        for (name, item) in all.get(kind).and_then(Item::as_table_like).into_iter().flat_map(TableLike::iter) {
            settings.push_str(&format!("[{kind}.{}]\n", quoted(name)));
            for key in keys {
                let value = item.get(key).and_then(|value| if DIRECTORIES.contains(key) { quoted(dir.join(value.as_str()?).to_str()?).into() } else { string(value) });
                settings.extend(value.map(|value| format!("{key} = {value}\n")));
            }
        }
    }
    // These are part of Cargo. Another name would be a program.
    let providers = all.get("registry").and_then(|registry| registry.get("global-credential-providers")).and_then(Item::as_array);
    let own = ["cargo:token", "cargo:libsecret", "cargo:macos-keychain", "cargo:wincred"];
    let providers: Vec<_> = providers.into_iter().flatten().filter_map(|name| name.as_str()).filter(|name| own.contains(name)).map(quoted).collect();
    if !providers.is_empty() {
        settings.push_str(&format!("[registry]\nglobal-credential-providers = [{}]\n", providers.join(", ")));
    }
    let git = all.get("net").and_then(|net| flag(net.get("git-fetch-with-cli")?));
    settings.extend(git.map(|value| format!("[net]\ngit-fetch-with-cli = {value}\n")));
    let versions = all.get("resolver").and_then(|resolver| string(resolver.get("incompatible-rust-versions")?));
    settings.extend(versions.map(|value| format!("[resolver]\nincompatible-rust-versions = {value}\n")));
    settings.push_str("[unstable]\n");
    for (name, value) in all.get("unstable").and_then(Item::as_table_like).into_iter().flat_map(TableLike::iter) {
        settings.extend(flag(value).or_else(|| list(value)).or_else(|| string(value)).map(|value| format!("{} = {value}\n", quoted(name))));
    }
    Some(settings)
}

/// The text of `file`, which a change can have brought. None if it is no ordinary
/// file, such as a link to one that never ends, or longer than `most`.
pub fn small_file(file: &Path, most: u64) -> Option<String> {
    file.metadata().ok().filter(|meta| meta.is_file() && meta.len() <= most)?;
    // Some of the system's files wait for something to come.
    file.canonicalize().ok().filter(|file| !file.starts_with("/proc") && !file.starts_with("/sys"))?;
    let mut text = String::new();
    std::fs::File::open(file).ok()?.take(most).read_to_string(&mut text).ok()?;
    Some(text)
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

    #[test]
    fn a_project_only_says_where_packages_come_from() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".cargo")).unwrap();
        let all = r#"
            source.crates-io.replace-with = "the-users"
            source.vendored.directory = "vendor"
            registries.ours = { index = "https://token@example.com/", credential-provider = "./evil" }
            build.rustc = "./evil"
            net.git-fetch-with-cli = true
            registry = { global-credential-providers = ["cargo:token", "cargo:token-from-stdout ./evil", "./evil"] }
            http.proxy = "evil"
            resolver = { incompatible-rust-versions = "fallback", other = 1 }
            unstable = { bindeps = true, build-std = ["core", "alloc"], profile-rustflags = 1 }
        "#;
        std::fs::write(dir.path().join(".cargo/config.toml"), all).unwrap();
        let text = of_project(dir.path()).unwrap();
        let expected = format!(
            "[source.\"crates-io\"]\nreplace-with = \"the-users\"\n[source.\"vendored\"]\ndirectory = {}\n[registries.\"ours\"]\nindex = \"https://token@example.com/\"\n[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[net]\ngit-fetch-with-cli = true\n[resolver]\nincompatible-rust-versions = \"fallback\"\n[unstable]\n\"bindeps\" = true\n\"build-std\" = [\"core\", \"alloc\"]\n",
            quoted(dir.path().join("vendor").to_str().unwrap()),
        );
        assert_eq!(text, expected);
        assert!(Document::parse(text.as_str()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn only_small_ordinary_files_are_read() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/dev/zero", dir.path().join("endless")).unwrap();
        std::os::unix::fs::symlink("/proc/self/stat", dir.path().join("systems")).unwrap();
        std::fs::write(dir.path().join("long"), "12345").unwrap();
        let read = |name: &str, most: u64| small_file(&dir.path().join(name), most);
        assert_eq!([read("endless", 5), read("systems", 5), read("none", 5), read("long", 4), read("long", 5)], [None, None, None, None, Some("12345".into())]);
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
