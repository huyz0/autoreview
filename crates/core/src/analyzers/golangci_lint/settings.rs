//! golangci-lint's settings of the reviewed project, which the change can have
//! written. Some have golangci-lint write files anywhere (`output`,
//! `issues.new-from-rev`), change code or load a plugin, and its messages can quote
//! files that others name. Its reader understands more
//! than ours, so it gets a file of our own with what is known to be harmless,
//! instead of the project's after a look at it.

use std::path::{Component, Path, PathBuf};

use anyhow::Context as _;
use serde::Deserialize as _;
use serde_json::{Map, Value};
use tempfile::NamedTempFile;
use toml_edit::{Item, Value as Toml};

use super::targets::Group;
use crate::execution::cargo_settings::small_file;

/// The kinds of files that golangci-lint reads, in its order.
const READ: [&str; 4] = ["json", "toml", "yaml", "yml"];
const OTHERS: [&str; 8] = ["properties", "props", "prop", "hcl", "tfvars", "dotenv", "env", "ini"];

/// The settings for `group` in a file beside the original, as paths in it are
/// relative. None if golangci-lint uses none in `checkout`, but the user's or its own.
pub(super) fn harmless(checkout: &Path, group: &Group) -> anyhow::Result<Option<NamedTempFile>> {
    // Go writes through links.
    for dir in group.root.ancestors().take_while(|dir| dir.starts_with(checkout)) {
        for name in ["go.mod", "go.sum", "go.work", "go.work.sum"] {
            anyhow::ensure!(!leads_out(checkout, &dir.join(name)), "`{name}` is a link that leads out of the project, and Go could write there");
        }
    }
    let Some(file) = find(group).filter(|file| file.starts_with(checkout)) else { return Ok(None) };
    let name = file.strip_prefix(checkout).unwrap_or(&file).display();
    let settings = read(checkout, &file);
    let settings = settings.map_err(|err| anyhow::anyhow!("{name} can't be used without a sandbox: {err:#}. execution.linterSandbox: none uses it as it is"))?;
    let dir = file.parent().unwrap_or(checkout);
    // The text is JSON, which is YAML too. As a JSON file its whole numbers would be
    // read as others, which some linters refuse.
    let own = tempfile::Builder::new().prefix(".golangci-autoreview-").suffix(".yml").tempfile_in(dir)?;
    // YAML has no pairs of `\u` for one letter, and refuses some letters as they are.
    let text = settings.to_string();
    let text = text.chars().map(|c| if matches!(c, ' '..='~') { c.to_string() } else { format!("\\U{:08X}", u32::from(c)) });
    std::fs::write(own.path(), text.collect::<String>())?;
    Ok(Some(own))
}

fn read(checkout: &Path, file: &Path) -> anyhow::Result<Value> {
    anyhow::ensure!(!leads_out(checkout, file), "it is a link that leads out of the project");
    let text = small_file(file, 1 << 20).context("it is no small file")?;
    let settings = only_harmless(parse(file, &text)?)?;
    let mut files = Vec::new();
    files_read("", &settings["linters"]["settings"], &mut files);
    if !files.is_empty() {
        // The start can be a placeholder of golangci-lint for a directory of the project.
        let is_inside = |file: &str| {
            let file = ["${config-path}", "${base-path}"].iter().find_map(|dir| file.strip_prefix(dir)?.strip_prefix('/')).unwrap_or(file);
            !file.contains('$') && Path::new(file).components().all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
        };
        let other = files.iter().find(|file| !is_inside(file));
        anyhow::ensure!(other.is_none(), "it names the file `{}`, which may be outside the project", other.unwrap_or(&""));
        anyhow::ensure!(!has_link_out(checkout, checkout)?, "it names files to read, and the project has links that lead out of it");
    }
    Ok(settings)
}

/// The files that golangci-lint reads for `goheader` and `gocritic`. A key can stand
/// for several levels, and `\u{17f}` for an s.
fn files_read<'a>(name: &str, value: &'a Value, files: &mut Vec<&'a str>) {
    match value {
        Value::Object(all) => {
            for (key, value) in all {
                // What is below `rules` counts as well, but not the rules of other linters.
                let key = key.to_lowercase().replace('\u{17f}', "s");
                files_read(&if name.is_empty() { key } else { format!("{name}.{key}") }, value, files);
            }
        }
        Value::Array(all) => all.iter().for_each(|value| files_read(name, value, files)),
        Value::String(text) if name == "goheader.template-path" => files.push(text),
        Value::String(text) if name.starts_with("gocritic.") && name.ends_with(".rules") => files.extend(text.split(',').map(str::trim)),
        _ => {}
    }
}

/// Whether `file` is a link to something outside `checkout`, or to nothing yet.
fn leads_out(checkout: &Path, file: &Path) -> bool {
    file.is_symlink() && !file.canonicalize().is_ok_and(|file| checkout.canonicalize().is_ok_and(|checkout| file.starts_with(checkout)))
}

fn has_link_out(checkout: &Path, dir: &Path) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let is_out = if entry.file_type()?.is_dir() { has_link_out(checkout, &entry.path())? } else { entry.path().exists() && leads_out(checkout, &entry.path()) };
        if is_out {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The file that golangci-lint would use: from its own directory, or the closest
/// to the first target.
fn find(group: &Group) -> Option<PathBuf> {
    let target = group.root.join(group.targets.first().map_or(".", String::as_str));
    // Without `.` and `./`, or the directories above would be wrong.
    let target: PathBuf = target.components().collect();
    let dirs = [group.root.as_path()].into_iter().chain(target.ancestors());
    let all: Vec<_> = dirs.flat_map(|dir| READ.iter().chain(&OTHERS).map(|kind| dir.join(format!(".golangci.{kind}")))).collect();
    all.into_iter().find(|file| file.metadata().is_ok_and(|meta| !meta.is_dir()))
}

fn parse(file: &Path, text: &str) -> anyhow::Result<Value> {
    let kind = file.extension().and_then(|kind| kind.to_str()).unwrap_or_default();
    anyhow::ensure!(READ.contains(&kind), "it is neither YAML, TOML nor JSON");
    if kind == "toml" {
        return Ok(of_toml(toml_edit::Document::parse(text)?.as_item()));
    }
    if kind == "json" {
        return Ok(serde_json::from_str(text)?);
    }
    // Of several documents the first one counts.
    let first = serde_yaml::Deserializer::from_str(text).next().map(serde_yaml::Value::deserialize);
    let mut settings = first.unwrap_or(Ok(serde_yaml::Value::Null))?;
    settings.apply_merge()?;
    Ok(serde_json::to_value(settings)?)
}

fn of_toml(item: &Item) -> Value {
    if let Some(table) = item.as_table_like() {
        return Value::Object(table.iter().map(|(name, item)| (name.to_string(), of_toml(item))).collect());
    }
    if let Some(tables) = item.as_array_of_tables() {
        return tables.iter().map(|table| of_toml(&Item::Table(table.clone()))).collect();
    }
    match item.as_value() {
        Some(Toml::Array(all)) => all.iter().map(|value| of_toml(&Item::Value(value.clone()))).collect(),
        Some(Toml::Boolean(value)) => (*value.value()).into(),
        Some(Toml::Integer(value)) => (*value.value()).into(),
        Some(Toml::Float(value)) => (*value.value()).into(),
        Some(Toml::String(value)) => value.value().as_str().into(),
        _ => Value::Null,
    }
}

/// What of `settings` is known to be harmless. `output`, `issues.fix` and others are
/// left out in silence, as they mean nothing for a review. A plugin does.
fn only_harmless(settings: Value) -> anyhow::Result<Value> {
    let mut all = known(settings, &["version", "run", "linters", "formatters", "issues", "severity"]);
    if let Some(run) = all.get_mut("run") {
        let mut known = known(run.take(), &["timeout", "concurrency", "go", "relative-path-mode", "build-tags", "tests", "modules-download-mode", "allow-parallel-runners", "allow-serial-runners"]);
        // `mod` has Go write `go.mod` and `go.sum`.
        known.retain(|name, value| name != "modules-download-mode" || value == "readonly" || value == "vendor");
        *run = known.into();
    }
    if let Some(issues) = all.get_mut("issues") {
        let mut known = known(issues.take(), &["max-issues-per-linter", "max-same-issues", "uniq-by-line", "whole-files", "new", "new-from-rev", "new-from-merge-base"]);
        // Git would take another text for an option.
        let is_revision = |value: &Value| value.as_str().is_some_and(|text| text.starts_with(|c: char| c.is_ascii_alphanumeric()));
        known.retain(|name, value| !name.starts_with("new-from-") || is_revision(value));
        // `new` stands for the files that git doesn't know, if there are any, else for
        // the last commit. Our own file is one.
        let is_new = known.remove("new").is_some_and(|new| new == true);
        if is_new && !known.keys().any(|name| name.starts_with("new-from-")) {
            known.insert("new-from-rev".into(), "HEAD~".into());
        }
        *issues = known.into();
    }
    for (name, parts) in [("linters", &["default", "enable", "disable", "settings", "exclusions"][..]), ("formatters", &["enable", "settings", "exclusions"])] {
        let Some(part) = all.get_mut(name) else { continue };
        let mut known = known(part.take(), parts);
        if let Some(settings) = known.get_mut("settings") {
            *settings = of_linters(settings.take())?.into();
        }
        *part = known.into();
    }
    Ok(all.into())
}

/// The entries of `settings` with one of `names`, which count in capitals too.
fn known(settings: Value, names: &[&str]) -> Map<String, Value> {
    let Value::Object(all) = settings else { return Map::new() };
    let all = all.into_iter().map(|(name, value)| (name.to_ascii_lowercase(), value));
    all.filter(|(name, value)| names.contains(&name.as_str()) && !value.is_null()).collect()
}

/// `settings` of each linter. A plugin is one of `custom`, unless it was built into
/// golangci-lint, which makes it a program of the user.
fn of_linters(settings: Value) -> anyhow::Result<Map<String, Value>> {
    let Value::Object(all) = settings else { return Ok(Map::new()) };
    // A name with a dot stands for several levels, and golangci-lint takes some other
    // letters for the usual ones.
    let is_plain = |name: &str| name.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c));
    let mut harmless: Map<_, _> = all.into_iter().filter(|(name, value)| is_plain(name) && !value.is_null()).map(|(name, value)| (name.to_ascii_lowercase(), value)).collect();
    if let Some(custom) = harmless.get_mut("custom") {
        let Value::Object(plugins) = custom.take() else { anyhow::bail!("`custom` has no names") };
        let mut built_in = Map::new();
        for (name, plugin) in plugins {
            let plugin = known(plugin, &["type", "description", "original-url", "settings"]);
            anyhow::ensure!(is_plain(&name) && plugin.get("type").is_some_and(|kind| kind == "module"), "it loads the plugin `{name}`, which would run with your rights");
            built_in.insert(name, plugin.into());
        }
        *custom = built_in.into();
    }
    Ok(harmless)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn harmless_of(name: &str, text: &str) -> anyhow::Result<Value> {
        parse(Path::new(name), text).and_then(only_harmless)
    }

    #[test]
    fn a_plugin_of_any_spelling_is_refused_or_left_out() {
        for (name, text) in [
            ("a.yml", "linters: {settings: {custom: {own: {path: a.so}}}}"),
            ("a.yml", "Linters: {Settings: {CUSTOM: {own: {Path: a.so}}}}"),
            ("a.yml", "linters: {settings: {custom: {own: {path: 1}}}}"),
            ("a.yml", "linters: {settings: {custom: {own: {type: goplugin, path: /usr/../proc/self/cwd/a.so}}}}"),
            ("a.yml", "x: &x {own: {path: a.so}}\nlinters: {settings: {custom: {<<: *x}}}"),
            ("a.yml", "x: &x {custom: {own: {path: a.so}}}\nlinters: {settings: *x}"),
            ("a.yml", "linters: {settings: {custom: {own.path: a.so}}}"),
            ("a.json", r#"{"linters": {"settings": {"custom": {"own": {"path": "a.so"}}}}}"#),
            ("a.toml", "linters.settings.custom.own.path = 'a.so'"),
            ("a.toml", "[[linters.settings.custom]]\nown = {path = 'a.so'}"),
            ("a.properties", "linters.settings.custom.own.path = a.so"),
        ] {
            assert!(harmless_of(name, text).is_err(), "{text}");
        }
        for text in ["linters.settings.custom.own.path: a.so", "linters: {settings.custom.own.path: a.so}", "linters: {settings: {custom.own.path: a.so, cu\u{17f}tom: {own: {path: a.so}}}}"] {
            assert!(!harmless_of("a.yml", text).unwrap().to_string().contains("a.so"), "{text}");
        }
        // Only golangci-lint takes this for `custom`.
        assert!(!harmless_of("a.yml", "linters: {settings: {!!binary Y3VzdG9t : {own: {path: a.so}}}}").is_ok_and(|all| all.to_string().contains("custom")));
        // One without a path was built into golangci-lint, with settings of its own.
        let module = "linters: {settings: {custom: {own: {type: module, path: a.so, settings: {path: rules.yml}}}}}";
        assert_eq!(harmless_of("a.yml", module).unwrap(), json!({"linters": {"settings": {"custom": {"own": {"type": "module", "settings": {"path": "rules.yml"}}}}}}));
    }

    #[test]
    fn settings_that_only_say_what_to_report_stay() {
        let yaml = r#"
version: "2"
run: {timeout: 5m, tests: false, build-tags: [a], relative-path-mode: gomod}
linters:
  default: none
  enable: [errcheck, govet]
  settings:
    govet: {enable-all: true, settings: {printf: {funcs: [(x.io/log.Logger).Infof]}}}
    dupl: {threshold: 100}
    gomodguard_v2: {ratio: 1.5}
  exclusions: {paths: [third_party$], rules: [{path: _test\.go, linters: [errcheck]}]}
formatters: {enable: [gofumpt], settings: {gofumpt: {extra-rules: true}}}
issues: {max-same-issues: 0, new-from-rev: HEAD~1, fix: true, new-from-patch: /dev/zero}
output: {formats: {text: {path: a}}}
severity: {default: error}
"#;
        let settings = harmless_of("a.yml", yaml).unwrap();
        let mut expected: Value = serde_json::to_value(serde_yaml::from_str::<serde_yaml::Value>(yaml).unwrap()).unwrap();
        expected.as_object_mut().unwrap().remove("output");
        for name in ["fix", "new-from-patch"] {
            expected["issues"].as_object_mut().unwrap().remove(name);
        }
        assert_eq!(settings, expected);
        let toml = "version = '2'\n[linters]\nenable = ['dupl']\nsettings.dupl.threshold = 100\n[[linters.exclusions.rules]]\npath = 'a'\nlinters = ['dupl']\n";
        assert_eq!(harmless_of("a.toml", toml).unwrap(), json!({"version": "2", "linters": {"enable": ["dupl"], "settings": {"dupl": {"threshold": 100}}, "exclusions": {"rules": [{"path": "a", "linters": ["dupl"]}]}}}));
        assert_eq!(harmless_of("a.yml", "").unwrap(), json!({}));
        assert_eq!(harmless_of("a.yml", "issues: {new-from-rev: --output=a}").unwrap(), json!({"issues": {}}));
        assert!(harmless_of("a.yml", "a: [").is_err());
        assert_eq!(harmless_of("a.json", r#"{"severity": {"default": "\ud83d\ude00"}}"#).unwrap(), json!({"severity": {"default": "\u{1f600}"}}));
    }

    #[test]
    fn nothing_makes_go_or_git_write_or_hides_what_is_new() {
        for (text, expected) in [
            ("run: {modules-download-mode: mod, tests: true, other: 1}", json!({"run": {"tests": true}})),
            ("run: {modules-download-mode: readonly}", json!({"run": {"modules-download-mode": "readonly"}})),
            ("issues: {new: true}", json!({"issues": {"new-from-rev": "HEAD~"}})),
            ("issues: {new: false}", json!({"issues": {}})),
            ("issues: {new: true, new-from-merge-base: main}", json!({"issues": {"new-from-merge-base": "main"}})),
            ("issues: {new: true, new-from-rev: --output=a, new-from-merge-base: -a}", json!({"issues": {"new-from-rev": "HEAD~"}})),
        ] {
            assert_eq!(harmless_of("a.yml", text).unwrap(), expected, "{text}");
        }
    }

    #[test]
    fn golangci_lint_reads_our_file_as_it_was_meant() {
        let checkout = tempfile::tempdir().unwrap();
        let group = Group { root: checkout.path().into(), prefix: "".into(), files: Vec::new(), targets: vec![".".into()] };
        let text = "severity: {default: \"\\x7f\\x85\\ufeff\\u2028\\t\u{1f600}'\\\"\\\\\"}\nissues: {max-same-issues: 3}";
        std::fs::write(checkout.path().join(".golangci.yml"), text).unwrap();
        let own = harmless(checkout.path(), &group).unwrap().unwrap();
        let written = std::fs::read_to_string(own.path()).unwrap();
        assert!(written.is_ascii() && written.contains(r"\U0001F600") && written.contains(r#""max-same-issues":3"#), "{written}");
        let ours: Value = serde_yaml::from_str(&written).unwrap();
        assert_eq!(ours, json!({"severity": {"default": "\u{7f}\u{85}\u{feff}\u{2028}\t\u{1f600}'\"\\"}, "issues": {"max-same-issues": 3}}));
    }

    #[cfg(unix)]
    #[test]
    fn files_outside_the_project_are_neither_read_nor_written() {
        use std::os::unix::fs::symlink;
        let all = tempfile::tempdir().unwrap();
        let checkout = all.path().join("repo");
        std::fs::create_dir_all(checkout.join("mod/pkg")).unwrap();
        std::fs::write(all.path().join("secret"), "").unwrap();
        let group = Group { root: checkout.join("mod"), prefix: "mod".into(), files: Vec::new(), targets: vec!["./pkg".into()] };
        let settings = checkout.join(".golangci.yml");
        let is_used = |text: &str| {
            std::fs::write(&settings, text).unwrap();
            harmless(&checkout, &group).is_ok()
        };
        let inside = "linters: {settings: {goheader: {template-path: a/b.txt}, gocritic: {settings: {ruleguard: {rules: '${base-path}/r-*.go, ${config-path}/b.go'}}}, revive: {rules: [{name: /a}]}, depguard: {rules: {main: {files: [/a]}}}}}";
        assert!(is_used(inside));
        for text in [
            "linters: {settings: {goheader: {template-path: /etc/passwd}}}",
            "linters: {settings: {goheader: {Template-Path: ../secret}}}",
            "linters: {settings: {gocritic: {settings: {ruleguard: {rules: 'a.go,/etc/passwd'}}}}}",
            "linters: {settings: {gocritic: {settings.ruleguard.rules: /etc/passwd}}}",
            "linters: {settings: {gocritic: {settings: {Ruleguard: {Rules: '${base-path}/../secret'}}}}}",
            "linters: {settings: {gocritic: {\u{17f}ettings: {ruleguard: {rules: '${config-path}${base-path}'}}}}}",
        ] {
            assert!(!is_used(text), "{text}");
        }
        // A link to nothing can't be read, but Go would make the file.
        symlink(all.path().join("missing"), checkout.join("mod/pkg/link")).unwrap();
        symlink("pkg", checkout.join("mod/inside")).unwrap();
        assert!(is_used(inside));
        symlink(all.path().join("secret"), checkout.join("mod/pkg/out")).unwrap();
        assert!(!is_used(inside) && is_used("version: '2'"));
        for name in ["go.work.sum", "mod/go.sum", "mod/go.mod"] {
            for target in ["missing", "secret"] {
                symlink(all.path().join(target), checkout.join(name)).unwrap();
                assert!(!is_used("version: '2'"), "{name}");
                std::fs::remove_file(checkout.join(name)).unwrap();
            }
        }
        std::fs::remove_file(&settings).unwrap();
        symlink(all.path().join("secret"), &settings).unwrap();
        assert!(harmless(&checkout, &group).is_err());
    }

    #[test]
    fn the_file_is_found_as_golangci_lint_does_it() {
        let all = tempfile::tempdir().unwrap();
        let checkout = all.path().join("repo");
        std::fs::create_dir_all(checkout.join("mod/pkg/deep")).unwrap();
        std::fs::create_dir_all(checkout.join("mod/other")).unwrap();
        let group = Group { root: checkout.join("mod"), prefix: "mod".into(), files: Vec::new(), targets: vec!["./pkg/deep".into(), "./other".into()] };
        assert_eq!(find(&group), None);
        // Each goes before the ones that were there.
        for name in [".golangci.yml", "repo/.golangci.yml", "repo/mod/pkg/.golangci.ini", "repo/mod/pkg/deep/.golangci.yml", "repo/mod/pkg/deep/.golangci.toml", "repo/mod/.golangci.env"] {
            std::fs::write(checkout.join("mod/other/.golangci.yml"), "").unwrap();
            let file = all.path().join(name);
            std::fs::write(&file, "version: '2'").unwrap();
            assert_eq!(find(&group), Some(file), "{name}");
            // The user's own, above the project, is used as it is.
            if !name.starts_with("repo") {
                assert!(harmless(&checkout, &group).unwrap().is_none());
            }
        }
        assert!(harmless(&checkout, &group).is_err());
        std::fs::remove_file(checkout.join("mod/.golangci.env")).unwrap();
        std::fs::write(checkout.join("mod/pkg/deep/.golangci.toml"), "version = '2'").unwrap();
        let own = harmless(&checkout, &group).unwrap().unwrap();
        assert_eq!(own.path().parent(), Some(checkout.join("mod/pkg/deep").as_path()));
        assert_eq!(std::fs::read_to_string(own.path()).unwrap(), r#"{"version":"2"}"#);
    }
}
