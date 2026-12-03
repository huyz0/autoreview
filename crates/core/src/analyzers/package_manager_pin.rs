use std::path::Path;

use autoreview_schema::{Location, Side};
use semver::Version;
use serde::Deserialize;
use serde_json::value::RawValue;

use super::artifact_policy::{read_snapshot_file, source_lines};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest<'s> {
    #[serde(borrow)]
    package_manager: &'s RawValue,
    #[serde(borrow)]
    dev_engines: Option<DevEngines<'s>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DevEngines<'s> {
    #[serde(borrow)]
    package_manager: Option<&'s RawValue>,
}

#[derive(Deserialize)]
struct EnginePin {
    name: String,
    version: String,
}

pub(super) fn manifest_pin(
    root: &Path,
    path: &Path,
    expected: &str,
) -> Option<(Version, Vec<Location>)> {
    let source = read_snapshot_file(root, path)?;
    let manifest: Manifest<'_> = serde_json::from_str(&source).ok()?;
    let raw = manifest.package_manager.get();
    let package_manager: String = serde_json::from_str(raw).ok()?;
    let version = exact_version(package_manager.strip_prefix(expected)?.strip_prefix('@')?)?;
    let mut evidence = vec![pin_location(
        path,
        &source,
        raw,
        format!(
            "{expected}@{}.{}.{}",
            version.major, version.minor, version.patch
        ),
    )];
    if let Some(raw_engine) = manifest
        .dev_engines
        .and_then(|engines| engines.package_manager)
    {
        let engine: EnginePin = serde_json::from_str(raw_engine.get()).ok()?;
        let engine_version = exact_version(&engine.version)?;
        if engine.name != expected
            || (
                engine_version.major,
                engine_version.minor,
                engine_version.patch,
            ) != (version.major, version.minor, version.patch)
        {
            return None;
        }
        evidence.push(pin_location(
            path,
            &source,
            raw_engine.get(),
            "Matching devEngines.packageManager pin".into(),
        ));
    }
    Some((version, evidence))
}

fn pin_location(path: &Path, source: &str, raw: &str, snippet: String) -> Location {
    let value_offset = raw.as_ptr() as usize - source.as_ptr() as usize;
    Location {
        path: path.to_string_lossy().replace('\\', "/"),
        range: source_lines(source, &(value_offset..value_offset + raw.len())),
        snippet,
        side: Side::New,
    }
}

fn exact_version(value: &str) -> Option<Version> {
    let version = Version::parse(value).ok()?;
    if !version.pre.is_empty() {
        return None;
    }
    if !version.build.is_empty() {
        let (algorithm, hash) = version.build.as_str().split_once('.')?;
        let length = match algorithm {
            "sha224" => 56,
            "sha256" => 64,
            "sha384" => 96,
            "sha512" => 128,
            _ => return None,
        };
        if hash.len() != length || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(version)
}
