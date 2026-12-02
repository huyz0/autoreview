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
    dev_engines: Option<DevEngines>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DevEngines {
    package_manager: Option<EnginePin>,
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
) -> Option<(Version, Location)> {
    let source = read_snapshot_file(root, path)?;
    let manifest: Manifest<'_> = serde_json::from_str(&source).ok()?;
    let raw = manifest.package_manager.get();
    let package_manager: String = serde_json::from_str(raw).ok()?;
    let version = exact_version(package_manager.strip_prefix(expected)?.strip_prefix('@')?)?;
    if let Some(engine) = manifest
        .dev_engines
        .and_then(|engines| engines.package_manager)
    {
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
    }
    let value_offset = raw.as_ptr() as usize - source.as_ptr() as usize;
    let location = Location {
        path: path.to_string_lossy().replace('\\', "/"),
        range: source_lines(&source, &(value_offset..value_offset + raw.len())),
        snippet: format!(
            "{expected}@{}.{}.{}",
            version.major, version.minor, version.patch
        ),
        side: Side::New,
    };
    Some((version, location))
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
