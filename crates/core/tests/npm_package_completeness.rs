use std::fs;
use std::path::Path;
use std::process::Command;

use autoreview_core::{run_npm_package_completeness, NpmPackageReview};

fn npm_available() -> bool {
    let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
    Command::new(npm)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn write(root: &Path, path: &str, contents: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

fn scan(root: &Path, changed: &[&str]) -> NpmPackageReview {
    let paths: Vec<_> = changed.iter().map(|path| (*path).into()).collect();
    run_npm_package_completeness(root, &paths, &["**/package.json".into()]).unwrap()
}

#[test]
fn detects_an_omitted_require_and_keeps_publishable_fallbacks_clean() {
    if !npm_available() {
        eprintln!("skipping npm package conformance: npm not on PATH");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let manifest = "packages/pool/package.json";
    let entry = "packages/pool/index.js";
    let bad =
        r#"{"name":"pool","version":"1.0.0","main":"index.js","files":["index.js","data.json"]}"#;
    // These calls resolve through the source tree and exercise Node's CommonJS
    // extension and directory fallback. The conditional and external calls are controls.
    write(root, manifest, bad);
    write(root, entry, "const x = require('./diagnostics');\nconst data = require('./data');\ntry { require('./optional'); } catch {}\nrequire('external');\nmodule.exports = [x, data];\n");
    write(
        root,
        "packages/pool/diagnostics/index.js",
        "module.exports = {};\n",
    );
    write(root, "packages/pool/optional.js", "module.exports = {};\n");
    write(root, "packages/pool/data.js", "module.exports = {};\n");
    write(root, "packages/pool/data.json", "{}\n");
    write(
        root,
        "packages/pool/.npmrc",
        "dry-run=false\nignore-scripts=false\n",
    );
    let result = scan(root, &[manifest, entry]);
    assert!(result.coverage.is_empty(), "{:?}", result.coverage);
    assert_eq!(result.findings.len(), 1, "{:?}", result.findings);
    let finding = &result.findings[0];
    assert_eq!(finding.location.path, entry);
    assert_eq!(finding.location.range.start_line, 1);
    assert!(finding.message.contains("diagnostics/index.js"));
    assert_eq!(
        finding.related_locations.as_ref().unwrap()[0].path,
        manifest
    );
    assert!(!root.join("packages/pool/pool-1.0.0.tgz").exists());

    write(
        root,
        manifest,
        &bad.replace("\"data.json\"", "\"data.json\",\"diagnostics\""),
    );
    let result = scan(root, &[manifest]);
    assert!(result.coverage.is_empty(), "{:?}", result.coverage);
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn checks_esm_reexports_using_npmignore_and_preserves_package_boundaries() {
    if !npm_available() {
        eprintln!("skipping npm package conformance: npm not on PATH");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let manifest = "lib/package.json";
    let ignores = "lib/.npmignore";
    write(
        root,
        manifest,
        r#"{"name":"explicit","version":"1.0.0","type":"module","exports":{".":{"import":"./main.mjs"}}}"#,
    );
    write(root, "lib/main.mjs", "export { value } from './runtime.js';\nimport { external } from '@vendor/external';\nvoid import('./optional.js');\n");
    write(root, "lib/runtime.js", "export const value = 1;\n");
    write(root, "lib/optional.js", "export const optional = 1;\n");
    write(root, ignores, "runtime.js\noptional.js\n");
    write(
        root,
        "lib/private/package.json",
        r#"{"private":true,"main":"index.js"}"#,
    );
    let result = scan(root, &["lib/private/index.js"]);
    assert!(result.coverage.is_empty() && result.findings.is_empty());

    let result = scan(root, &[ignores]);
    assert!(result.coverage.is_empty(), "{:?}", result.coverage);
    assert_eq!(result.findings.len(), 1, "{:?}", result.findings);
    assert!(result.findings[0].message.contains("`runtime.js`"));
    write(root, ignores, "optional.js\n");
    let result = scan(root, &[ignores]);
    assert!(result.coverage.is_empty(), "{:?}", result.coverage);
    assert!(result.findings.is_empty(), "{:?}", result.findings);
}

#[test]
fn skips_build_time_packages_and_reports_invalid_manifests() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let manifest = "package.json";
    write(
        root,
        manifest,
        r#"{"name":"generated","version":"1.0.0","main":"index.js","files":["index.js"],"scripts":{"prepack":"node -e \"require('node:fs').writeFileSync('marker', '')\""}}"#,
    );
    write(
        root,
        "index.js",
        "module.exports = require('./generated.js');\n",
    );
    write(root, "generated.js", "module.exports = {};\n");
    let result = scan(root, &[manifest]);
    assert!(result.coverage.is_empty() && result.findings.is_empty());
    assert!(!root.join("marker").exists());

    write(root, manifest, "{");
    let result = scan(root, &[manifest]);
    assert!(result.findings.is_empty());
    assert_eq!(result.coverage.len(), 1);
    assert_eq!(result.coverage[0].path.as_deref(), Some(manifest));
    assert!(result.coverage[0].detail.contains("invalid package.json"));
}
