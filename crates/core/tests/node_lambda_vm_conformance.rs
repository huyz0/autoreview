use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

#[test]
fn lambda_vm_requires_exported_handler_event_flow_and_node_vm_binding() {
    let inline = r#"const vm = require('node:vm'); // node-vm-import
exports.handler = async (event) => { // export:inline
    const program = event.script; // source:inline
    return vm.runInNewContext(program, {}); // report:inline
};
"#;
    let named = r#"const vm = require('vm'); // node-vm-import
async function execute(event) {
    const program = event.document; // source:named
    return vm.runInContext(program, vm.createContext({})); // report:named
}
exports.handler = execute; // export:named
"#;
    let property = r#"const vm = require('node:vm'); // node-vm-import
async function propertyHandler(event) {
    const program = event.code; // source:property
    return vm.runInThisContext(program); // report:property
}
module.exports.handler = propertyHandler; // export:property
"#;
    let object = r#"const vm = require('node:vm'); // node-vm-import
async function objectHandler(event) {
    const { source } = event; // source:object
    return vm.runInNewContext(source, {}); // report:object
}
module.exports = { handler: objectHandler }; // export:object
"#;
    let esm = r#"import { runInNewContext as runProgram } from 'node:vm'; // node-vm-import
async function implementation({ script }) { // source:esm
    return runProgram(script, {}); // report:esm
}
export { implementation as handler }; // export:esm
"#;
    let quiets = r#"const vm = require('node:vm'); // node-vm-import
async function contextOnly(event) {
    return vm.runInNewContext('fixed program', { event }); // quiet:context-only
}
exports.handler = contextOnly;

function decoy(event) {
    return vm.runInNewContext(event.code, {}); // quiet:decoy
}

function shadowed(exports) {
    exports.handler = (event) => vm.runInNewContext(event.code, {}); // quiet:shadowed-exports
}
"#;
    let superseded = r#"const vm = require('node:vm'); // node-vm-import
exports.handler = (event) => vm.runInNewContext(event.code, {});
async function safeHandler(event) {
    return vm.runInNewContext('fixed program', { event });
}
module.exports = { handler: safeHandler }; // quiet:superseded
"#;
    let overwritten_vm = r#"const vm = require('node:vm'); // node-vm-import
vm.runInNewContext = (program, context) => program;
exports.handler = (event) => vm.runInNewContext(event.code, {}); // quiet:overwritten-vm
"#;
    let shadowed_vm = r#"const vm = require('node:vm'); // node-vm-import
exports.handler = (event) => {
    const vm = { runInNewContext: (program) => program };
    return vm.runInNewContext(event.code, {}); // quiet:shadowed-vm
};
"#;
    let unimported_vm = r#"exports.handler = (event) => runInNewContext(event.code, {}); // quiet:unimported
"#;
    let aliased_export = r#"const vm = require('node:vm'); // node-vm-import
exports.handler = (event) => vm.runInNewContext(event.code, {});
const published = module.exports;
async function fixedHandler(event) {
    return vm.runInNewContext('fixed program', { event });
}
published.handler = fixedHandler; // quiet:aliased-export
"#;
    let assigned_export = r#"const vm = require('node:vm'); // node-vm-import
exports.handler = (event) => vm.runInNewContext(event.code, {});
async function fixedHandler(event) {
    return vm.runInNewContext('fixed program', { event });
}
Object.assign(module.exports, { handler: fixedHandler }); // quiet:object-assign-export
"#;
    let type_only_export = r#"import { runInNewContext as runProgram } from 'node:vm'; // node-vm-import
async function implementation({ script }) {
    return runProgram(script, {});
}
export type { implementation as handler }; // quiet:type-only-export
"#;

    let repo = TempDir::new().unwrap();
    let cases = [
        ("inline.js", inline),
        ("named.js", named),
        ("property.js", property),
        ("object.js", object),
        ("handler.mjs", esm),
        ("quiets.js", quiets),
        ("superseded.js", superseded),
        ("overwritten.js", overwritten_vm),
        ("shadowed.js", shadowed_vm),
        ("unimported.js", unimported_vm),
        ("aliased-export.js", aliased_export),
        ("assigned-export.js", assigned_export),
        ("type-only.mts", type_only_export),
    ];
    for (file, source) in cases {
        fs::write(repo.path().join(file), source).unwrap();
    }
    let paths = cases
        .iter()
        .map(|(file, _)| (*file).to_owned())
        .collect::<Vec<_>>();
    let findings = run_framework_checks(repo.path(), &paths);

    let expected = [
        (
            "inline.js",
            inline,
            "// report:inline",
            "// source:inline",
            "// export:inline",
        ),
        (
            "named.js",
            named,
            "// report:named",
            "// source:named",
            "// export:named",
        ),
        (
            "property.js",
            property,
            "// report:property",
            "// source:property",
            "// export:property",
        ),
        (
            "object.js",
            object,
            "// report:object",
            "// source:object",
            "// export:object",
        ),
        (
            "handler.mjs",
            esm,
            "// report:esm",
            "// source:esm",
            "// export:esm",
        ),
    ];
    let mut actual = Vec::new();
    for finding in findings.iter().filter(|finding| {
        finding.source.rule_id.as_deref() == Some("javascript-lambda-event-to-node-vm-code")
    }) {
        let file = finding.location.path.as_str();
        let (_, source, report, source_marker, export_marker) = expected
            .iter()
            .find(|(path, _, _, _, _)| *path == file)
            .unwrap_or_else(|| panic!("unexpected Lambda VM finding: {finding:#?}"));
        let report_line = anchor(source, report);
        assert_eq!(
            finding.location.range.start_line, report_line,
            "{finding:#?}"
        );
        actual.push((file.to_owned(), report_line));

        let related = finding.related_locations.as_deref().unwrap_or_default();
        for marker in [source_marker, export_marker, &"// node-vm-import"] {
            let marker_line = anchor(source, marker);
            assert!(
                related.iter().any(|location| {
                    location.path == file && location.range.start_line == marker_line
                }),
                "missing {marker} evidence for {file}: {finding:#?}"
            );
        }
    }
    actual.sort();
    let mut expected_locations = expected
        .iter()
        .map(|(file, source, report, _, _)| ((*file).to_owned(), anchor(source, report)))
        .collect::<Vec<_>>();
    expected_locations.sort();
    assert_eq!(actual, expected_locations, "{findings:#?}");
}

fn anchor(source: &str, marker: &str) -> u32 {
    source
        .lines()
        .position(|line| line.contains(marker))
        .unwrap() as u32
        + 1
}
