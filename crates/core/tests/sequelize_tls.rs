use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

const CERTIFICATE: &str = "sequelize-tls-verification-disabled";
const MINIMUM: &str = "sequelize-tls-legacy-minimum-version";

#[test]
fn inspects_literal_tls_options_on_proven_sequelize_constructors() {
    let path = "database.js";
    let source = r#"import { Sequelize as Database } from "sequelize";
const Legacy = require("sequelize");
const opts = { dialect: "mysql", dialectOptions: { ssl: { minVersion: "TLSv1.1" } } };
new Database(opts);
new Legacy("sample", "account", null, { dialect: "postgres", dialectOptions: { ssl: { rejectUnauthorized: false } } });
new Database({ dialect: "mariadb", dialectOptions: { ssl: { rejectUnauthorized: true, minVersion: "TLSv1.2" } } });
new Database({ dialect: "sqlite", dialectOptions: { ssl: { rejectUnauthorized: false } } });
new Database({ dialect: "postgres", dialectOptions: { ssl: { minVersion: "TLSv1", ...overrides } } });
new Database({ dialect: "postgres", dialectOptions: { ssl: { minVersion: "TLSv1", secureProtocol: protocol } } });
new Database({ dialect: "postgres", dialectOptions: { ssl: { rejectUnauthorized: false, rejectUnauthorized: true } } });
function local(Database) {
  new Database({ dialect: "postgres", dialectOptions: { ssl: { rejectUnauthorized: false } } });
}
"#;
    assert_eq!(
        findings(&[(path, source)], path),
        [(MINIMUM.into(), 3), (CERTIFICATE.into(), 5)]
    );
}

#[test]
fn sequelize_cli_profiles_require_the_manifest_and_conventional_config_path() {
    let manifest = r#"{"devDependencies":{"sequelize-cli":"^6.6.0"}}"#;
    let config = "packages/app/config/config.js";
    let unrelated = "packages/app/fixture.js";
    let unbound = "packages/foreign/config/config.js";
    let replaced = "packages/replaced/config/config.js";
    let duplicate = "packages/duplicate/config/config.js";
    let source = r#"module.exports = {
  production: { dialect: "postgres", dialectOptions: { ssl: { rejectUnauthorized: false } } },
  development: { dialect: "mariadb", dialectOptions: { ssl: { minVersion: "TLSv1.1" } } },
  test: { dialect: "postgres", dialectOptions: { ssl: { minVersion: "TLSv1.2" } } },
};
"#;
    let alternate_source = format!("{source}\nmodule.exports = getConfig();\n");
    let duplicate_source = source.replace("development:", "\"production\":");
    let files = [
        ("packages/app/package.json", manifest),
        ("packages/replaced/package.json", manifest),
        ("packages/duplicate/package.json", manifest),
        (config, source),
        (unrelated, source),
        (unbound, source),
        (replaced, &alternate_source),
        (duplicate, &duplicate_source),
    ];
    assert_eq!(
        findings(&files, config),
        [(CERTIFICATE.into(), 2), (MINIMUM.into(), 3)]
    );
    for control in [unrelated, unbound, replaced, duplicate] {
        assert!(findings(&files, control).is_empty(), "{control}");
    }
}

fn findings(files: &[(&str, &str)], path: &str) -> Vec<(String, u32)> {
    let repo = init_repo(files);
    let mut findings: Vec<_> = run_framework_checks(repo.path(), &[path.into()])
        .into_iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id?;
            matches!(id.as_str(), CERTIFICATE | MINIMUM)
                .then_some((id, finding.location.range.start_line))
        })
        .collect();
    findings.sort_by_key(|(_, line)| *line);
    findings
}
