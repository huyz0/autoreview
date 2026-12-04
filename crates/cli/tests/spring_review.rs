use std::path::PathBuf;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use autoreview_test_support::{init_repo, init_repo_with_diff};

fn ast_grep_available() -> bool {
    StdCommand::new("ast-grep")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn report_path_from_stdout(stdout: &str) -> PathBuf {
    let line = stdout
        .lines()
        .find(|l| l.contains("report written:"))
        .expect("expected a 'report written:' line in stdout");
    let path_str = line
        .split("report written:")
        .nth(1)
        .expect("malformed report-written line")
        .trim();
    PathBuf::from(path_str)
}

fn javac_available() -> bool {
    StdCommand::new("javac")
        .arg("-version")
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .split_whitespace()
                    .nth(1)
                    .and_then(|version| version.split('.').next())
                    .and_then(|major| major.parse::<u32>().ok())
                    .is_some_and(|major| major >= 17)
        })
}

fn current_commit(repo: &std::path::Path) -> String {
    let output = StdCommand::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
fn spring_configuration_tracks_a_removed_profile_override_and_keeps_changed_line_evidence() {
    let base_file = "app/src/main/resources/application.yml";
    let profile_file = "app/src/main/resources/application-prod.properties";
    let repo = init_repo_with_diff(
        &[
            (".autoreview/config.yaml", "spring:\n  enabled: true\n  modules: [app]\n  profiles: [[prod]]\n  allowedActuatorEndpoints: [health]\n  clientDeadlines:\n    app.client.deadline: {minMs: 100, maxMs: 5000}\n"),
            (base_file, "management:\n  endpoints:\n    web:\n      exposure:\n        include: [health, env]\napp:\n  client:\n    deadline: ${service.deadline}\n"),
            (profile_file, "management.endpoints.web.exposure.exclude=env\nservice.deadline=2s\n"),
            ("another/src/main/resources/application.properties", "key=value\n"),
        ],
        &[
            (profile_file, "service.deadline=9s\n"),
            ("another/src/main/resources/application.properties", "key=value\nkey=duplicate\n"),
        ],
        "Remove exposure restriction and increase deadline",
    );
    let run = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .args([
            "diff",
            "--static-only",
            "--changed-lines",
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
        ])
        .assert()
        .success();
    let path = report_path_from_stdout(&String::from_utf8_lossy(&run.get_output().stdout));
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let findings = report["findings"].as_array().unwrap();
    let exposure = findings
        .iter()
        .find(|finding| finding["source"]["ruleId"] == "spring-actuator-exposure-policy")
        .unwrap();
    assert_eq!(exposure["location"]["path"], base_file);
    assert_eq!(exposure["location"]["range"]["startLine"], 5);
    assert_eq!(exposure["relatedLocations"][0]["path"], profile_file);
    assert_eq!(exposure["relatedLocations"][0]["side"], "old");
    assert!(findings
        .iter()
        .any(|finding| finding["source"]["ruleId"] == "spring-client-deadline-policy"));
    assert!(!findings
        .iter()
        .any(|finding| finding["source"]["ruleId"] == "spring-config-duplicate-property"));
}

#[test]
fn spring_configuration_anchors_exposure_to_list_and_control_edits() {
    const CONFIG: &str =
        "spring:\n  enabled: true\n  profiles: [[prod]]\n  allowedActuatorEndpoints: [health]\n";
    const WILDCARD: &str = "management.endpoints.web.exposure.include=*\n";
    const EXCLUDED: &str = "management.endpoints.web.exposure.exclude=env\n";
    const INHERITED_EXCLUSION: &str = concat!(
        "management.endpoints.web.exposure.include=*\n",
        "management.endpoints.web.exposure.exclude=env\n",
    );
    const LIST: &str = "management.endpoints.web.exposure.include:\n  - health\n";
    const DOC: &str =
        "management.endpoints.web.exposure.include: '*'\n---\nspring.config.activate.on-profile: ";
    let cases = [
        (
            "list",
            "application.yml",
            format!("spring.config.import:\n  - restrictions.properties\n  - one.properties\n{LIST}"),
            format!("spring.config.import:\n  - two.properties\n  - restrictions.properties\n{LIST}  - env\n"),
            6,
        ),
        (
            "empty",
            "application-prod.yml",
            "management.endpoints.web.exposure.exclude: [env]\n".to_owned(),
            "management.endpoints.web.exposure.exclude: []\n".to_owned(),
            1,
        ),
        (
            "subset",
            "application-prod.yml",
            "custom.setting: true\n".to_owned(),
            "management.endpoints.web.exposure.exclude: [beans]\n".to_owned(),
            1,
        ),
        (
            "activation",
            "application.yml",
            format!("{DOC}prod\nmanagement.endpoints.web.exposure.exclude: env\n"),
            format!("{DOC}staging\nmanagement.endpoints.web.exposure.exclude: env\n"),
            3,
        ),
        (
            "import",
            "application-prod.yml",
            "spring.config.import: restrictions.properties\n".to_owned(),
            "spring.config.import: fallback.properties\n".to_owned(),
            1,
        ),
    ];
    let paths: Vec<_> = cases
        .iter()
        .map(|(module, file, ..)| format!("{module}/src/main/resources/{file}"))
        .collect();
    let mut before = vec![
        (".autoreview/config.yaml", CONFIG),
        (
            "empty/src/main/resources/application.properties",
            INHERITED_EXCLUSION,
        ),
        (
            "subset/src/main/resources/application.properties",
            concat!(
                "management.endpoints.web.exposure.include=*\n",
                "management.endpoints.web.exposure.exclude=env,beans\n",
            ),
        ),
        (
            "list/src/main/resources/restrictions.properties",
            "management.endpoints.web.exposure.exclude=beans\n",
        ),
        (
            "list/src/main/resources/one.properties",
            "custom.value=one\n",
        ),
        (
            "list/src/main/resources/two.properties",
            "custom.value=two\n",
        ),
        ("import/src/main/resources/application.properties", WILDCARD),
        (
            "import/src/main/resources/restrictions.properties",
            EXCLUDED,
        ),
        (
            "import/src/main/resources/fallback.properties",
            "known.setting=true\n",
        ),
    ];
    before.extend(
        paths
            .iter()
            .zip(&cases)
            .map(|(path, (_, _, base, _, _))| (path.as_str(), base.as_str())),
    );
    let after: Vec<_> = paths
        .iter()
        .zip(&cases)
        .map(|(path, (_, _, _, head, _))| (path.as_str(), head.as_str()))
        .collect();
    let repo = init_repo_with_diff(&before, &after, "Broaden configured Actuator exposure");
    let run = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .args([
            "diff",
            "--static-only",
            "--changed-lines",
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
        ])
        .assert()
        .success();
    let path = report_path_from_stdout(&String::from_utf8_lossy(&run.get_output().stdout));
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["source"]["ruleId"] == "spring-actuator-exposure-policy")
        .collect();

    assert_eq!(findings.len(), cases.len(), "{findings:#?}");
    for (path, (module, _, _, _, line)) in paths.iter().zip(&cases) {
        let item = findings
            .iter()
            .find(|item| item["meta"]["module"] == *module)
            .unwrap();
        if *module == "list" {
            assert!(item["relatedLocations"].is_null(), "{item:#?}");
        }
        assert!(
            std::iter::once(&item["location"])
                .chain(item["relatedLocations"].as_array().into_iter().flatten())
                .any(|location| location["path"] == *path
                    && location["side"] == if *module == "import" { "old" } else { "new" }
                    && location["range"]["startLine"] == *line),
            "{module}: {item:#?}"
        );
    }
}

#[test]
fn spring_pattern_pack_stays_within_the_selected_module() {
    if !ast_grep_available() {
        return;
    }
    let in_scope = "app/src/main/java/Jobs.java";
    let excluded = "elsewhere/src/main/java/Jobs.java";
    let before = "import org.springframework.scheduling.annotation.Scheduled;\nclass Jobs {\n  @Scheduled(fixedRate = 1000) void run() {}\n}\n";
    let after = before.replace("run()", "run(int id)");
    let pack = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs/spring");
    let registration = format!(
        "packs:\n  - id: spring\n    source:\n      kind: local\n      path: '{}'\n",
        pack.display()
    );
    let repo = init_repo_with_diff(
        &[
            (in_scope, before),
            (excluded, before),
            (".autoreview/config.yaml", "spring:\n  modules: [app]\n"),
            (".autoreview/rulepacks.yaml", &registration),
        ],
        &[(in_scope, &after), (excluded, &after)],
        "Add invalid scheduled parameters in two modules",
    );
    let run = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .args([
            "diff",
            "--static-only",
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
        ])
        .assert()
        .success();
    let path = report_path_from_stdout(&String::from_utf8_lossy(&run.get_output().stdout));
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let matches: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["source"]["ruleId"] == "java-spring-scheduled-method-has-parameters")
        .collect();
    assert_eq!(matches.len(), 1, "{matches:#?}");
    assert_eq!(matches[0]["location"]["path"], in_scope);
}

#[test]
fn spring_java_exporter_supplies_typed_facts_for_the_reviewed_revisions() {
    if !javac_available() {
        eprintln!("skipping JVM evidence producer: a compatible JDK is unavailable");
        return;
    }
    let service = "app/src/main/java/Service.java";
    let component = "app/src/main/java/org/springframework/stereotype/Service.java";
    let transaction =
        "app/src/main/java/org/springframework/transaction/annotation/Transactional.java";
    let starts = "import org.springframework.transaction.annotation.Transactional;\n@org.springframework.stereotype.Service\nclass Service {\n";
    let repo = init_repo(&[
        (service, &format!("{starts}   void invoke() {{ other(); }}\n   @Transactional public void save() {{}}\n   public void other() {{}}\n}}\n")),
        (component, "package org.springframework.stereotype; public @interface Service {}"),
        (transaction, "package org.springframework.transaction.annotation; public @interface Transactional {}"),
        (".autoreview/config.yaml", "spring:\n  enabled: true\n  modules: [app]\n  evidenceFile: .autoreview/spring-evidence.json\n"),
    ]);
    let producer = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/spring/ExportSpringJvmFacts.java");
    let sources = repo.path().join("sources.txt");
    std::fs::write(&sources, format!("{service}\n{component}\n{transaction}\n")).unwrap();
    let export = || {
        let process = StdCommand::new("java")
            .arg(&producer)
            .arg(repo.path())
            .args(["app", "default"])
            .arg(repo.path())
            .arg("transaction")
            .arg(&sources)
            .output()
            .unwrap();
        assert!(
            process.status.success(),
            "{}",
            String::from_utf8_lossy(&process.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&process.stdout).unwrap()
    };
    let base = current_commit(repo.path());
    let before = export();
    repo.commit(&[(service, &format!("{starts}   void invoke() {{ save(); }}\n   @Transactional public void save() {{}}\n   public void other() {{}}\n}}\n"))], "Add implicit same-bean call");
    let head = current_commit(repo.path());
    let after = export();
    assert_eq!(after["jvm"]["invocations"][0]["dispatch"], "self-call");
    let path = repo.path().join(".autoreview/spring-evidence.json");
    let specialist = repo.path().join(".autoreview/skills/spring-review");
    std::fs::create_dir_all(&specialist).unwrap();
    std::fs::write(specialist.join("skill.yaml"),
        "id: spring-review\ntitle: Spring review\nversion: '1'\ncategories: [correctness, security]\ntriggers:\n  always: true\n"
    ).unwrap();
    std::fs::write(
        specialist.join("instructions.md"),
        "Review Spring proxy boundaries.",
    )
    .unwrap();
    let mut evidence = serde_json::json!({
        "version": 1, "base": base, "head": head, "producer": "javac-exporter",
        "before": [before], "after": [after]
    });
    let review = || {
        let result = Command::cargo_bin("autoreview")
            .unwrap()
            .current_dir(repo.path())
            .args([
                "diff",
                "--static-only",
                "--changed-lines",
                "--aspects",
                "spring-review",
                "--base",
                "HEAD~1",
                "--head",
                "HEAD",
            ])
            .assert()
            .success();
        let report = report_path_from_stdout(&String::from_utf8_lossy(&result.get_output().stdout));
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(report).unwrap()).unwrap()
    };
    std::fs::write(&path, serde_json::to_vec(&evidence).unwrap()).unwrap();
    let report = review();
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["source"]["ruleId"] == "spring-transactional-self-invocation")
        .unwrap();
    assert_eq!(finding["meta"]["springEvidenceProducer"], "javac-exporter");
    assert_eq!(finding["location"]["path"], service);
    assert_eq!(finding["relatedLocations"][0]["range"]["startLine"], 5);

    evidence["head"] = serde_json::json!("stale");
    std::fs::write(path, serde_json::to_vec(&evidence).unwrap()).unwrap();
    let report = review();
    assert!(!report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["source"]["ruleId"] == "spring-transactional-self-invocation"));
    assert!(report["analyzerWarnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning.as_str().unwrap().contains("revisions do not match")));
}

#[test]
fn spring_java_exporter_resolves_implicit_path_variables_for_registered_custom_controllers() {
    if !javac_available() {
        return;
    }
    let files = [
        ("app/src/main/java/example/Routes.java", concat!(
            "package example;\nimport org.springframework.web.bind.annotation.*;\n",
            "@CustomController\n@RequestMapping(\"/{other}\")\n",
            "class Routes {\n  @GetMapping(\"/health\")\n  void health(@PathVariable String id) {}\n",
            "  @GetMapping(\"/optional\")\n  void optional(@PathVariable java.util.Optional<String> opt) {}\n",
            "  @GetMapping(\"/all\")\n  void all(@PathVariable java.util.Map<String, String> vars) {}\n",
            "  @GetMapping(\"/named/{entry}\")\n  void named(@PathVariable(\"entry\") java.util.Map<String, String> vars) {}\n}\n",
        )),
        ("app/src/main/java/example/CustomController.java", "package example; public @interface CustomController {}"),
        ("app/src/main/java/org/springframework/web/bind/annotation/RequestMapping.java", concat!(
            "package org.springframework.web.bind.annotation; public @interface RequestMapping {",
            "String[] value() default {}; String[] path() default {}; }",
        )),
        ("app/src/main/java/org/springframework/web/bind/annotation/GetMapping.java", concat!(
            "package org.springframework.web.bind.annotation; public @interface GetMapping {",
            "String[] value() default {}; String[] path() default {}; }",
        )),
        ("app/src/main/java/org/springframework/web/bind/annotation/PathVariable.java", concat!(
            "package org.springframework.web.bind.annotation; public @interface PathVariable {",
            "String value() default \"\"; String name() default \"\"; boolean required() default true; }",
        )),
    ];
    let repo = init_repo(&files);
    let list = repo.path().join("sources.txt");
    std::fs::write(&list, files.map(|(path, _)| path).join("\n")).unwrap();
    let exporter = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/spring/ExportSpringJvmFacts.java");
    let run = |extra: &[&str]| {
        let output = StdCommand::new("java")
            .arg(&exporter)
            .arg(repo.path())
            .args(["app", "default"])
            .arg(repo.path())
            .arg("none")
            .arg(&list)
            .args(extra)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let marker = "--controller-annotation=example.CustomController";
    assert_eq!(
        run(&[marker])["jvm"]["routes"]["routes"][0]["requiredVariables"],
        serde_json::json!(["entry"])
    );
    let routed = run(&[marker, "--parameter-names"]);
    let routes = routed["jvm"]["routes"]["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[1]["requiredVariables"], serde_json::json!(["entry"]));
    assert_eq!(routes[0]["path"], "/{other}/health");
    assert_eq!(routes[0]["requiredVariables"], serde_json::json!(["id"]));
    assert!(routes[0]["site"]["related"]
        .as_array()
        .unwrap()
        .iter()
        .any(|span| span["line"] == 4));
}
