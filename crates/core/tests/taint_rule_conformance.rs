//! Conformance test for every `kind: taint` rule, parallel to
//! `rule_pack_conformance.rs`'s pattern-rule version — same fixture
//! convention (`tests/fixtures/rules/<rule-id>/{positive,negative}.<ext>`),
//! but driven through `autoreview_core::run_dataflow_check` (the real
//! end-to-end path: parse, lower, run every loaded taint spec) instead of
//! `run_ast_grep`, since a `kind: taint` rule has no `rule:` block for the
//! ast-grep subprocess to understand at all.

use std::path::{Path, PathBuf};

use autoreview_core::rule_packs::ResolvedRulePack;
use autoreview_core::{run_dataflow_check, run_dataflow_check_with_coverage};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct RuleMeta {
    id: String,
    language: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    category: String,
}

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("rules-builtin")
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("rules")
}

fn discover_taint_rules() -> Vec<RuleMeta> {
    let mut rules = Vec::new();
    walk(&rules_dir(), &mut rules);
    rules.retain(|r| r.kind == "taint");
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules
}

fn walk(dir: &Path, out: &mut Vec<RuleMeta>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("yml") {
            continue;
        }
        let contents = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let Ok(meta) = serde_yaml::from_str::<RuleMeta>(&contents) else {
            continue;
        };
        out.push(meta);
    }
}

fn extension_for_language(language: &str) -> &'static str {
    match language {
        "Go" => "go",
        "Java" => "java",
        "Kotlin" => "kt",
        "JavaScript" => "js",
        "TypeScript" => "ts",
        "Rust" => "rs",
        "Python" => "py",
        "Ruby" => "rb",
        other => panic!("taint_rule_conformance doesn't know the fixture extension for language {other:?} — add it to extension_for_language"),
    }
}

fn scan_filename_for_language(language: &str) -> &'static str {
    match language {
        "Go" => "main.go",
        "Java" => "Main.java",
        "Kotlin" => "Main.kt",
        "JavaScript" => "main.js",
        "TypeScript" => "main.ts",
        "Rust" => "main.rs",
        "Python" => "main.py",
        "Ruby" => "main.rb",
        other => panic!("taint_rule_conformance doesn't know the scan filename for language {other:?} — add it to scan_filename_for_language"),
    }
}

fn write_single_file(filename: &str, contents: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(filename), contents).unwrap();
    dir
}

#[test]
fn ruby_lambda_rebinds_event_when_only_sam_configuration_changes() {
    let source = r#"require 'yaml'
def consume_event(event:, context:)
  body = event.fetch('body')
  Marshal.load(body)
  YAML.safe_load(body)
  YAML.unsafe_load(body)
  body = Marshal.dump({'status' => 'ok'})
  Marshal.load(body)
end

module Example
  class Handler
    def self.read(event:, context:)
      data = "value: #{event['item']}"
      ::Psych.unsafe_load(data)
    end
  end
end
"#;
    let root = write_single_file("main.rb", source);
    let template_path = root.path().join("template.yaml");
    let template =
        include_str!("fixtures/rules/ruby-lambda-event-to-unsafe-deserialization/template.yaml");
    std::fs::write(&template_path, template).unwrap();
    let check = |changed: &str, expected: &[u32]| {
        let result =
            run_dataflow_check_with_coverage(root.path(), root.path(), &[changed.into()], &[]);
        let mut findings = result
            .findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref()
                    == Some("ruby-lambda-event-to-unsafe-deserialization")
            })
            .map(|finding| {
                assert_eq!(finding.location.path, "main.rb");
                let related = finding.related_locations.as_ref().unwrap();
                assert!(related
                    .iter()
                    .any(|location| location.path == "template.yaml"));
                finding.location.range.start_line
            })
            .collect::<Vec<_>>();
        findings.sort_unstable();
        assert_eq!(findings, expected);
    };
    check("main.rb", &[4, 6]);
    std::fs::write(
        &template_path,
        template.replace("main.consume_event", "main.Example::Handler.read"),
    )
    .unwrap();
    check("template.yaml", &[15]);
    std::fs::write(&template_path, template.replace("ruby3.4", "python3.12")).unwrap();
    check("template.yaml", &[]);
}

#[test]
fn ruby_lambda_merges_reachable_paths_and_reports_opaque_syntax() {
    let source = r#"def consume_event(event:, context:)
  return if false
  if context.nil?
    payload = event.dig('body', 'value')
  else
    payload = 'fixed'
  end
  Marshal.load(payload)

  if false
    Marshal.load(event['body'])
  end
  case context
  when nil
    payload = 'fixed'
  end
  Marshal.load(payload)
end
"#;
    let root = write_single_file("main.rb", source);
    let template =
        include_str!("fixtures/rules/ruby-lambda-event-to-unsafe-deserialization/template.yaml");
    std::fs::write(root.path().join("template.yaml"), template).unwrap();
    let result =
        run_dataflow_check_with_coverage(root.path(), root.path(), &["main.rb".into()], &[]);
    let id = "ruby-lambda-event-to-unsafe-deserialization";
    let lines: Vec<_> = result
        .findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(lines, [8]);
    assert!(result.coverage.iter().any(|issue| {
        issue.rule.as_deref() == Some(id)
            && issue.reason == "unsupported_ruby_flow"
            && issue.line == Some(13)
    }));
}

#[test]
fn ruby_lambda_projects_only_the_selected_collection_fields() {
    let source = r#"def consume_event(event:, context:)
  clean = Marshal.dump({'status' => 'ok'})
  data = event['body']
  options = {trusted: clean, request: data, nested: {'trusted' => clean, 'request' => data}}
  copied = options
  options = {trusted: data, request: clean}
  Marshal.load(copied[:trusted])                     # clean
  Marshal.load(copied[:request])                     # finding
  Marshal.load(options[:request])                    # clean
  Marshal.load(options[:trusted])                    # finding
  Marshal.load(copied.fetch(:trusted, data))          # clean
  Marshal.load(copied.fetch(:missing, data))          # finding
  Marshal.load(copied.dig(:nested, 'trusted'))        # clean
  Marshal.load(copied.dig(:nested, 'request'))        # finding
  Marshal.load(copied[:nested][:request])             # clean: string and symbol are distinct
  values = [clean, data]
  Marshal.load(values[0])                            # clean
  Marshal.load(values[-2])                           # clean
  Marshal.load(values[-1])                           # finding
  Marshal.load(values[context.index])                 # finding
  if context.nil?
    joined = {safe: clean, branch: data, optional: clean}
  else
    joined = {safe: clean, other: data}
  end
  Marshal.load(joined.fetch(:safe, data))             # clean
  Marshal.load(joined.fetch(:optional, data))         # finding
  Marshal.load(joined[:branch])                       # finding
  Marshal.load(joined[:safe])                         # clean
  computed = {context.index => data, safe: clean}
  Marshal.load(computed[:safe])                       # clean: explicit later key
  overwritten = {safe: data, :safe => clean}
  Marshal.load(overwritten[:safe])                    # clean: duplicate literal key
end
"#;
    let root = write_single_file("main.rb", source);
    let template =
        include_str!("fixtures/rules/ruby-lambda-event-to-unsafe-deserialization/template.yaml");
    std::fs::write(root.path().join("template.yaml"), template).unwrap();
    let result =
        run_dataflow_check_with_coverage(root.path(), root.path(), &["main.rb".into()], &[]);
    let id = "ruby-lambda-event-to-unsafe-deserialization";
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# finding"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let lines: Vec<_> = result
        .findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(lines, expected);
}

#[test]
fn ruby_rails_sources_preserve_local_shadowing_and_selected_fields() {
    let source = r#"class ImportsController < ApplicationController
  def load_import
    values = {trusted: 'fixed', data: params.fetch(:document)}
    Marshal.load(values[:trusted])
    Marshal.load(values[:data])                 # finding
  end

  def load_cookies
    Marshal.restore(cookies[:profile])          # finding
    Marshal.restore(cookies.signed[:profile])
  end

  def load_header
    env = self.request.env
    Psych.unsafe_load(env['HTTP_X_PROFILE'])    # finding
  end

  def load_with_parameter(params:, request:)
    Marshal.load(params[:document])
    Marshal.load(request.env['HTTP_X_PROFILE'])
    Marshal.load(self.params[:document])        # finding
    Marshal.load(ENV.fetch('IMPORT_DEFAULT'))
  end

  def load_local
    cookies = {document: 'fixed'}
    Marshal.load(cookies[:document])
  end
end

class Worker
  def parse
    Marshal.load(params[:document])
  end
end
"#;
    let root = tempfile::tempdir().unwrap();
    let filename = "app/controllers/imports_controller.rb";
    let path = root.path().join(filename);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, source).unwrap();
    let result =
        run_dataflow_check_with_coverage(root.path(), root.path(), &[filename.into()], &[]);
    let id = "ruby-rails-request-to-unsafe-deserialization";
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# finding"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let mut lines: Vec<_> = result
        .findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
        .map(|finding| finding.location.range.start_line)
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, expected);
    assert!(result
        .coverage
        .iter()
        .all(|issue| issue.rule.as_deref() != Some(id)));
}

#[test]
fn ruby_rails_file_checks_use_the_effective_path_arguments() {
    let source = r#"class DownloadsController < ActionController::Base
  def show
    path = params[:path]
    @path = path
    self.send_file(path, filename: params[:name])    # file
    File.write('/srv/documents/note', params[:body])
    send_file('/srv/documents/guide', filename: path)
    File.rename('/srv/documents/guide', path)         # file
    File.delete('/srv/documents/guide', path)         # file
    IO.open(params[:descriptor])
    send_file(cookies.permanent[:document])          # file
    send_file(cookies.permanent.signed[:document])
    send_file(cookies.signed.permanent[:document])
    render :file => path                             # render
    self.render(file: @path, status: params[:status]) # render
    render({file: path, locals: {path: 'fixed'}})     # render
    render '/srv/documents/guide', {file: path}       # render
    render(template: path)                           # render
    render(partial: path)                            # render
    render action: path                              # render
    render path, status: 404                         # render
    render 'guide', locals: {path: path}
    render plain: 'fixed', file: path
    render file: '/srv/documents/guide', template: path
    render partial: 'fixed', file: path
    render file: path, file: '/srv/documents/guide'
    response = {locals: {name: path}}
    render response
  end
end

class CustomController < ActionController::Base
  def show
    send_file(params[:path])
    render file: params[:path]
  end

  def send_file(path)
  end

  def render(options)
  end
end
"#;
    let root = write_single_file("main.rb", source);
    let result =
        run_dataflow_check_with_coverage(root.path(), root.path(), &["main.rb".into()], &[]);
    for (kind, id) in [
        ("file", "ruby-rails-request-to-file-path"),
        ("render", "ruby-rails-request-to-render-path"),
    ] {
        let marker = format!("# {kind}");
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with(&marker))
            .map(|(index, _)| index as u32 + 1)
            .collect();
        let lines: Vec<_> = result
            .findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(lines, expected, "{id}");
        assert!(result
            .coverage
            .iter()
            .all(|issue| issue.rule.as_deref() != Some(id)));
    }
}

#[test]
fn every_taint_rule_fires_on_its_positive_fixture_and_stays_silent_on_its_negative_fixture() {
    let rules = discover_taint_rules();
    assert!(
        !rules.is_empty(),
        "expected to discover at least one kind: taint rule under {}",
        rules_dir().display()
    );

    let mut failures = Vec::new();

    for rule in &rules {
        let ext = extension_for_language(&rule.language);
        let filename = scan_filename_for_language(&rule.language);
        let fixture_dir = fixtures_dir().join(&rule.id);
        let positive_path = fixture_dir.join(format!("positive.{ext}"));
        let negative_path = fixture_dir.join(format!("negative.{ext}"));

        let (Ok(positive), Ok(negative)) = (
            std::fs::read_to_string(&positive_path),
            std::fs::read_to_string(&negative_path),
        ) else {
            failures.push(format!(
                "{}: missing fixture files (expected {} and {})",
                rule.id,
                positive_path.display(),
                negative_path.display()
            ));
            continue;
        };

        let positive_dir = write_single_file(filename, &positive);
        if let Ok(template) = std::fs::read(fixture_dir.join("template.yaml")) {
            std::fs::write(positive_dir.path().join("template.yaml"), template).unwrap();
        }
        let positive_findings =
            run_dataflow_check(positive_dir.path(), &[filename.to_string()], &[]);
        let positive_matches: Vec<_> = positive_findings
            .iter()
            .filter(|f| f.source.rule_id.as_deref() == Some(rule.id.as_str()))
            .collect();
        if positive_matches.len() != 1 {
            failures.push(format!(
                "{}: expected exactly 1 match on positive fixture, got {} (all findings: {:?})",
                rule.id,
                positive_matches.len(),
                positive_findings
                    .iter()
                    .map(|f| f.source.rule_id.clone())
                    .collect::<Vec<_>>()
            ));
        }

        let negative_dir = write_single_file(filename, &negative);
        if let Ok(template) = std::fs::read(fixture_dir.join("template.yaml")) {
            std::fs::write(negative_dir.path().join("template.yaml"), template).unwrap();
        }
        let negative_findings =
            run_dataflow_check(negative_dir.path(), &[filename.to_string()], &[]);
        let negative_matches: Vec<_> = negative_findings
            .iter()
            .filter(|f| f.source.rule_id.as_deref() == Some(rule.id.as_str()))
            .collect();
        if !negative_matches.is_empty() {
            failures.push(format!(
                "{}: expected 0 matches on negative fixture, got {}",
                rule.id,
                negative_matches.len()
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "taint rule conformance failures ({} rule(s) checked):\n{}",
        rules.len(),
        failures.join("\n")
    );
}

#[test]
fn every_taint_rule_declares_a_category() {
    for rule in discover_taint_rules() {
        assert!(
            !rule.category.is_empty(),
            "{}: kind: taint rule has no category field",
            rule.id
        );
    }

    let source = r#"class DownloadsController < ActionController::Base
  def show
    File.open(params[:path]) do |handle|
      handle.read
    end
  end
end
"#;
    let root = write_single_file("main.rb", source);
    let result =
        run_dataflow_check_with_coverage(root.path(), root.path(), &["main.rb".into()], &[]);
    let id = "ruby-rails-request-to-file-path";
    assert!(result.findings.iter().any(|finding| {
        finding.source.rule_id.as_deref() == Some(id) && finding.location.range.start_line == 3
    }));
    assert!(result.coverage.iter().any(|issue| {
        issue.rule.as_deref() == Some(id) && issue.reason == "unsupported_ruby_flow"
    }));
}

#[test]
fn python_taint_follows_reachable_paths_and_reports_incomplete_functions() {
    let source = r#"
from flask import request as req
from builtins import exec as execute

def branch(choice):
    if choice:
        value = "0"
    elif choice == 4:
        value = req.get_json()["entry"]
    else:
        value = "1"
    execute(                           # report
        f"{value} + 1"
    )

def nested():
    return eval(req.args.get("test"))    # report

def conditional(enabled):
    value = req.get_json() or {}
    return eval(value["op"] if enabled else "0")  # report

def projected():
    return eval(req.form["op"])                 # report

def short_circuit():
    return False and eval(req.args.get("test"))

def reduced(check):
    value = req.args.get("test")
    if check:
        return None
    value = "0"
    return eval(value)

def unreachable():
    while True:
        continue
    return eval(req.args.get("test"))

def after_break():
    for value in req.get_json():
        if value:
            break
    else:
        value = "0"
    return eval(value)                  # report

def name_is_local(eval):
    return eval(req.args.get("test"))

def unknown():
    eval(req.args.get("before"))         # report
    try:                                # incomplete
        return eval(req.args.get("test"))
    finally:
        cleanup()
"#;
    let filename = "review.py";
    let workspace = write_single_file(filename, source);
    let result = run_dataflow_check_with_coverage(
        workspace.path(),
        workspace.path(),
        &[filename.to_owned()],
        &[],
    );
    let id = Some("python-flask-request-to-dynamic-code");
    let actual: Vec<_> = result
        .findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == id)
        .map(|finding| finding.location.range.start_line)
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    assert_eq!(actual, expected, "{:#?}", result.findings);
    let [issue] = result.coverage.as_slice() else {
        panic!("{:#?}", result.coverage)
    };
    let unsupported = source
        .lines()
        .position(|line| line.ends_with("# incomplete"))
        .unwrap() as u32
        + 1;
    assert_eq!(issue.line, Some(unsupported));
    assert_eq!(issue.rule.as_deref(), id);
    assert_eq!(issue.reason, "unsupported_python_flow");
}

#[test]
fn python_taint_pack_preserves_positional_slots_and_keyword_values() {
    let rule = |id: &str, selector: &str| {
        format!(
        "id: {id}\nkind: taint\nlanguage: Python\ncategory: security\n\
         message: Test flow\nsources:\n  - read: api.input\nsinks:\n  - call: api.consume\n{selector}",
    )
    };
    let pack = tempfile::tempdir().unwrap();
    std::fs::write(
        pack.path().join("position.yml"),
        rule("python-position", "    argPositions: [1]\n"),
    )
    .unwrap();
    std::fs::write(pack.path().join("any.yml"), rule("python-any", "")).unwrap();
    let packs = [ResolvedRulePack {
        id: "test-python-taint-pack".to_owned(),
        local_path: pack.path().to_owned(),
        trust: Default::default(),
    }];
    let source = "import api\n\ndef f():\n    api.consume(0, api.input)\n    api.consume(0, key=api.input)\n";
    let workspace = write_single_file("packed.py", source);
    let result = run_dataflow_check_with_coverage(
        workspace.path(),
        workspace.path(),
        &["packed.py".to_owned()],
        &packs,
    );
    let mut actual: Vec<_> = result
        .findings
        .iter()
        .map(|finding| {
            (
                finding.location.range.start_line,
                finding.source.rule_id.as_deref().unwrap(),
            )
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [(4, "python-any"), (4, "python-position"), (5, "python-any")]
    );
    assert!(result.coverage.is_empty(), "{:#?}", result.coverage);
}

#[test]
fn flask_route_sources_follow_registered_keyword_parameters() {
    let source = r#"
from flask import Flask, Blueprint
app = Flask(__name__)
routes = Blueprint("tools", __name__)
alias = routes

@app.route("/item/<name>")
def show(name):
    return eval(name)                                # report

@alias.get(rule="/path/<path:target>")
def by_path(*, target: str):
    return exec(target)                              # report

@custom_wrapper
@app.route("/other/<text>")
def decorated(text):
    return eval(text)                                # report

@app.route("/wrapped/<value>")
@custom_wrapper
def unknown_wrapper(value):
    return eval(value)

@app.route("/ref/<int:value>")
def numeric(value):
    return eval(str(value))

@app.route("/fixed/<value>", defaults={"value": "fixed"})
def defaulted(value):
    return eval(value)

@app.route("/scope/<name>")
def other_parameter(name, unrelated="fixed"):
    return eval(unrelated)

@fake.route("/fake/<value>")
def unrelated(value):
    return eval(value)

@app.route("/ignore/<value>")
def local_value(value):
    value = "fixed"
    return eval(value)
"#;
    let workspace = write_single_file("routes.py", source);
    let result = run_dataflow_check_with_coverage(
        workspace.path(),
        workspace.path(),
        &["routes.py".into()],
        &[],
    );
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let actual: Vec<_> = result
        .findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-flask-request-to-dynamic-code")
        })
        .map(|finding| {
            assert_eq!(
                finding.related_locations.as_ref().unwrap()[0].snippet,
                "Flask route registration"
            );
            finding.location.range.start_line
        })
        .collect();
    assert_eq!(actual, expected);
    assert!(result.coverage.is_empty(), "{:#?}", result.coverage);
}

#[test]
fn sam_handler_event_is_bound_from_configuration_only_changes() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::create_dir(root.join("infra")).unwrap();
    std::fs::write(
        root.join("src/worker.py"),
        r#"
def handle(payload: dict, runtime, /):
    if payload:
        return eval(payload["expression"])           # report
    return eval(runtime["other"])

def handler(event, context):
    return eval(event["expression"])

def retired(event, context):
    return exec(event["expression"])

retired = handler
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("infra/template.yaml"),
        r#"
Transform: AWS::Serverless-2016-10-31
Globals:
  Function:
    Runtime: python3.12
Resources:
  Configured:
    Type: AWS::Serverless::Function
    Properties:
      CodeUri: ../src
      Handler: worker.handle
  Remote:
    Type: AWS::Serverless::Function
    Properties:
      CodeUri: s3://example/function.zip
      Handler: worker.handler
  Redefined:
    Type: AWS::Serverless::Function
    Properties:
      CodeUri: ../src
      Handler: worker.retired
"#,
    )
    .unwrap();

    for changed in ["src/worker.py", "infra/template.yaml"] {
        let result = run_dataflow_check_with_coverage(root, root, &[changed.into()], &[]);
        let [finding] = result.findings.as_slice() else {
            panic!("{:#?}", result.findings)
        };
        assert_eq!(
            finding.source.rule_id.as_deref(),
            Some("python-lambda-event-to-dynamic-code")
        );
        assert_eq!(finding.location.path, "src/worker.py");
        assert_eq!(finding.location.range.start_line, 4);
        assert_eq!(
            finding.related_locations.as_ref().unwrap()[0].path,
            "infra/template.yaml"
        );
        assert!(result.coverage.is_empty(), "{:#?}", result.coverage);
    }
}

#[test]
fn python_lambda_sinks_follow_the_command_or_executable_operand() {
    let source = r#"
import asyncio
from asyncio import create_subprocess_shell as shell
from contextlib import nullcontext
from subprocess import run, Popen

def handle(event, context):
    with nullcontext(event["command"]) as command:
        run(args=command, shell=True)                  # shell
        run(args=command, shell=False)
        run(args=command, shell=context)
        run(args="fixed", input=command, shell=True)
        run(args=["fixed", command], shell=True)
        run(args=(command, "fixed"), shell=True)       # shell
    Popen("fixed", stdin=event["redirect"], shell=True)
    shell(cmd=event["command"])                         # shell
    loop = asyncio.new_event_loop()
    alias = loop
    alias.subprocess_shell(lambda: None, cmd=event["command"])  # shell
    alias.subprocess_exec(lambda: None, event["program"])       # executable
    alias.subprocess_exec(lambda: None, "fixed", event["argument"])
    context.subprocess_shell(lambda: None, event["command"])
"#;
    let workspace = write_single_file("main.py", source);
    std::fs::write(
        workspace.path().join("template.yaml"),
        include_str!("fixtures/rules/python-lambda-event-to-executable/template.yaml"),
    )
    .unwrap();
    let review = run_dataflow_check_with_coverage(
        workspace.path(),
        workspace.path(),
        &["main.py".into()],
        &[],
    );
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let key = line.split_once("# ")?.1;
            Some((idx as u32 + 1, format!("python-lambda-event-to-{key}")))
        })
        .collect();
    let mut actual: Vec<_> = review
        .findings
        .iter()
        .map(|hit| {
            (
                hit.location.range.start_line,
                hit.source.rule_id.clone().unwrap(),
            )
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    assert!(review.coverage.is_empty(), "{:#?}", review.coverage);
}

#[test]
fn python_lambda_rules_track_only_the_selected_value() {
    for id in [
        "python-lambda-event-to-sql-query",
        "python-lambda-event-to-dynamodb-filter",
        "python-lambda-event-to-html-response",
    ] {
        let path = fixtures_dir().join(id).join("template.yaml");
        let manifest = std::fs::read(path).unwrap();
        assert_marked_python_fixtures(id, Some(&manifest));
    }
}

#[test]
fn python_template_rules_follow_the_compiled_source_and_format_operand() {
    for id in [
        "python-dynamic-template-source",
        "python-django-dynamic-format-html",
    ] {
        assert_marked_python_fixtures(id, None);
    }
}

#[test]
fn pyramid_request_response_uses_view_binding_and_the_returned_media_type() {
    let source = r#"
from pyramid.view import view_config as route
from pyramid.request import Request
from pyramid.response import Response as Reply
from webob import Response as WebResponse
from html import escape

@route()
def html(inbound):
    alias = inbound
    label = alias.params.get("label")
    return Reply(body=f"<p>{label}</p>")  # report

install = route

@install(route_name="alias")
def two_args(context, incoming):
    reply = incoming.response
    reply.text = incoming.GET["value"]  # report
    reply.body = incoming.body          # report
    return reply

def annotated(value: Request):
    return WebResponse(value.json_body["response"])  # report

@route()
def clean(incoming):
    return Reply(body=incoming.params.get("label"), content_type="text/plain")

@route()
def explicit_type(incoming):
    res = incoming.response
    res.content_type = "application/problem+json"
    res.text = incoming.params.get("label")
    res.body = incoming.body
    return res

@route()
def escaped(incoming):
    value = escape(incoming.GET["label"])
    incoming.response.text = f"<p>{value}</p>"
    return Reply(value)

@route()
def partial_type(incoming, option):
    res = option.response
    res.body = b"fixed"
    return Reply(option.user)

@route()
def conditional(incoming):
    if incoming.GET.get("plain"):
        incoming.response.content_type = "text/plain"
    incoming.response.text = incoming.GET["text"]  # report
    return incoming.response

@route()
def earlier_return(incoming):
    incoming.response.text = incoming.params["label"]  # report
    return incoming.response
    incoming.response.content_type = "text/plain"

@route()
def component(incoming):
    return Reply(body="fixed", status=incoming.params["status"])

def unbound(incoming):
    return Reply(incoming.params["label"])

def unrelated(incoming: Request):
    return Reply(incoming.dbsession.url)
"#;
    let workspace = write_single_file("main.py", source);
    let review = run_dataflow_check_with_coverage(
        workspace.path(),
        workspace.path(),
        &["main.py".into()],
        &[],
    );
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let mut found: Vec<_> = review
        .findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-pyramid-request-to-html-response")
        })
        .map(|finding| {
            assert!(finding
                .related_locations
                .as_ref()
                .unwrap()
                .iter()
                .any(|loc| loc.snippet.contains("Pyramid request")));
            finding.location.range.start_line
        })
        .collect();
    found.sort_unstable();
    assert_eq!(found, expected, "{:#?}", review.findings);
    assert!(review.coverage.is_empty(), "{:#?}", review.coverage);
}

#[test]
fn django_urlconf_binds_the_view_when_either_file_changes() {
    let root = tempfile::tempdir().unwrap();
    let app = root.path().join("app");
    std::fs::create_dir(&app).unwrap();
    let route = "app/urls.py";
    let view = "app/views.py";
    std::fs::write(
        root.path().join(route),
        r#"
from django.urls import path as register
from . import views as handlers

urlpatterns = [register("items/", view=handlers.items)]
"#,
    )
    .unwrap();
    let source = r#"
import os
from django.db import connection
from django.db.models.expressions import RawSQL
from django.http import HttpResponse

def items(incoming):
    alias = incoming
    metadata = alias.META
    eval(alias.GET.get("expression"))       # dynamic-code
    eval(metadata.get("HTTP_X_EXPRESSION")) # dynamic-code
    eval(metadata.get("SERVER_NAME"))
    eval("fixed", {"data": alias.GET["data"]})
    with connection.cursor() as cursor:
        cursor.execute(sql=alias.GET["query"])  # sql-query
        cursor.execute("SELECT id FROM items WHERE id = %s", [alias.GET["id"]])
    RawSQL(alias.headers["X-Query"], [])     # sql-query
    os.system(alias.POST["command"])        # shell
    def helper(size=8):
        return size
    open(alias.COOKIES["name"])              # file-path
    HttpResponse(content="fixed", headers={"X-Data": alias.GET["label"]})
    return HttpResponse(alias.body)          # html-response

def unrelated(request):
    return HttpResponse(request.body)
"#;
    std::fs::write(root.path().join(view), source).unwrap();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, rule) = line.split_once("# ")?;
            Some((index as u32 + 1, format!("python-django-request-to-{rule}")))
        })
        .collect();

    for changed in [route, view] {
        let report =
            run_dataflow_check_with_coverage(root.path(), root.path(), &[changed.into()], &[]);
        let mut found: Vec<_> = report
            .findings
            .iter()
            .map(|finding| {
                assert_eq!(finding.location.path, view);
                assert!(finding
                    .related_locations
                    .as_ref()
                    .unwrap()
                    .iter()
                    .any(|location| location.path == route));
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.clone().unwrap(),
                )
            })
            .collect();
        found.sort_unstable();
        assert_eq!(found, expected, "{changed}");
        assert!(report.coverage.is_empty(), "{:#?}", report.coverage);
    }
}

fn assert_marked_python_fixtures(id: &str, template: Option<&[u8]>) {
    let fixture = fixtures_dir().join(id);
    for file in ["matrix.py", "negative.py"] {
        let source = std::fs::read_to_string(fixture.join(file)).unwrap();
        let workspace = write_single_file("main.py", &source);
        if let Some(template) = template {
            std::fs::write(workspace.path().join("template.yaml"), template).unwrap();
        }
        let review = run_dataflow_check_with_coverage(
            workspace.path(),
            workspace.path(),
            &["main.py".into()],
            &[],
        );
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("# report"))
            .map(|(index, _)| index as u32 + 1)
            .collect();
        let mut actual: Vec<_> = review
            .findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .map(|finding| finding.location.range.start_line)
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, expected, "{id}/{file}");
        assert!(
            review.coverage.is_empty(),
            "{id}/{file}: {:#?}",
            review.coverage
        );
    }
}
