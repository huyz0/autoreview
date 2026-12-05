use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

fn scan(sources: &[(&str, &str)], changed: &[&str]) -> Vec<autoreview_schema::AgentFinding> {
    let repo = TempDir::new().unwrap();
    for (path, source) in sources {
        let target = repo.path().join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, source).unwrap();
    }
    run_framework_checks(
        repo.path(),
        &changed
            .iter()
            .map(|path| (*path).to_owned())
            .collect::<Vec<_>>(),
    )
}

#[test]
fn pymongo_obsolete_auth_mechanism_resolves_imports_and_abstains_on_unknown_values() {
    let positive =
        include_str!("fixtures/rules/python-pymongo-obsolete-auth-mechanism/positive.py");
    let negative =
        include_str!("fixtures/rules/python-pymongo-obsolete-auth-mechanism/negative.py");
    let findings = scan(
        &[("positive.py", positive), ("negative.py", negative)],
        &["positive.py", "negative.py"],
    );
    let matching: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-pymongo-obsolete-auth-mechanism")
        })
        .collect();
    assert_eq!(matching.len(), 4, "{matching:#?}");
    assert!(matching
        .iter()
        .all(|finding| finding.location.path == "positive.py"));
    assert!(matching.iter().all(|finding| {
        finding
            .related_locations
            .as_ref()
            .is_some_and(|items| !items.is_empty())
    }));
}

#[test]
fn go_package_call_checks_require_resolved_imports_and_unsafe_arguments() {
    let source = r#"
package fixture
import (
    web "net/http"
    _ "net/http/pprof"
    wire "golang.org/x/crypto/ssh"
    files "os"
    legacy "io/ioutil"
)
var callback = wire.InsecureIgnoreHostKey() // ssh
func listeners(addr string) {
    _ = web.ListenAndServe(":8080", nil) // pprof
    _ = web.ListenAndServe("", web.DefaultServeMux) // pprof
    _ = web.ListenAndServeTLS("[::]:443", cert, key, nil) // pprof
    _ = web.ListenAndServe("192.0.2.1:8080", web.DefaultServeMux) // pprof
    _ = web.ListenAndServe("localhost:8080", nil)
    _ = web.ListenAndServe("127.0.1.1:8080", nil)
    _ = web.ListenAndServe("[::1]:8080", nil)
    _ = web.ListenAndServe("[::ffff:127.0.0.1]:8080", nil)
    _ = web.ListenAndServe("::0:8080", nil)
    _ = web.ListenAndServe(":65536", nil)
    _ = web.ListenAndServe(addr, nil)
    _ = web.ListenAndServe(":8080", web.NewServeMux())
    _ = web.ListenAndServeTLS(":443", cert, key, customMux)
}
func storage(name string) {
    _, _ = files.Create("/tmp/demo") // temp
    _ = files.WriteFile(`/var/tmp/demo`, nil, 0600) // temp
    _ = legacy.WriteFile("/tmp/demo", nil, 0600) // temp
    _, _ = files.CreateTemp("/tmp", "demo")
    _, _ = files.Open("/tmp/demo")
    _, _ = files.Create("/srv/demo")
    _, _ = files.Create("/tmp/..")
    _, _ = files.Create("/tmp/service-private/demo")
    _, _ = files.Create(name)
    _ = wire.FixedHostKey(trusted)
}
func shadow(web TestHTTP, wire TestSSH, files TestFiles) {
    _ = web.ListenAndServe(":8080", nil)
    _ = wire.InsecureIgnoreHostKey()
    _, _ = files.Create("/tmp/demo")
}
"#;
    let unrelated = r#"
package fixture
import (
    web "net/http"
    wire "example.com/ssh"
    files "example.com/os"
)
func start() {
    _ = web.ListenAndServe(":8080", nil)
    _ = wire.InsecureIgnoreHostKey()
    _, _ = files.Create("/tmp/demo")
}
"#;
    let findings = scan(
        &[("main.go", source), ("unrelated/main.go", unrelated)],
        &["main.go", "unrelated/main.go"],
    );
    for (id, marker) in [
        ("go-pprof-non-loopback-default-mux", "// pprof"),
        ("go-ssh-host-key-verification-disabled", "// ssh"),
        ("go-predictable-shared-temp-file", "// temp"),
    ] {
        let matching: Vec<_> = findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .collect();
        let actual: Vec<_> = matching
            .iter()
            .map(|finding| {
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with(marker))
            .map(|(index, _)| ("main.go", (index + 1) as u32))
            .collect();
        assert_eq!(actual, expected, "{id}");
        if id == "go-pprof-non-loopback-default-mux" {
            assert!(matching.iter().all(|finding| finding
                .related_locations
                .iter()
                .flatten()
                .any(|related| related.path == "main.go" && related.range.start_line == 5)));
        }
    }
}

#[test]
fn boto3_credentials_resolve_sdk_calls_and_redact_literal_values() {
    let source = r#"
import os
import boto3
from boto3 import client
from boto3.session import Session as AwsSession

access = "AKIAABCDEFGH12345678"
secret = "AbCdEfGhIjKlMnOpQrSt" "UvWxYz0123456789+/AB"
token = "LocalSample0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
client("s3", aws_access_key_id=access)  # report
session = AwsSession(None, secret)  # report
session.resource("s3", aws_session_token=token)  # report
api = boto3.session
api.Session(aws_access_key_id=access)  # report
client("s3", aws_access_key_id="AKIAXXXXXXXXXXXXXXXX")
client("s3", aws_secret_access_key="XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX")
AwsSession(profile_name="local")
client("s3", aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"])
other.client("s3", aws_access_key_id=access)
"#;
    let findings = scan(
        &[
            ("credentials.py", source),
            ("shadowed/boto3.py", "def client(*args, **kwargs): pass"),
            ("shadowed/app.py", source),
        ],
        &["credentials.py", "shadowed/app.py"],
    );
    let hits: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-boto3-hardcoded-credential")
        })
        .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|hit| (hit.location.path.as_str(), hit.location.range.start_line))
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| ("credentials.py", index as u32 + 1))
        .collect();
    assert_eq!(actual, expected);
    let report = serde_json::to_string(&hits).unwrap();
    assert!(report.contains("[redacted]"));
    for value in [
        "AKIAABCDEFGH12345678",
        "AbCdEfGhIjKlMnOpQrSt",
        "UvWxYz0123456789+/AB",
        "LocalSample0123456789",
    ] {
        assert!(!report.contains(value));
    }
}

#[test]
fn react_migration_checks_resolve_real_imports_and_class_members() {
    let source = r#"
import * as DOM from 'react-dom';
import {findDOMNode as getNode} from 'react-dom';
import {Component as Base} from 'react';
import React from 'react';
import type {Component as FakeBase} from 'react';

getNode(instance); // dom
DOM['findDOMNode'](instance); // dom
DOM[operation](instance);
require('react-dom').findDOMNode(instance); // dom
const {findDOMNode: localFind} = require('react-dom');
localFind(instance); // dom

function Shadowed(DOM, getNode, require, Base) {
    DOM.findDOMNode(instance);
    getNode(instance);
    require('react-dom').findDOMNode(instance);
    class Other extends Base { componentWillMount() {} }
}
class Example extends Base<{name: string}> {
    componentWillReceiveProps() {} // lifecycle
    ['componentWillUpdate']() {}
    static componentWillMount() {}
    componentDidMount() {}
}
class Older extends React.PureComponent {
    UNSAFE_componentWillMount() {} // lifecycle
}
class Unrelated { componentWillMount() {} }
class Unresolved extends FakeBase { componentWillMount() {} }
"#;
    let findings = scan(&[("screen.tsx", source)], &["screen.tsx"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(line, raw)| {
            let rule = match raw.rsplit_once("// ")?.1 {
                "dom" => "react-dom-find-dom-node",
                "lifecycle" => "react-class-unsafe-lifecycle",
                _ => return None,
            };
            Some((line as u32 + 1, rule))
        })
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(
                id,
                "react-dom-find-dom-node" | "react-class-unsafe-lifecycle"
            )
            .then_some((finding.location.range.start_line, id))
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn react_styled_component_check_requires_rendered_identity_and_resolved_factory() {
    let source = r#"import make, {styled as css} from 'styled-components';
const AtModule = make.section`color: red`;
function Screen() {
  const Panel = make.section`color: green`; // finding
  return <div><Panel /></div>;
}
const Widget = () => {
  const Wrapped = css(AtModule)`color: blue`; // finding
  return <Wrapped />;
};
class Legacy {
  render() {
    const Body = css.div`color: white`; // finding
    return <Body />;
  }
}
function Shadow(make) {
  const Local = make.div`color: black`;
  return <Local />;
}
function Unused() {
  const UnusedStyle = make.aside`color: black`;
  return <AtModule />;
}
function Scope() {
  const Style = css.main`color: black`;
  {
    const Style = AtModule;
    return <Style />;
  }
}
function Handler() {
  const choose = () => {
    const Local = make.div`color: yellow`;
    return <Local />;
  };
  return <button onClick={choose} />;
}
"#;
    let findings = scan(&[("screen.jsx", source)], &["screen.jsx"]);
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref()
                == Some("react-styled-component-created-during-render")
        })
        .map(|finding| {
            (
                finding.location.range.start_line,
                finding.related_locations.as_ref().unwrap()[0]
                    .snippet
                    .as_str(),
            )
        })
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, source)| source.ends_with("// finding"))
        .map(|(line, _)| line as u32 + 1)
        .zip(["Panel", "Wrapped", "Body"])
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn python_finally_transfers_resolve_the_destination() {
    let source = r#"def return_over_exception():
    try:
        work()
    finally:
        return 1

def next_row(rows):
    for row in rows:
        try:
            process(row)
        finally:
            for entry in row:
                if entry:
                    break
            continue

def loop_else(rows):
    for row in rows:
        try:
            process(row)
        finally:
            while row:
                consume(row)
            else:
                break

def local_transfers(rows):
    try:
        work()
    finally:
        def helper():
            return 2
        class Nested:
            def method(self):
                return 3
        for row in rows:
            if row:
                continue
            break
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            assert_eq!(
                finding.source.rule_id.as_deref(),
                Some("python-control-flow-exits-finally")
            );
            let header = &finding.related_locations.as_ref().unwrap()[0];
            assert_eq!(header.snippet, "finally");
            (finding.location.range.start_line, header.range.start_line)
        })
        .collect();
    assert_eq!(actual, [(5, 4), (15, 11), (25, 21)]);
}

#[test]
fn python_identity_comparisons_use_adjacent_operands_and_preserve_intentional_checks() {
    let source = r#"def check(status, enabled, sentinel, make):
    a = status is status
    b = ('ready') is not status
    c = status is (not enabled)
    d = status is sentinel is 'ready'
    e = (status is
         # Use identity with a text literal.
         b'ok')
    f = status is not (status)
    assert status is None
    assert status is not enabled
    assert make() is make()
    assert status == 'ready'
    assert status != status
    assert type(status) is str
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            (
                finding.location.range.start_line,
                finding.source.rule_id.as_deref().unwrap(),
                finding.location.snippet.as_str(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            (2, "python-self-identity-comparison", "status is status"),
            (
                3,
                "python-string-identity-comparison",
                "('ready') is not status"
            ),
            (
                4,
                "python-identity-compares-negated-value",
                "status is (not enabled)"
            ),
            (
                5,
                "python-string-identity-comparison",
                "sentinel is 'ready'"
            ),
            (
                6,
                "python-string-identity-comparison",
                "status is\n         # Use identity with a text literal.\n         b'ok'"
            ),
            (
                9,
                "python-self-identity-comparison",
                "status is not (status)"
            ),
        ]
    );
}

#[test]
fn python_adjacent_collection_strings_handle_explicit_grouping_and_continuations() {
    let source = r#"paths = [
    "daily"
    "weekly",
]
channels = {
    "one"
    "two",
}
grouped = [
    ("one"
     "two"),
]
continued = ["one" \
             "two"]
comma = ["one",
         "two"]
same_line = ["one" "two"]
other_value = {
    "key": "one"
           "two",
}
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            assert_eq!(
                finding.source.rule_id.as_deref(),
                Some("python-implicit-string-concat-in-collection")
            );
            let previous = &finding.related_locations.as_ref().unwrap()[0];
            (finding.location.range.start_line, previous.range.start_line)
        })
        .collect();
    assert_eq!(actual, [(3, 2), (7, 6)]);
}

#[test]
fn python_call_rules_resolve_aliases_and_respect_local_bindings() {
    let source = r#"import time as clock, tempfile as names
import pdb as debugger
from time import sleep as nap
from subprocess import call as run
from tempfile import mktemp as reserve

async def active(args):
    clock.sleep(0.1)  # python-blocking-sleep-in-async
    nap(0.1)  # python-blocking-sleep-in-async
    (run(args))  # python-subprocess-call-status-discarded
    names.mktemp()  # python-tempfile-mktemp
    return reserve()  # python-tempfile-mktemp

def inspect_requested():
    debugger.set_trace()  # python-debugger-entrypoint
    debugger.Pdb().set_trace()  # python-debugger-entrypoint
    debugger.Pdb()
    breakpoint()  # python-debugger-entrypoint
    quit(1)  # python-interactive-exit-in-program

def local_import():
    from tempfile import (mktemp as fresh, NamedTemporaryFile)
    temp = NamedTemporaryFile()
    return fresh()  # python-tempfile-mktemp

async def deferred():
    def worker():
        nap(0.1)
    return worker, lambda: clock.sleep(0.1)

def used(args):
    if run(args) != 0:
        return run(args)
    consumed = run(args)
    return consumed

async def parameter(clock: Clock, nap=object()):
    clock.sleep(0.1)
    nap(0.1)

def local_aliases(make, breakpoint):
    with make() as names:
        names.mktemp()
    breakpoint()

async def late_assignment():
    clock.sleep(0.1)
    clock = object()

def local_except():
    try:
        execute()
    except CustomError as names:
        names.mktemp()

async def relative():
    from . import time as clock
    clock.sleep(0.1)

async def guarded_import():
    if use_clock():
        import time as clock
    clock.sleep(0.1)

def system_exit():
    from sys import exit
    exit(1)

class Config:
    clock = object()
    async def method(self):
        clock.sleep(0.1)  # python-blocking-sleep-in-async

def capture(make):
    match make():
        case {"name": names}:
            names.mktemp()

def comp(values):
    return [names.mktemp() for names in values]
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, rule) = line.split_once("  # python-")?;
            Some((index as u32 + 1, format!("python-{rule}")))
        })
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            (
                finding.location.range.start_line,
                finding.source.rule_id.clone().unwrap(),
            )
        })
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(
        findings[0].related_locations.as_ref().unwrap()[0]
            .range
            .start_line,
        1
    );
}

#[test]
fn python_call_rules_keep_redirected_and_repo_local_imports_quiet() {
    let source = r#"import time
import tempfile as local
def change_clock():
    global time
    time = choose()
async def use_clock():
    time.sleep(1)
def shadow():
    from time import sleep as delay
    def change_delay():
        nonlocal delay
        delay = choose()
    async def blocks():
        delay(1)
    return change_delay, blocks
def reserve():
    return local.mktemp()
"#;
    let findings = scan(
        &[
            ("app.py", source),
            ("src/tempfile.py", "def mktemp(): return 'local'\n"),
        ],
        &["app.py"],
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn python_raise_checks_the_exception_operand() {
    let source = r#"def invalid():
    raise "error" from failure
    raise (-3)
    raise None
    raise {"status": "failed"}
def valid():
    try:
        work()
    except Error as failure:
        if transient(failure):
            raise
        raise ValueError("retry") from None
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            assert_eq!(
                finding.source.rule_id.as_deref(),
                Some("python-raise-non-exception-literal")
            );
            finding.location.range.start_line
        })
        .collect();
    assert_eq!(actual, [2, 3, 4, 5]);
}

#[test]
fn python_executor_map_tracks_unique_constructors_and_the_result_use() {
    let source = r#"import concurrent.futures
import concurrent.futures.thread
from concurrent.futures import ProcessPoolExecutor as WorkerPool

def report(work, args):
    with concurrent.futures.ThreadPoolExecutor() as pool:
        pool.map(work, args)  # report
        list(pool.map(work, args))
        for result in pool.map(work, args):
            log(result)
        return pool.map(work, args)

def alias(work, args):
    with (WorkerPool() as pool, other() as log):
        (pool.map(work, args))  # report

def direct(work, args):
    pool = concurrent.futures.thread.ThreadPoolExecutor()
    try:
        pool.map(work, args)  # report
    finally:
        pool.shutdown()
    WorkerPool().map(work, args)  # report

def rebound(work, args):
    with WorkerPool() as pool:
        pool = different()
        pool.map(work, args)

def unrelated(pool, work, args):
    pool.map(work, args)

def deferred(work, args):
    with WorkerPool() as pool:
        def later():
            pool.map(work, args)
        return later

def after(work, args):
    with WorkerPool() as pool:
        pass
    pool.map(work, args)

def condition(work, args):
    if ready():
        pool = WorkerPool()
        pool.map(work, args)  # report
    pool.map(work, args)
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            assert_eq!(
                finding.source.rule_id.as_deref(),
                Some("python-executor-map-result-discarded")
            );
            finding.location.range.start_line
        })
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(findings[0].related_locations.as_ref().unwrap().len(), 2);
}

#[test]
fn python_cache_checks_the_callable_that_the_decorator_wraps() {
    let source = r#"import functools as ft
from functools import cache as memo

@ft.lru_cache(maxsize=8)  # report
def generator(values):
    for value in values:
        yield value
    yield from ()

@memo  # report
async def coroutine():
    return await fetch()

@memo  # report
def yield_in_a_default():
    def inner(value=(yield 1)):
        return value

@memo
def nested_generator():
    def inner():
        yield 1
    return tuple(inner())

@memo
def nested_lambda():
    callback = lambda: (yield 1)
    return tuple(callback())

@memo
@collect_to_tuple
def wrapped():
    yield 1

@collect_to_tuple
@memo  # report
def cache_before_wrapper():
    yield 1

def shadow(memo):
    @memo
    def local():
        yield 1
    return local
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            assert_eq!(
                finding.source.rule_id.as_deref(),
                Some("python-cache-one-shot-function")
            );
            finding.location.range.start_line
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn python_return_checks_stop_at_the_suite_and_function_boundary() {
    let source = r#"
return 0  # outside

def factory():
    class Example:
        return None  # outside
        def method(self):
            if self.should_stop:
                return 0
                # Comments are outside the statement sequence.
                self.close()  # unreachable
            else:
                self.run()  # reachable
            return 1
    return Example

async def inspect():
    if choice:
        return 0
    await step()
    return 1; finish()  # unreachable

def normal():
    try:
        return get()
    finally:
        close()
"#;
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let rule = if line.ends_with("# outside") {
                "python-return-outside-function"
            } else if line.ends_with("# unreachable") {
                "python-unreachable-after-return"
            } else {
                return None;
            };
            Some((index as u32 + 1, rule))
        })
        .collect();
    let findings = scan(&[("control.py", source)], &["control.py"]);
    let actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(
                id,
                "python-return-outside-function" | "python-unreachable-after-return"
            )
            .then_some((finding.location.range.start_line, id))
        })
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
}

#[test]
fn python_peer_verification_requires_a_resolved_client_or_active_listener() {
    let source = r#"
import paramiko as ssh
from logging import config as logging_config
from other import listen, SSHClient

peer = ssh.SSHClient()
other_peer = peer
policy = ssh.WarningPolicy
peer.set_missing_host_key_policy(ssh.AutoAddPolicy())  # paramiko-unverified-host-key
other_peer.set_missing_host_key_policy(policy=policy)  # paramiko-unverified-host-key
peer.set_missing_host_key_policy(ssh.RejectPolicy())
SSHClient().set_missing_host_key_policy(ssh.AutoAddPolicy())
peer.set_missing_host_key_policy(policy_from_config)

factory = logging_config.listen
def configure():
    thread = factory(4560)
    alias = thread
    alias.start()  # unverified-logging-config-listener
    factory(4561, None).start()  # unverified-logging-config-listener
    logging_config.listen(4562, verify=lambda data: data).start()  # unverified-logging-config-listener
    logging_config.listen(4563, verify=lambda _: None).start()
    logging_config.listen(4564, verify=validate_and_decode).start()
    logging_config.listen(4565)
    logging_config.listen(4566).start(argument)
    listen(4567).start()
"#;
    let hits: Vec<_> = scan(
        &[
            ("peers.py", source),
            ("local/peers.py", source),
            ("local/paramiko.py", ""),
            ("local/logging/__init__.py", ""),
        ],
        &["peers.py", "local/peers.py"],
    )
    .into_iter()
    .filter(|f| {
        matches!(
            f.source.rule_id.as_deref(),
            Some(
                "python-paramiko-unverified-host-key" | "python-unverified-logging-config-listener"
            )
        )
    })
    .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|f| {
            assert_eq!(f.location.path, "peers.py");
            (
                f.location.range.start_line,
                f.source.rule_id.as_deref().unwrap().to_owned(),
            )
        })
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let (_, id) = line.rsplit_once("  # ")?;
            Some((i as u32 + 1, format!("python-{id}")))
        })
        .collect();
    assert_eq!(actual, expected, "{hits:#?}");
}

#[test]
fn python_obsolete_tls_checks_the_resolved_selector_and_minimum() {
    let source = r#"
import ssl
from OpenSSL import SSL as protocols
from local import SSLContext

last_legacy = ssl.PROTOCOL_TLSv1_1
ssl.SSLContext(last_legacy)  # obsolete
ssl.wrap_socket(socket, ssl_version=ssl.PROTOCOL_TLSv1)  # obsolete
ssl.wrap_socket(ssl_version=ssl.PROTOCOL_TLSv1)
protocols.Context(method=protocols.TLSv1_1_METHOD)  # obsolete
protocols.Context(protocols.SSLv23_METHOD)
ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
SSLContext(ssl.PROTOCOL_TLSv1)

context = ssl.create_default_context()
alias = context
alias.minimum_version = ssl.TLSVersion.TLSv1_1  # obsolete
context.maximum_version = ssl.TLSVersion.TLSv1_3
context.minimum_version = ssl.TLSVersion.TLSv1_2

other = protocols.Context(protocols.TLS_METHOD)
other.set_min_proto_version(protocols.TLS1_VERSION)  # obsolete
other.set_min_proto_version(protocols.TLS1_2_VERSION)
ssl.SSLContext(protocols.TLSv1_METHOD)
unknown.minimum_version = ssl.TLSVersion.TLSv1_1
"#;
    let actual: Vec<_> = scan(&[("tls.py", source)], &["tls.py"])
        .into_iter()
        .filter(|f| f.source.rule_id.as_deref() == Some("python-obsolete-tls-version"))
        .map(|f| f.location.range.start_line)
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# obsolete"))
        .map(|(i, _)| i as u32 + 1)
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn python_password_default_findings_redact_literal_and_aliased_values() {
    let source = r#"
import os
OPTION = "fixture-password-R7D"

def plain(password="inline-test-password-T2M"):  # report
    pass

def source_alias(*, password: str = OPTION):  # report
    pass

class Client:
    def connect(self, password: bytes = b"piece-2ZF" b"-two"):  # report
        pass

def runtime(password=os.environ.get("PASSWORD")):
    pass

def values(password=None, label="string goes here"):
    pass

def empty(password="" ""):
    pass

def dynamic(password=f"{secret}"):
    pass
"#;
    let hits: Vec<_> = scan(&[("client.py", source)], &["client.py"])
        .into_iter()
        .filter(|f| f.source.rule_id.as_deref() == Some("python-hardcoded-password-default"))
        .collect();
    let actual: Vec<_> = hits.iter().map(|f| f.location.range.start_line).collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(i, _)| i as u32 + 1)
        .collect();
    assert_eq!(actual, expected);
    let output = serde_json::to_string(&hits).unwrap();
    for literal in [
        "fixture-password-R7D",
        "inline-test-password-T2M",
        "piece-2ZF",
    ] {
        assert!(!output.contains(literal));
    }
}

#[test]
fn python_tls_rules_resolve_clients_and_effective_settings() {
    let source = r#"
import ssl as tls
import urllib3
import requests as http
from requests.sessions import Session
from other import PoolManager as Different

disabled = False
api = http
api.get("https://example.invalid", verify=disabled)  # tls-verification-disabled
http.request("GET", url="https://example.invalid", verify=True)
http.get("https://example.invalid", verify="/ssl/company.pem")
http.get("https://example.invalid", **config)
http.Request("GET", "https://example.invalid")

def use_requests():
    with Session() as session:
        alternative = session
        session.verify = False  # tls-verification-disabled
        alternative.send(prepared, verify=False)  # tls-verification-disabled
        session.post("https://example.invalid", verify=False)  # tls-verification-disabled
        session.post("https://example.invalid", verify=True)

session = Session()
session.get("https://example.invalid", verify=False)  # tls-verification-disabled

urllib3.PoolManager(cert_reqs=tls.CERT_NONE)  # tls-verification-disabled
urllib3.connectionpool.HTTPSConnectionPool("example.invalid", cert_reqs=0)  # tls-verification-disabled
urllib3.ProxyManager("https://proxy.invalid", cert_reqs="NONE")  # tls-verification-disabled
urllib3.connection_from_url("https://example.invalid", cert_reqs="CERT_NONE")  # tls-verification-disabled
urllib3.PoolManager(cert_reqs=tls.CERT_OPTIONAL)
urllib3.PoolManager(cert_reqs=tls.CERT_REQUIRED)
urllib3.PoolManager(cert_reqs="CERT NONE")
urllib3.PoolManager(cert_reqs=None)
Different(cert_reqs=tls.CERT_NONE)

tls._create_unverified_context()  # tls-verification-disabled
tls._create_unverified_context(cert_reqs=tls.CERT_REQUIRED)  # tls-verification-disabled
tls._create_unverified_context(cert_reqs=tls.CERT_REQUIRED, check_hostname=True)
tls._create_unverified_context(purpose=tls.Purpose.CLIENT_AUTH)
client = tls.SSLContext(tls.PROTOCOL_TLS_CLIENT)
client.check_hostname = disabled  # tls-verification-disabled
server = tls.create_default_context(tls.Purpose.CLIENT_AUTH)
server.check_hostname = False
certificate_options.check_hostname = False
tls._create_default_https_context = tls._create_unverified_context  # tls-verification-disabled

def shadow(http, tls):
    http.get("https://example.invalid", verify=False)
    tls._create_unverified_context()
"#;
    let scan = scan(
        &[
            ("clients.py", source),
            ("local/clients.py", source),
            ("local/ssl.py", ""),
            ("local/urllib3/__init__.py", ""),
            ("local/requests.py", ""),
        ],
        &["clients.py", "local/clients.py"],
    );
    let actual: Vec<_> = scan
        .iter()
        .filter(|f| f.source.rule_id.as_deref() == Some("python-tls-verification-disabled"))
        .map(|f| {
            assert_eq!(f.location.path, "clients.py");
            f.location.range.start_line
        })
        .collect();
    let want: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# tls-verification-disabled"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    assert_eq!(actual, want, "{scan:#?}");
}

#[test]
fn python_cleartext_transport_resolves_urls_and_keeps_local_controls_quiet() {
    let source = r#"
import ftplib
import requests
import urllib3
from urllib import request as browser
from other import Request

target = "http://user:fixture-secret-Z7K@example.invalid/items?access=fixture-query-C2F"
requests.get(target)  # cleartext-client-url
requests.request("GET", url="HTTP://localhost.example.invalid/")  # cleartext-client-url
requests.Request("GET", "http://example.invalid/")  # cleartext-client-url
requests.Session().patch("http://example.invalid/")  # cleartext-client-url

def use_session():
    value = "http://external.invalid/path"
    with requests.Session() as context:
        context.head(value)  # cleartext-client-url
        context.get("http://localhost:8181")
        context.get("http://sub.localhost")
        context.get("http://127.2.3.4")
        context.get("http://[::1]:8080")
        context.get("http://[::ffff:127.0.0.4]/")
        context.get("https://external.invalid")

def project(url="ftp://example.invalid/object"):
    browser.urlopen(url)  # cleartext-client-url

browser.Request("ftp://localhost@external.invalid/")  # cleartext-client-url
browser.urlretrieve("ftp://example.invalid/resource")  # cleartext-client-url
browser.build_opener().open(fullurl="http://example.invalid")  # cleartext-client-url
handler = browser.OpenerDirector()
handler.open("http://example.invalid/")  # cleartext-client-url
Request("http://example.invalid")
requests.get(f"https://{unknown_host}")
requests.get("https://example.invalid/?return=http://other.invalid")
requests.get("http://")
requests.get("ftp://example.invalid/")
urllib3.HTTPConnectionPool("example.invalid")  # cleartext-client-url
urllib3.HTTPConnectionPool(host="localhost")
urllib3.HTTPSConnectionPool("example.invalid")
ftplib.FTP("files.invalid")  # plaintext-ftp-client
ftplib.FTP_TLS("files.invalid")
"#;
    let hits: Vec<_> = scan(&[("clients.py", source)], &["clients.py"])
        .into_iter()
        .filter(|f| {
            matches!(
                f.source.rule_id.as_deref(),
                Some("python-cleartext-client-url" | "python-plaintext-ftp-client")
            )
        })
        .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|f| {
            (
                f.location.range.start_line,
                f.source.rule_id.as_deref().unwrap().to_owned(),
            )
        })
        .collect();
    let want: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, rule) = line.split_once("  # ")?;
            Some((index as u32 + 1, format!("python-{rule}")))
        })
        .collect();
    assert_eq!(actual, want, "{hits:#?}");
    let report = serde_json::to_string(&hits).unwrap();
    assert!(!report.contains("fixture-secret-Z7K"));
    assert!(!report.contains("fixture-query-C2F"));
}

#[test]
fn pyramid_auth_ticket_checks_the_real_flag_names_and_argument_slots() {
    let source = r#"
from pyramid.authentication import AuthTktCookieHelper as Helper
from pyramid import authentication as auth
from other import AuthTktCookieHelper

Policy = auth.AuthTktAuthenticationPolicy
cookie_key = "fixture-ticket-key-A11"
flag = False
Helper(cookie_key)  # secure httponly
Policy(secret=cookie_key, secure=True, http_only=flag)  # httponly
Helper(cookie_key, "ticket", False, False, None, None, None, True)  # secure
Helper(cookie_key, "ticket", True, False, None, None, None, False)  # httponly
Policy(cookie_key, None, "ticket", False, False, None, None, None, "/", True)  # secure
Policy(cookie_key, None, "ticket", True, False, None, None, None, "/", False)  # httponly
Helper(cookie_key, secure=True, http_only=True)
Policy(cookie_key, secure=settings.secure, http_only=settings.readable)
Policy(cookie_key, **options)
Policy()
Policy(cookie_key, secure=True, httponly=True)
AuthTktCookieHelper(cookie_key)
"#;
    let hits: Vec<_> = scan(
        &[
            ("setup.py", source),
            ("local/setup.py", source),
            ("local/pyramid/__init__.py", ""),
        ],
        &["setup.py", "local/setup.py"],
    )
    .into_iter()
    .filter(|hit| {
        hit.source
            .rule_id
            .as_deref()
            .is_some_and(|id| id.starts_with("python-pyramid-auth-ticket-"))
    })
    .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|hit| {
            assert_eq!(hit.location.path, "setup.py");
            (
                hit.location.range.start_line,
                hit.source.rule_id.as_deref().unwrap().to_owned(),
            )
        })
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .flat_map(|(index, line)| {
            line.split_once("  # ")
                .into_iter()
                .flat_map(move |(_, flags)| {
                    flags.split_whitespace().map(move |flag| {
                        (
                            index as u32 + 1,
                            format!("python-pyramid-auth-ticket-without-{flag}"),
                        )
                    })
                })
        })
        .collect();
    assert_eq!(actual, expected, "{hits:#?}");
    assert!(!serde_json::to_string(&hits)
        .unwrap()
        .contains("fixture-ticket-key-A11"));
}

#[test]
fn python_crypto_keeps_decryption_quiet_and_tracks_cipher_reassignments() {
    let source = r##"
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4 as Legacy
from Crypto.Cipher import AES, Blowfish, DES3
from Cryptodome.Cipher import ARC2 as Alternate
from example import Cipher as Other

cipher = Cipher(Legacy(b"example-key-A4R"), mode=None)
cipher.encryptor()  # legacy-cipher-encryption
cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
cipher.encryptor()
cipher = Cipher(algorithms.AES(key), modes.ECB())
cipher.decryptor()
cipher = Other(algorithms.AES(key), modes.ECB())
cipher.encryptor()

old = Blowfish.new(key, Blowfish.MODE_CBC, iv)
old.decrypt(data)
setup_only = Alternate.new(key, Alternate.MODE_CBC, iv)
from cryptography.hazmat.primitives.ciphers.algorithms import Blowfish as Previous
Cipher(Previous(key), modes.CBC(iv)).encryptor()  # legacy-cipher-encryption
legacy = DES3.new(key, DES3.MODE_CBC, iv)
legacy.encrypt(b"sample-content-L2V")  # legacy-cipher-encryption
block_mode = AES.MODE_ECB
AES.new(key, mode=block_mode).encrypt(data)  # ecb-encryption
AES.new(key, mode=0x1).encrypt(data)  # ecb-encryption
AES.new(key, mode=AES.MODE_ECB).decrypt(data)
AES.new(key, mode=AES.MODE_GCM).encrypt(data)
AES.new(key, mode=AES.MODE_ECB).encrypt_and_digest(data)

def load_cipher(factory, key):
    selected = modes.ECB()
    base = Cipher(algorithms.AES(key), mode=selected)
    alias = base
    alias.encryptor()  # ecb-encryption
    factory(key).encryptor()

def ambiguous(choice, key, iv):
    box = Alternate.new(key, Alternate.MODE_CBC, iv)
    if choice:
        box = custom_box()
    box.encrypt(data)
"##;
    let hits: Vec<_> = scan(
        &[
            ("app.py", source),
            ("shadow/app.py", source),
            ("shadow/cryptography/__init__.py", ""),
            ("shadow/Crypto/__init__.py", ""),
            ("shadow/Cryptodome.py", ""),
        ],
        &["app.py", "shadow/app.py"],
    )
    .into_iter()
    .filter(|f| {
        matches!(
            f.source.rule_id.as_deref(),
            Some("python-legacy-cipher-encryption" | "python-ecb-encryption")
        )
    })
    .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|hit| {
            assert_eq!(hit.location.path, "app.py");
            let source_line = hit.location.range.start_line;
            assert!(hit
                .related_locations
                .iter()
                .flatten()
                .any(|loc| loc.range.start_line <= source_line));
            (
                source_line,
                hit.source.rule_id.as_deref().unwrap().to_owned(),
            )
        })
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let (_, id) = line.split_once("  # ")?;
            Some((i as u32 + 1, format!("python-{id}")))
        })
        .collect();
    assert_eq!(actual, expected, "{hits:#?}");
    let report = serde_json::to_string(&hits).unwrap();
    assert!(!report.contains("example-key-A4R"));
    assert!(!report.contains("sample-content-L2V"));
}

#[test]
fn python_weak_hash_resolves_packages_and_respects_the_hashlib_opt_out() {
    let source = r##"
from hashlib import md5 as selected
import hashlib as hashes
from cryptography.hazmat.primitives import hashes as crypto_hashes
from Crypto.Hash import SHA, MD2
from Cryptodome.Hash import MD4
from unrelated import MD5

selected(b"payload-6ZC")  # weak
hashes.sha1(data)  # weak
sha_name = "ShA1"
hashes.new(name=sha_name, data=data)  # weak
as_hash = hashes.new
as_hash("MD4")  # weak
hashes.sha256(data)
checksum_only = False
hashes.sha1(data, usedforsecurity=checksum_only)
selected(data, usedforsecurity=False)
hashes.new("MD5", data, usedforsecurity=False)
hashes.new("SHA256", data, usedforsecurity=True)
hashes.new("not-md5", data)
hashes.new(alg_name, data)
hashes.new("MD5", data, **settings)
crypto_hashes.MD5()  # weak
crypto_hashes.SHA1()  # weak
crypto_hashes.SHA3_256()
SHA.new()  # weak
MD2.new()  # weak
MD4.new()  # weak
MD5.new()

def shadow(hashes):
    hashes.new("MD5")
"##;
    let hits: Vec<_> = scan(
        &[
            ("hashes.py", source),
            ("local/hash_main.py", source),
            ("local/hashlib.py", ""),
            ("local/cryptography.py", ""),
            ("local/Crypto.py", ""),
            ("local/Cryptodome.py", ""),
        ],
        &["hashes.py", "local/hash_main.py"],
    )
    .into_iter()
    .filter(|f| f.source.rule_id.as_deref() == Some("python-weak-hash"))
    .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|hit| {
            assert_eq!(hit.location.path, "hashes.py");
            hit.location.range.start_line
        })
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("  # weak"))
        .map(|(i, _)| i as u32 + 1)
        .collect();
    assert_eq!(actual, expected, "{hits:#?}");
    assert!(!serde_json::to_string(&hits)
        .unwrap()
        .contains("payload-6ZC"));
}

#[test]
fn python_key_generation_proves_the_sdk_and_the_key_argument() {
    let source = r##"
import os
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from Crypto.PublicKey import RSA as legacy_rsa
from Cryptodome.PublicKey import DSA as other_dsa, RSA as other_rsa

from unrelated import rsa as local_rsa
package = rsa
generate = package.generate_private_key
small = 0x4_00
generate(65537, small)  # cryptography-small-rsa-key
rsa.generate_private_key(public_exponent=65537, key_size=1_024)  # cryptography-small-rsa-key
rsa.generate_private_key(65537, 2048)
rsa.generate_private_key(65537, int(os.getenv("RSA_SIZE")))
local_rsa.generate_private_key(65537, 1024)
rsa.generate_private_key(65537, **options)

dsa.generate_private_key(1_024)  # small-dsa-key
dsa.generate_parameters(key_size=1024)  # small-dsa-key
other_dsa.generate(bits=1024)  # small-dsa-key
dsa.generate_private_key(2048)
other_dsa.generate(2048)

curve = ec.SECT163R2()
ec.generate_private_key(curve=curve)  # cryptography-small-ec-key
ec.generate_private_key(ec.SECP192R1())  # cryptography-small-ec-key
ec.generate_private_key(ec.SECP192R1)
ec.generate_private_key(ec.SECP256R1())

legacy_rsa.generate(2048)  # pycryptodome-small-rsa-key
other_rsa.generate(bits=2048)  # pycryptodome-small-rsa-key
legacy_rsa.generate(3072)
other_rsa.generate(bits=3072)
"##;
    let actual: Vec<_> = scan(
        &[
            ("keys.py", source),
            ("local/keys.py", source),
            ("local/cryptography/__init__.py", ""),
            ("local/Crypto/__init__.py", ""),
            ("local/Cryptodome.py", ""),
        ],
        &["keys.py", "local/keys.py"],
    )
    .into_iter()
    .filter_map(|finding| {
        let id = finding.source.rule_id?;
        id.contains("small-").then(|| {
            assert_eq!(finding.location.path, "keys.py");
            (finding.location.range.start_line, id)
        })
    })
    .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let (_, id) = line.split_once("  # ")?;
            Some((i as u32 + 1, format!("python-{id}")))
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn python_pyjwt_checks_effective_options_and_redacts_claims_and_keys() {
    let source = r##"
import jwt as pyjwt
from jwt.api_jwt import decode_complete
from alternate import jwt as other

adapter = pyjwt
sign = adapter.encode
provided = "example-key-A9Z"

def run(key, token, extra, disabled):
    adapter.decode(token, key, ["HS256"], {"verify_signature": False})  # signature-verification-disabled
    flag = False
    options = {"verify_signature": flag}
    decode_complete(token, key, algorithms=["HS256"], options=options)  # signature-verification-disabled
    flag = True
    options = {"verify_signature": flag}
    adapter.decode(token, key, options=options)
    adapter.decode(token, key, options={"verify_signature": False, "verify_signature": True})
    adapter.decode(token, key, options={"verify_signature": False, **extra})
    adapter.decode(token, key, options={**extra, "verify_signature": False})  # signature-verification-disabled
    adapter.decode(token, key, options={"verify_signature": disabled})
    opts = {"verify_signature": False}
    opaque(opts)
    adapter.decode(token, key, options=opts)
    late = {"verify_signature": False}
    adapter.decode(token, key, options=late, audience=mutate(late))
    original = {"verify_signature": False}
    alias = original
    mutate(original)
    adapter.decode(token, key, options=alias)
    adapter.decode(token, None, algorithms=["none"])
    adapter.decode(token, key, verify=False)

    sign({"sub": "user"}, None, algorithm="none")  # unsigned-token
    sign({"sub": "user"}, None, algorithm=None)  # unsigned-token
    sign({"sub": "user"}, None, algorithm="HS256", headers={"alg": "none"})  # unsigned-token
    sign({"sub": "user"}, key, algorithm="none", headers={"alg": "HS256"})
    sign({"sub": "user"}, key, algorithm="none", headers=extra)
    sign({"sub": "user"}, provided)  # hardcoded-signing-key
    sign(payload={"sub": "user"}, key=b"fixture-key-B7Q" b"-suffix", algorithm="HS256")  # hardcoded-signing-key
    sign({"sub": "user"}, f"{key}")
    sign({"sub": "user"}, key="")
    sign({"password": "fixture-password-K5X"}, key)  # password-in-payload
    claims = {"password": token}
    sign(claims, key)  # password-in-payload
    sign({"password": None}, key)
    sign({"password": "removed", "password": ""}, key)
    sign({"password": token, **extra}, key)
    other.decode(token, key, options={"verify_signature": False})

def shadow(pyjwt, token, key):
    pyjwt.decode(token, key, options={"verify_signature": False})

def captured(token, key):
    def adjust():
        settings["verify_signature"] = True
    settings = {"verify_signature": False}
    adjust()
    adapter.decode(token, key, options=settings)
"##;
    let hits: Vec<_> = scan(
        &[
            ("tokens.py", source),
            ("local/tokens.py", source),
            ("local/jwt/__init__.py", ""),
        ],
        &["tokens.py", "local/tokens.py"],
    )
    .into_iter()
    .filter(|f| {
        f.source
            .rule_id
            .as_deref()
            .is_some_and(|id| id.starts_with("python-pyjwt-"))
    })
    .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|finding| {
            assert_eq!(finding.location.path, "tokens.py");
            (
                finding.location.range.start_line,
                finding.source.rule_id.as_deref().unwrap().to_owned(),
            )
        })
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let (_, id) = line.split_once("  # ")?;
            Some((i as u32 + 1, format!("python-pyjwt-{id}")))
        })
        .collect();
    assert_eq!(actual, expected, "{hits:#?}");
    let report = serde_json::to_string(&hits).unwrap();
    assert!(report.contains("[redacted]"));
    for literal in ["example-key-A9Z", "fixture-key-B7Q", "fixture-password-K5X"] {
        assert!(!report.contains(literal));
    }
}

#[test]
fn django_url_patterns_keep_dispatch_order_and_prove_reverse_lookup_collisions() {
    let source = r#"
from django.urls import include, path as register, re_path
from . import views
from app.views import listing as display_list

route = register
listing = views.listing
root = ""

def local_view(request): pass

urlpatterns = (
    route(root, listing),
    route("", display_list),  # duplicate-url-path
    register("home/", views.home, {"mode": "first"}, "home"),
    register(view=views.home, route="home/", kwargs={"mode": "second"}, name="legacy"),  # url-path-with-different-names
    register("home/", views.alternate, name="override"),  # conflicting-url-path
    register("products/<int:item>/", views.product, name="detail"),
    register("alias/<int:item>/", views.product, name="detail"),
    register("detail/<int:item>/", views.detail, name="detail"),  # duplicate-url-name
    register("fallback/<slug:item>/", views.fallback, name="detail"),
    register("index/<int:year>/", views.index, name="detail"),
    register("with-option/<int:item>/", views.optional, {"id": 3}, name="detail"),
    re_path(r"^batch/\d+/$", local_view),
    re_path(r'^batch/\d+/$', local_view),  # duplicate-url-path
    register("api/", include(("api.urls", "api"), namespace="api")),
    register("v2/", include(("v2.urls", "v2"), namespace="v2")),
    register("declaration/", local_view, **options),
    register("declaration/", local_view, **options),
    build_route("internal/", local_view),
    build_route("internal/", local_view),
)
example = [register("example/", local_view), register("example/", local_view)]
"#;
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, rule) = line.rsplit_once("  # ")?;
            Some((index as u32 + 1, format!("python-django-{rule}")))
        })
        .collect();
    let path = "app/urls.py";
    let local_framework = "fake/django.py";
    let fixtures = [
        (path, source),
        (
            "app/views.py",
            r#"from django.views.decorators.http import require_safe

def listing(request): pass

@require_safe
def home(request): pass

def alternate(request): pass
def product(request): pass
def detail(request): pass
def fallback(request): pass
def index(request): pass
def optional(request): pass
"#,
        ),
        ("fake/urls.py", source),
        (local_framework, "pass"),
        (
            "removed/urls.py",
            r#"from django.urls import path
from . import views
urlpatterns = [path("", views.first), path("", views.second)]
urlpatterns.pop()
"#,
        ),
    ];
    let findings = scan(&fixtures, &[path, "fake/urls.py", "removed/urls.py"]);
    let hits: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            id.starts_with("python-django-").then_some((finding, id))
        })
        .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|(finding, id)| {
            assert_eq!(finding.location.path, path);
            let related = finding.related_locations.as_deref().unwrap();
            assert_eq!(related.len(), 1);
            assert_eq!(related[0].path, path);
            assert!(related[0].range.start_line < finding.location.range.start_line);
            (finding.location.range.start_line, (*id).to_owned())
        })
        .collect();
    assert_eq!(actual, expected, "{hits:#?}");
    assert!(hits[2].0.related_locations.as_ref().unwrap()[0]
        .snippet
        .contains("mode"));
}

#[test]
fn python_jinja_autoescape_checks_proven_settings_and_constructor_identity() {
    let source = r##"
import jinja2 as jinja
from jinja2 import Environment as Env, Template, select_autoescape
from jinja2.sandbox import SandboxedEnvironment
from other import Environment

def setup(opts, args, policy):
    disabled = False
    alias = disabled
    Env()  # report
    jinja.Environment(autoescape=(alias))  # report
    Env(autoescape=None)  # report
    Env(autoescape="" "")  # report
    SandboxedEnvironment(loader=loader)  # report
    Template(source=markup)  # report
    Env("{%", "%}", "{{", "}}", "{#", "#}", None, None, False, False, "\n", False, (), True, jinja.Undefined, None, False)  # report
    Template(markup, "{%", "%}", "{{", "}}", "{#", "#}", None, None, False, False, "\n", False, (), True, jinja.Undefined, None, True)
    Env("{%", "%}", "{{", "}}", "{#", "#}", None, None, False, False, "\n", False, (), True, jinja.Undefined, None, True)
    Env(autoescape=True)
    Env(autoescape=select_autoescape(["html"]))
    Env(autoescape=policy)
    Env(**opts)
    Env(*args)
    Env(*args, autoescape=False)
    Env(**opts, autoescape=False)
    Template()
    Environment()

def a_local_constructor(Env):
    Env(autoescape=False)

def before_reassignment():
    setting = False
    setting = True
    Env(autoescape=setting)
"##;
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let rule_id = Some("python-jinja-autoescape-disabled");
    let findings = scan(&[("service/config.py", source)], &["service/config.py"]);
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == rule_id)
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");

    let local = scan(
        &[
            ("service/config.py", source),
            ("jinja2/__init__.py", "class Environment: pass"),
        ],
        &["service/config.py"],
    );
    assert!(local
        .iter()
        .all(|finding| finding.source.rule_id.as_deref() != rule_id));
}

#[test]
fn python_file_write_resolves_modes_and_local_aliases() {
    let source = r#"import io as streams
from pathlib import Path as FilePath

def readonly(path):
    with open(file=path) as first:
        alias = first
        alias.write("data")  # report
    with streams.open(path, mode="br") as binary:
        binary.writelines([b"data"])  # report
    handle = open(path, "r" "t")
    handle.truncate()  # report
    destination = FilePath(path)
    with destination.open() as stream:
        stream.write("data")  # report
    FilePath(path).open("r").write("data")  # report

def writable(path, mode, args, kwargs):
    with open(path, mode="r+") as stream:
        stream.write("data")
    with open(path, mode=mode) as output:
        output.write("data")
    with open(path, *args) as variadic:
        variadic.write("data")
    with open(path, **kwargs) as named:
        named.write("data")
    with FilePath(path).open("w") as target:
        target.write("data")
    file = open(path, "r")
    file = open(path, "w")
    file.write("data")

def local_open(open, path):
    with open(path) as custom:
        custom.write("data")
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-write-to-read-only-file")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn python_replacement_checks_open_close_and_escape_in_statement_order() {
    let source = r#"from pathlib import Path

def replace(first, second):
    stream = open(first)
    consume(stream.read())
    stream = open(second)  # report
    stream.close()

def close_before(first, second):
    stream = open(first)
    stream.close()
    stream = open(second)

def conditional_close(first, second, ready):
    stream = open(first)
    if ready:
        stream.close()
    stream = open(second)

def escaped(first, second):
    stream = open(first)
    preserve(stream)
    stream = open(second)

def save_alias(first, second):
    stream = open(first)
    backup = stream
    stream = open(second)
    return backup, stream

def managed(first, second):
    with open(first) as stream:
        read(stream)
    stream = open(second)

def redirected(first, second):
    global stream
    stream = open(first)
    stream = open(second)

def path_opener(first, second):
    stream = Path(first).open()
    stream = Path(second).open()  # report
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let findings: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-replaces-open-file-handle")
        })
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(
        findings[0].related_locations.as_ref().unwrap()[0]
            .range
            .start_line,
        4
    );
}

#[test]
fn python_local_file_handles_require_close_or_ownership_transfer() {
    let source = r#"from builtins import vars as caller_vars
import io as streams
from pathlib import Path

def missing(path):
    stream = open(path)  # report
    stream.read()

def early_return(path):
    stream = streams.open(path)  # report
    return stream.read()

def failure(path):
    stream = Path(path).open()  # report
    raise RuntimeError("failed")

def closed(path):
    stream = open(path)
    try:
        return stream.read()
    finally:
        stream.close()

def managed(path):
    stream = open(path)
    with stream:
        stream.read()

def transfer(path):
    stream = open(path)
    return stream

def conditional(path, read):
    stream = open(path)
    if read:
        stream.close()

def alias(path, register):
    stream = open(path)
    alias = stream
    register(alias)

def local_capture(path, register):
    def close():
        stream.close()
    stream = open(path)
    register(close)

def inspect_locals(path, register):
    stream = open(path)
    register(locals())

def aliased_namespace(path, register):
    stream = open(path)
    register(caller_vars())

def shadowed_namespace(path, locals):
    stream = open(path)  # report
    locals()

def shadowed(path, open):
    stream = open(path)

def nested_assignment(path, condition):
    if condition:
        stream = open(path)
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-leaves-local-file-open")
        })
        .collect();
    assert_eq!(
        actual
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(
        actual[1].related_locations.as_ref().unwrap()[0]
            .range
            .start_line,
        expected[1] + 1
    );
}

#[test]
fn python_named_tempfile_reads_require_an_adjacent_unflushed_write() {
    let source = r#"from pathlib import Path
from tempfile import NamedTemporaryFile as named

def via_path(value):
    with named(delete=False) as stream:
        stream.write(value)
        return Path(stream.name).read_bytes()  # report

def via_open():
    stream = named(delete=False)
    stream.flush()
    stream.write(b"value")
    result = open(file=stream.name, mode="rb").read()  # report
    return result

def flushed():
    with named(delete=False) as stream:
        stream.write(b"value")
        stream.flush()
        return Path(stream.name).read_bytes()

def unbuffered():
    with named(buffering=0, delete=False) as stream:
        stream.write(b"value")
        return Path(stream.name).read_bytes()

def same_handle():
    with named(delete=False) as stream:
        stream.write(b"value")
        return stream.read()

def different_file():
    with named(delete=False) as first, named(delete=False) as second:
        first.write(b"value")
        return Path(second.name).read_bytes()

def path_only():
    with named(delete=False) as stream:
        stream.write(b"value")
        return stream.name

def dynamic_reader(target):
    with named(delete=False) as stream:
        stream.write(b"value")
        return open(stream.name, "rb", opener=target).read()

def conditional_flush(apply):
    with named(delete=False) as stream:
        stream.write(b"value")
        if apply:
            stream.flush()
        return Path(stream.name).read_bytes()
"#;
    let findings = scan(&[("sample.py", source)], &["sample.py"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-reads-unflushed-named-tempfile")
        })
        .collect();
    assert_eq!(
        actual
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect::<Vec<_>>(),
        expected,
        "{findings:#?}"
    );
    for (finding, line) in actual.iter().zip(expected) {
        assert_eq!(
            finding.related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            line - 1
        );
    }
}

#[test]
fn go_stored_callbacks_use_range_binding_and_enclosing_module_version() {
    let source = r#"package callbacks

func legacy(input []string, use func(*string)) []func() {
    var out []func()
    for _, value := range input {
        out = append(out, func() { use(&value) }) // legacy
    }
    return out
}

func assigned(input []string) []func() *string {
    var out []func() *string
    var value string
    for _, value = range input {
        out = append(out, func() *string { return &value }) // assigned
    }
    return out
}

func copied(input []string, use func(*string)) []func() {
    var out []func()
    for _, value := range input {
        out = append(out, func() { value := value; use(&value) })
    }
    return out
}

func shadowed(input []string, use func(*string), append func([]func(), func()) []func()) []func() {
    var out []func()
    for _, value := range input {
        out = append(out, func() { use(&value) })
    }
    return out
}

func invoked(input []string, use func(*string)) {
    for _, value := range input {
        func() { use(&value) }()
    }
}
"#;
    let legacy = "module example.org/callbacks\n\ngo 1.21\n";
    let modern = "module example.org/callbacks/sub\n\ngo 1.22\n";
    let os_constraint = format!("//go:build linux\n\n{source}");
    let release_constraint = format!("//go:build go1.22\n\n{source}");
    let findings = scan(
        &[
            ("go.mod", legacy),
            ("old/callbacks.go", source),
            (
                "old/peer.go",
                "package callbacks\nimport append \"fmt\"\nvar _ = append.Println\n",
            ),
            ("tagged/callbacks.go", &os_constraint),
            ("release/callbacks.go", &release_constraint),
            ("modern/go.mod", modern),
            ("modern/callbacks.go", source),
        ],
        &[
            "old/callbacks.go",
            "tagged/callbacks.go",
            "release/callbacks.go",
            "modern/callbacks.go",
        ],
    );
    let mut actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref()
                == Some("go-stored-loop-closure-captures-reused-variable")
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
                finding.related_locations.as_ref().unwrap()[0]
                    .range
                    .start_line,
            )
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            ("modern/callbacks.go", 15, 14),
            ("old/callbacks.go", 6, 5),
            ("old/callbacks.go", 15, 14),
            ("release/callbacks.go", 17, 16),
            ("tagged/callbacks.go", 8, 7),
            ("tagged/callbacks.go", 17, 16)
        ]
    );
}

#[test]
fn javascript_undefined_only_reports_direct_writes_and_initializers() {
    let javascript = r#"const values = { undefined: 1 };
values.undefined = 2;
var undefined = "written";
undefined = "reassigned";
const result = undefined;
function read() { var undefined; return undefined; }
function dispose() {
    using undefined = resource;
}
"#;
    let typescript = r#"export function update() {
    let undefined: string = "shadow";
    undefined = "local";
    return undefined;
}
export function dispose() {
    using undefined = resource;
}
"#;
    let findings = scan(
        &[("values.js", javascript), ("update.ts", typescript)],
        &["values.js", "update.ts"],
    );
    let mut actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("javascript-writes-undefined-binding")
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
                finding.location.snippet.as_str(),
            )
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            ("update.ts", 2, "undefined"),
            ("update.ts", 3, "undefined"),
            ("update.ts", 7, "undefined"),
            ("values.js", 3, "undefined"),
            ("values.js", 4, "undefined"),
            ("values.js", 8, "undefined"),
        ]
    );
}

#[test]
fn javascript_debugger_and_identical_ternaries_use_executable_syntax() {
    let javascript = r#"// debugger;
const details = { debugger: "debugger;" };
function dispatch(value) {
    debugger;
    return tick() ? value : value;
}
const distinct = tick() ? 1 : 2;
const comment = tick() ? value /* a */ : value /* b */;
"#;
    let tsx = r#"export function View(active: boolean) {
    return active ? <span>Same</span> : <span>Same</span>;
}
export const other = (active: boolean) => active ? <span>First</span> : <span>Second</span>;
"#;
    let findings = scan(
        &[("app.js", javascript), ("View.tsx", tsx)],
        &["app.js", "View.tsx"],
    );
    let mut actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(
                id,
                "javascript-debugger-statement" | "javascript-identical-ternary-branches"
            )
            .then_some((
                finding.location.path.as_str(),
                finding.location.range.start_line,
                id,
            ))
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            ("View.tsx", 2, "javascript-identical-ternary-branches"),
            ("app.js", 4, "javascript-debugger-statement"),
            ("app.js", 5, "javascript-identical-ternary-branches"),
            ("app.js", 8, "javascript-identical-ternary-branches"),
        ]
    );
    let duplicate = findings
        .iter()
        .find(|finding| {
            finding.location.path == "app.js"
                && finding.location.range.start_line == 5
                && finding.source.rule_id.as_deref()
                    == Some("javascript-identical-ternary-branches")
        })
        .unwrap();
    assert_eq!(duplicate.related_locations.as_ref().unwrap().len(), 2);
    assert!(duplicate.suggested_patch.is_none());
}

#[test]
fn javascript_overwritten_values_require_two_safe_writes_to_one_local() {
    let source = r#"let outside = 1;
outside = 2;

function initialized() {
    let local = "old"; // report
    local = "new";
    return local;
}

function separated() {
    var local;
    local = 1; // report
    local = 2;
    return local;
}

function readsIt() {
    let local = 1;
    local = local + 1;
    return local;
}

function calls() {
    let local = value();
    local = 2;
    return local;
}

function target(other) {
    let local = 1;
    other.local = 2;
    outside = 3;
    outside = 4;
}

function control(enabled) {
    let local = 1;
    if (enabled) local = 2;
    return local;
}

function immutable() {
    const local = 1;
    local = 2;
}
"#;
    let findings = scan(&[("writes.js", source)], &["writes.js"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("// report").then_some(index as u32 + 1))
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("javascript-overwritten-local-assignment")
        })
        .collect();
    assert_eq!(
        actual
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect::<Vec<_>>(),
        expected,
    );
    for (finding, initial) in actual.iter().zip(expected) {
        assert_eq!(
            finding.related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            initial + 1
        );
    }
}

#[test]
fn javascript_zlib_jobs_require_a_proven_large_callback_loop() {
    let source = r#"const zlib = require("node:zlib");
const payload = Buffer.from("example");

for (let i = 0; i < 30000; ++i) {
    zlib.deflate(payload, () => {}); // report
}

for (let i = 1; i <= 30000; i++) {
    zlib.gzip(payload, () => {}); // report
}

for (let i = 0; i < 30000; i += 1) {
    zlib.deflate(payload, () => {}); // report
}

for (let i = 0; i < 30000; i += 2) {
    zlib.deflate(payload, () => {});
}

for (let i = 0; i < 29999; ++i) {
    zlib.deflate(payload, () => {});
}

[1, 2, 3].forEach(() => zlib.deflate(payload, () => {}));

for (let i = 0; i < 30000; ++i) {
    zlib.deflateSync(payload);
}

for (let i = 0; i < 30000; ++i) {
    if (i > 2) break;
    zlib.deflate(payload, () => {});
}

function shadowed(zlib) {
    for (let i = 0; i < 30000; ++i) {
        zlib.deflate(payload, () => {});
    }
}
"#;
    let findings = scan(&[("compress.js", source)], &["compress.js"]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("// report").then_some(index as u32 + 1))
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("javascript-zlib-large-callback-loop")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
    let imported = r#"import * as compression from "node:zlib";
for (let i = 0; i < 30000; i += 1) {
    compression.deflate("example", () => {});
}
"#;
    let imported_findings = scan(&[("compression.js", imported)], &["compression.js"]);
    assert_eq!(
        imported_findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some("javascript-zlib-large-callback-loop")
            })
            .map(|finding| finding.location.range.start_line)
            .collect::<Vec<_>>(),
        [3]
    );
}

#[test]
fn python_socket_close_stays_required_if_shutdown_raises() {
    let source = r#"import socket as net
from socket import SHUT_WR

def skipped(address):
    sock = net.socket()
    sock.connect(address)
    try:
        sock.shutdown(net.SHUT_RDWR)  # report
        sock.close()
    except OSError:
        pass

def separate_constant():
    sock = net.socket()
    try:
        sock.shutdown(SHUT_WR)  # report
        sock.close()
    except OSError:
        pass

def later_close():
    sock = net.socket()
    try:
        sock.shutdown(net.SHUT_RDWR)
        sock.close()
    except OSError:
        pass
    sock.close()

def previously_closed():
    sock = net.socket()
    sock.close()
    try:
        sock.shutdown(net.SHUT_RDWR)
        sock.close()
    except OSError:
        pass

def earlier_closure():
    def cleanup():
        sock.close()
    sock = net.socket()
    cleanup()
    try:
        sock.shutdown(net.SHUT_RDWR)
        sock.close()
    except OSError:
        pass

def earlier_generator():
    cleanup = (sock.close() for _ in (0,))
    sock = net.socket()
    next(cleanup)
    try:
        sock.shutdown(net.SHUT_RDWR)
        sock.close()
    except OSError:
        pass

def protected():
    sock = net.socket()
    try:
        sock.shutdown(net.SHUT_RDWR)
    finally:
        sock.close()

def closed_in_handler():
    sock = net.socket()
    try:
        sock.shutdown(net.SHUT_RDWR)
        sock.close()
    except OSError:
        sock.close()

def custom(net):
    sock = net.socket()
    try:
        sock.shutdown(2)
        sock.close()
    except OSError:
        pass

def shadowed_error(OSError):
    sock = net.socket()
    try:
        sock.shutdown(net.SHUT_RDWR)
        sock.close()
    except OSError:
        pass
"#;
    let aliased = r#"import socket as net
alias = net
alias.socket = factory

def custom_factory():
    sock = net.socket()
    try:
        sock.shutdown(net.SHUT_RDWR)
        sock.close()
    except OSError:
        pass
"#;
    let findings = scan(
        &[("connections.py", source), ("aliased.py", aliased)],
        &["connections.py", "aliased.py"],
    );
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("# report").then_some(index as u32 + 1))
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref()
                == Some("python-socket-close-skipped-after-shutdown-error")
        })
        .collect();
    assert_eq!(
        actual
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect::<Vec<_>>(),
        expected,
        "{findings:#?}"
    );
    for (finding, shutdown) in actual.iter().zip(expected) {
        assert_eq!(
            finding.related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            shutdown + 1
        );
    }
}

#[test]
fn python_mutable_defaults_follow_aliases_and_reaching_bindings() {
    let source = r#"from builtins import set as make_set

def append(value, items: list = []):
    alias = items
    items = items.copy()
    alias.append(value)  # report
    items.append(value)

def update(key, mapping={}):
    mapping[key] = 1  # report
    mapping.setdefault(key, 2)  # report
    mapping |= {key: 3}  # report
    del mapping[key]  # report

def add(value, *, collection=make_set()):
    collection.add(value)  # report
    collection ^= {value}  # report

def joined(flag, values=[]):
    if flag:
        same = values
    else:
        same = values
    same += [1]  # report

def after_early_return(flag, values=[]):
    if flag:
        values = []
        return values
    values[0:0] = [1]  # report

def fresh(flag, values=[]):
    if flag:
        values = values.copy()
    else:
        values = []
    values.append(1)

def copies(items=[], mapping={}):
    items = items.copy()
    mapping = dict(mapping)
    items.append(1)
    mapping.update(a=1)

def other_binding(items=[]):
    for items in collection():
        items.append(1)
    try:
        check()
    except ValueError as items:
        items.append(1)
    items.append(1)

def direct_nested(values=[]):
    def later():
        values.append(1)
    return later

def unreachable(items=[]):
    False and items.append(1)
    [] if True else items.append(1)
    if not True:
        items.append(1)

def shadow(list):
    def default_unknown(values=list()):
        values.append(1)
    return default_unknown

def passes(value, active=True):
    if active:
        value.append(1)

def replace_in_closure(values=[]):
    def replace():
        nonlocal values
        values = []
    replace()
    values.append(1)

def replace_alias_in_closure(values=[]):
    alias = values
    def replace():
        nonlocal alias
        alias = []
    replace()
    alias.append(1)
"#;
    let findings: Vec<_> = scan(&[("defaults.py", source)], &["defaults.py"])
        .into_iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-mutates-mutable-default")
        })
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(
        findings[0].related_locations.as_ref().unwrap()[0]
            .range
            .start_line,
        3
    );
}

#[test]
fn java_conditions_distinguish_assignment_fixed_result_and_dynamic_checks() {
    let source = r#"class Conditions {
    boolean field;
    boolean check() { return field; }
    void run(boolean input) {
        boolean active;
        if ((active = true)) {} // assigned
        if (active) {} // true
        active = false;
        if (!active) {} // true
        if ((!true || input) && false) {} // false
        if (true | check()) {} // true
        if (input ? false : false) {} // false
        if (input ? false : true) {}
        if (input && (active = true)) {}
        if (active) {}
        active = true;
        if (input || active) {} // true
        while (input) { active = check(); }
        if (active) {}
        boolean first = false, second = !first;
        if (second) {} // true
        if (first = false) { first = input; } else { first = input; } // assigned
        if (first) {}
        if (field = false) {} // assigned
        if (field) {}
        while (field = true) { break; } // assigned
        while (true) { break; }
        do {} while (field = false); // assigned
        for (; field = true;) { break; } // assigned
        for (; input;) if (false) {} // false
        if (input) {} else if (true) {} // true
        if ((active = check()) == input) {}
    }
}"#;
    let findings = scan(&[("Conditions.java", source)], &["Conditions.java"]);
    let mut expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, marker) = line.split_once("// ")?;
            Some((index as u32 + 1, marker.to_owned()))
        })
        .collect();
    let mut actual: Vec<_> = findings
        .iter()
        .map(|finding| {
            let marker = match finding.source.rule_id.as_deref().unwrap() {
                "java-boolean-assignment-in-condition" => "assigned",
                "java-if-condition-always-same" if finding.message.contains("always true") => {
                    "true"
                }
                "java-if-condition-always-same" if finding.message.contains("always false") => {
                    "false"
                }
                unexpected => panic!("unexpected {unexpected}: {finding:?}"),
            };
            (finding.location.range.start_line, marker.to_owned())
        })
        .collect();
    expected.sort();
    actual.sort();
    assert_eq!(actual, expected);
}

#[test]
fn go_session_cookie_requires_proven_flags_at_emission() {
    let positive = include_str!("fixtures/rules/go-insecure-cookie/positive.go");
    let negative = include_str!("fixtures/rules/go-insecure-cookie/negative.go");
    let filenames = ["positive.go", "negative.go"];
    let findings = scan(
        &[(filenames[0], positive), (filenames[1], negative)],
        &filenames,
    );
    let cookie_findings: Vec<_> = findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("go-insecure-cookie"))
        .collect();
    let actual: Vec<_> = cookie_findings
        .iter()
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
                finding.meta.as_ref().unwrap()["cwe"].clone(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            ("positive.go", 6, serde_json::json!(["CWE-614", "CWE-1004"])),
            ("positive.go", 9, serde_json::json!(["CWE-614"])),
            ("positive.go", 11, serde_json::json!(["CWE-1004"])),
        ]
    );
}

#[test]
fn go_gorilla_session_flags_use_effective_options() {
    let handlers = include_str!("fixtures/rules/go-gorilla-session-cookie-flags/handlers.go");
    let stores = include_str!("fixtures/rules/go-gorilla-session-cookie-flags/stores.go");
    let findings = scan(
        &[("handlers.go", handlers), ("stores.go", stores)],
        &["handlers.go"],
    );
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("go-gorilla-session-cookie-flags")
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
                finding.meta.as_ref().unwrap()["cwe"].clone(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            (
                "handlers.go",
                10,
                serde_json::json!(["CWE-614", "CWE-1004", "CWE-1275"])
            ),
            ("handlers.go", 12, serde_json::json!(["CWE-1004"])),
            ("handlers.go", 25, serde_json::json!(["CWE-614"])),
            ("handlers.go", 36, serde_json::json!(["CWE-1004"])),
            (
                "handlers.go",
                51,
                serde_json::json!(["CWE-614", "CWE-1275"])
            ),
        ]
    );
}

#[test]
fn go_tls_hardening_checks_standard_library_configurations() {
    let source = r#"package tlsfixture
import wire "crypto/tls"
var config = &wire.Config{
    MinVersion: wire.VersionSSL30,
    CipherSuites: []uint16{
        wire.TLS_RSA_WITH_AES_128_GCM_SHA256,
        wire.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        0xc_012,
    },
}
func obsolete(bound *wire.Config) {
    bound.MaxVersion = (wire.VersionTLS11)
    var local wire.Config
    local.MinVersion = 0x0301
    local.CipherSuites = []uint16{0: wire.TLS_RSA_WITH_RC4_128_SHA}
}
func modern() {
    cfg := &wire.Config{MinVersion: wire.VersionTLS12, MaxVersion: wire.VersionTLS13}
    cfg.CipherSuites = []uint16{wire.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
    _ = &wire.Config{}
    _ = &wire.Config{MinVersion: 0}
    _ = wire.CipherSuite{ID: wire.TLS_RSA_WITH_RC4_128_SHA}
    _ = struct{ MinVersion uint16 }{MinVersion: wire.VersionTLS11}
}
func unrelated() {
    local := struct { MinVersion uint16; CipherSuites []uint16 }{}
    local.MinVersion = wire.VersionSSL30
    local.CipherSuites = []uint16{wire.TLS_RSA_WITH_RC4_128_SHA}
}
func shadowed() {
    wire := struct{ VersionTLS10 uint16 }{VersionTLS10: 0x0304}
    _ = wire.VersionTLS10
}
"#;
    let lookalike = "package tlsfixture\nimport tls \"example.com/tls\"\nvar config2 = &tls.Config{MinVersion: tls.VersionTLS11}\n";
    let findings = scan(
        &[("tls.go", source), ("lookalike.go", lookalike)],
        &["tls.go", "lookalike.go"],
    );
    let mut actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(
                id,
                "go-tls-obsolete-version"
                    | "go-tls-insecure-cipher-suite"
                    | "go-tls-minimum-version-policy"
            )
            .then_some((
                finding.location.path.as_str(),
                finding.location.range.start_line,
                id,
            ))
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            ("tls.go", 4, "go-tls-obsolete-version"),
            ("tls.go", 5, "go-tls-insecure-cipher-suite"),
            ("tls.go", 12, "go-tls-obsolete-version"),
            ("tls.go", 14, "go-tls-obsolete-version"),
            ("tls.go", 15, "go-tls-insecure-cipher-suite"),
        ]
    );
    let first_cipher = findings
        .iter()
        .find(|finding| finding.location.range.start_line == 5)
        .unwrap();
    assert!(first_cipher
        .message
        .contains("TLS_RSA_WITH_AES_128_GCM_SHA256"));
    assert!(first_cipher
        .message
        .contains("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"));
    assert!(!first_cipher
        .message
        .contains("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
}

#[test]
fn go_tls_floor_policy_accepts_the_configured_explicit_minimum() {
    use autoreview_core::run_go_tls_minimum_policy;
    use autoreview_schema::artifact_config::GoTlsMinimumVersion;

    let repo = TempDir::new().unwrap();
    let source = r#"package tlsfixture
import wire "crypto/tls"
var a = &wire.Config{}
var b = &wire.Config{MinVersion: 0}
var c = &wire.Config{MinVersion: wire.VersionTLS12}
var d = &wire.Config{MinVersion: wire.VersionTLS13}
var e = &wire.Config{MinVersion: wire.VersionTLS11}
var f = &wire.Config{MinVersion: chooseVersion()}
func chooseVersion() uint16 { return wire.VersionTLS13 }
"#;
    fs::write(repo.path().join("source.go"), source).unwrap();
    let paths = ["source.go".to_owned()];
    let lines = |minimum| {
        run_go_tls_minimum_policy(repo.path(), &paths, minimum)
            .into_iter()
            .map(|finding| finding.location.range.start_line)
            .collect::<Vec<_>>()
    };
    assert_eq!(lines(GoTlsMinimumVersion::V12), [3, 4]);
    assert_eq!(lines(GoTlsMinimumVersion::V13), [3, 4, 5]);
}

#[test]
fn go_crypto_rules_resolve_standard_library_calls() {
    let source = r#"package cryptofixture
import (
    "crypto/aes"
    "crypto/rand"
    keys "crypto/rsa"
    block "crypto/des"
    stream "crypto/rc4"
    old "crypto/md5"
    "crypto/sha1"
    "crypto/sha256"
)
const small = 0x4_00
var _ = old.New()
func review(data []byte, unknown int) {
    _, _ = keys.GenerateKey(rand.Reader, small)
    _, _ = keys.GenerateMultiPrimeKey(rand.Reader, 3, (1024))
    _, _ = keys.GenerateKey(rand.Reader, 2048)
    _, _ = keys.GenerateKey(rand.Reader, unknown)
    _, _ = keys.GenerateMultiPrimeKey(rand.Reader, 3, 3072)
    _, _ = block.NewCipher(data)
    _, _ = block.NewTripleDESCipher(data)
    _, _ = stream.NewCipher(data)
    _ = old.Sum(data)
    _ = sha1.Sum(data)
    _ = sha256.Sum256(data)
    _, _ = aes.NewCipher(data)
}
func shadowed(data []byte, stream fakeCipher, old fakeHash) {
    _, _ = stream.NewCipher(data)
    _ = old.New()
}
func shadowedSize(small int) {
    _, _ = keys.GenerateKey(rand.Reader, small)
}
type fakeCipher struct{}
type fakeHash struct{}
func (fakeCipher) NewCipher([]byte) (any, error) { return nil, nil }
func (fakeHash) New() any { return nil }
"#;
    let lookalike = r#"package cryptofixture
import (
    md5 "example.org/checksum"
    rsa "example.org/key"
)
var _ = md5.New()
var _, _ = rsa.GenerateKey(nil, 1024)
"#;
    let original = include_str!("fixtures/rules/go-weak-hash/positive.go");
    let clean = include_str!("fixtures/rules/go-weak-hash/negative.go");
    let findings = scan(
        &[
            ("crypto.go", source),
            ("lookalike.go", lookalike),
            ("positive.go", original),
            ("negative.go", clean),
        ],
        &["crypto.go", "lookalike.go", "positive.go", "negative.go"],
    );
    let mut actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(
                id,
                "go-rsa-undersized-key" | "go-des-cipher" | "go-rc4-cipher" | "go-weak-hash"
            )
            .then_some((
                finding.location.path.as_str(),
                finding.location.range.start_line,
                id,
            ))
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            ("crypto.go", 13, "go-weak-hash"),
            ("crypto.go", 15, "go-rsa-undersized-key"),
            ("crypto.go", 16, "go-rsa-undersized-key"),
            ("crypto.go", 20, "go-des-cipher"),
            ("crypto.go", 21, "go-des-cipher"),
            ("crypto.go", 22, "go-rc4-cipher"),
            ("crypto.go", 23, "go-weak-hash"),
            ("crypto.go", 24, "go-weak-hash"),
            ("positive.go", 6, "go-weak-hash"),
        ]
    );
    let const_finding = findings
        .iter()
        .find(|finding| {
            finding.source.rule_id.as_deref() == Some("go-rsa-undersized-key")
                && finding.location.range.start_line == 15
        })
        .unwrap();
    assert_eq!(
        const_finding.related_locations.as_ref().unwrap()[0]
            .range
            .start_line,
        12
    );
    let hash = findings
        .iter()
        .find(|finding| finding.source.rule_id.as_deref() == Some("go-weak-hash"))
        .unwrap();
    assert_eq!(
        hash.meta.as_ref().unwrap()["cwe"],
        serde_json::json!(["CWE-327"])
    );
    assert_eq!(
        hash.meta.as_ref().unwrap()["owasp"],
        serde_json::json!(["A02:2021"])
    );
}

#[test]
fn testing_library_event_rule_resolves_version_imports_and_setup_identity() {
    let source = r#"import interaction from '@testing-library/user-event';
import { userEvent as events } from '@testing-library/user-event';
import * as testing from '@testing-library/user-event';
test('reports discarded interactions', async () => {
  const user = interaction.setup();
  user.click(button);
  events.type(input, 'text');
  testing.default.setup().hover(button);
  void (user.tab());
  await user.click(button);
  await Promise.all([user.click(button)]);
  const pending = user.click(button);
  await pending;
  const unrelated = fake.setup();
  unrelated.click(button);
  { const user = fake; user.click(button); }
  { const interaction = fake; interaction.click(button); }
  return user.click(button);
});
"#;
    let v14 = r#"{"devDependencies":{"@testing-library/user-event":"^14.6.1"}}"#;
    let v13 = r#"{"devDependencies":{"@testing-library/user-event":"13.5.0"}}"#;
    let ambiguous = r#"{"devDependencies":{"@testing-library/user-event":">=13"}}"#;
    let results = scan(
        &[
            ("package.json", v14),
            ("web/events.test.tsx", source),
            ("older/package.json", v13),
            ("older/events.test.js", source),
            ("unknown/package.json", ambiguous),
            ("unknown/events.test.js", source),
        ],
        &[
            "web/events.test.tsx",
            "older/events.test.js",
            "unknown/events.test.js",
        ],
    );
    let locations: Vec<_> = results
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref()
                == Some("testing-library-user-event-unobserved-promise")
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
            )
        })
        .collect();
    assert_eq!(
        locations,
        [
            ("web/events.test.tsx", 6),
            ("web/events.test.tsx", 7),
            ("web/events.test.tsx", 8),
            ("web/events.test.tsx", 9)
        ]
    );
}

#[test]
fn testing_library_wait_for_rule_finds_direct_repeatable_side_effects() {
    let source = r#"import { waitFor as settle, render as mount, fireEvent as fire } from '@testing-library/react';
import * as dom from '@testing-library/dom';
import userEvent from '@testing-library/user-event';
const user = userEvent.setup();
test('only one click', async () => {
  await settle(async () => {
    if (ready) fire.click(button);
    await user.click(button);
    const view = mount(<App />);
    expect(view.getByText('loaded')).toBeVisible();
    const later = () => fire.focus(button);
    function* generator() { fire.blur(button); }
    { const fire = fixture; fire.click(button); }
  });
  await dom.waitFor(() => dom.fireEvent(button, change));
  await dom.waitFor(function () { userEvent.type(input, 'hello'); });
  await settle(() => (mount(<App />)));
  fire.click(button);
  mount(<App />);
  await user.click(button);
  await settle(() => expect(screen.getByText('done')).toBeVisible());
  await settle(() => fire.toString());
  await custom.waitFor(() => fire.click(button));
  { const settle = custom; await settle(() => fire.click(button)); }
  await settle(() => fake.click(button));
});
"#;
    let filename = "wait-for.test.tsx";
    let findings = scan(&[(filename, source)], &[filename]);
    let locations: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("testing-library-wait-for-side-effects")
        })
        .map(|finding| {
            (
                finding.location.range.start_line,
                finding.related_locations.as_ref().unwrap()[0]
                    .range
                    .start_line,
            )
        })
        .collect();
    assert_eq!(
        locations,
        [(7, 6), (8, 6), (9, 6), (15, 15), (16, 16), (17, 17)]
    );
}

#[test]
fn node_tls_reports_only_direct_literal_assignments_to_the_ambient_process() {
    let js = r#"process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';
process.env.NODE_TLS_REJECT_UNAUTHORIZED = configuredValue;
process.env.NODE_TLS_REJECT_UNAUTHORIZED ||= '0';
const settings = { NODE_TLS_REJECT_UNAUTHORIZED: '0' };
const current = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
function update(process) { process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; }
{ const process = fixture; process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; }
const updateAgain = function process() { process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; };
"#;
    let ts = r#"process["env"]["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";
process.env.OTHER_SETTING = '0';
"#;
    let tsx = "const view = <main />;\nprocess.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';";
    let imported = "import { mock as process } from './mock';\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';";
    let found = scan(
        &[
            ("settings.js", js),
            ("settings.ts", ts),
            ("view.tsx", tsx),
            ("mocked.ts", imported),
        ],
        &["settings.js", "settings.ts", "view.tsx", "mocked.ts"],
    );
    let locations: Vec<_> = found
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref()
                == Some("node-tls-verification-disabled-by-environment")
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
            )
        })
        .collect();
    assert_eq!(
        locations,
        [("settings.js", 1), ("settings.ts", 1), ("view.tsx", 2)]
    );
}

#[test]
fn node_tls_client_options_are_linked_to_the_resolved_operation_and_final_value() {
    let js = r#"const https = require('https');
const options = { "rejectUnauthorized": false };
https.get('https://service.test', options);
require('node:tls').connect({ rejectUnauthorized: false });
new https.Agent({ rejectUnauthorized: true });
new https.Agent({ rejectUnauthorized: false, ...settings });
new https.Agent({ rejectUnauthorized: false, rejectUnauthorized: true });
new https.Agent({ ...settings, rejectUnauthorized: false });
const unrelated = { rejectUnauthorized: false };
other.Agent({ rejectUnauthorized: false });
const changed = { rejectUnauthorized: false };
changed.rejectUnauthorized = true;
new https.Agent(changed);
function fixture(https) { new https.Agent({ rejectUnauthorized: false }); }
"#;
    let ts = r#"import { connect as dial } from 'node:tls';
import * as web from 'node:https';
import type { Agent as TypeOnly } from 'node:https';
dial({ rejectUnauthorized: false });
web.request({ 'rejectUnauthorized': false });
web.createServer({ rejectUnauthorized: false });
new TypeOnly({ rejectUnauthorized: false });
dial(443, 'service.test', { rejectUnauthorized: false });
dial(443, { rejectUnauthorized: false, ['rejectUnauthorized']: true });
for (const web of clients) { web.request({ rejectUnauthorized: false }); }
function useLocalClient() {
    for (var web of clients) { use(web); }
    web.request({ rejectUnauthorized: false });
}
"#;
    let tsx = "import https from 'https';\nconst view = <main />;\nnew https.Agent({ rejectUnauthorized: false });";
    let found = scan(
        &[("client.js", js), ("client.ts", ts), ("view.tsx", tsx)],
        &["client.js", "client.ts", "view.tsx"],
    );
    let locations: Vec<_> = found
        .iter()
        .filter(|finding| {
            matches!(
                finding.source.rule_id.as_deref(),
                Some(
                    "javascript-tls-verification-disabled" | "typescript-tls-verification-disabled"
                )
            )
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
            )
        })
        .collect();
    assert_eq!(
        locations,
        [
            ("client.js", 2),
            ("client.js", 4),
            ("client.js", 8),
            ("client.ts", 4),
            ("client.ts", 5),
            ("client.ts", 8),
            ("view.tsx", 3)
        ],
        "{found:#?}"
    );
    assert!(found.iter().any(
        |finding| finding.related_locations.as_ref().is_some_and(|sites| {
            sites
                .iter()
                .any(|site| site.path == "client.js" && site.range.start_line == 3)
        })
    ));
    assert!(found
        .iter()
        .filter(|finding| matches!(
            finding.source.rule_id.as_deref(),
            Some("javascript-tls-verification-disabled" | "typescript-tls-verification-disabled")
        ))
        .all(|finding| finding.severity == autoreview_schema::Severity::High));
}

#[test]
fn go_tls_assignment_requires_a_config_from_crypto_tls() {
    let go = r#"package fixture
import secure "crypto/tls"
type config struct { InsecureSkipVerify bool }
func configure(incoming *secure.Config) {
    cfg := &secure.Config{}
    cfg.InsecureSkipVerify = true
    incoming.InsecureSkipVerify = true
    var typed secure.Config
    typed.InsecureSkipVerify = true
    cfg.InsecureSkipVerify = false
    local := config{}
    local.InsecureSkipVerify = true
    {
        cfg := config{}
        cfg.InsecureSkipVerify = true
    }
}
func shadowLiteral(incoming *secure.Config) {
    true := false
    incoming.InsecureSkipVerify = true
}
"#;
    let unrelated = r#"package unrelated
import secure "example.test/tls"
func configure(cfg *secure.Config) { cfg.InsecureSkipVerify = true }
"#;
    let shadowed_peer = "package shadowed\nconst true = false\n";
    let shadowed_client = "package shadowed\nimport \"crypto/tls\"\nfunc configure(cfg *tls.Config) { cfg.InsecureSkipVerify = true }\n";
    let found = scan(
        &[
            ("client.go", go),
            ("different/client.go", unrelated),
            ("shadowed/override.go", shadowed_peer),
            ("shadowed/client.go", shadowed_client),
        ],
        &["client.go", "different/client.go", "shadowed/client.go"],
    );
    let lines: Vec<_> = found
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("go-tls-verification-disabled-by-assignment")
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
            )
        })
        .collect();
    assert_eq!(
        lines,
        [("client.go", 6), ("client.go", 7), ("client.go", 9)],
        "{found:#?}"
    );
}

#[test]
fn node_security_flags_require_static_module_and_final_literal_options() {
    let js = r#"const jwt = require('jsonwebtoken');
const session = require('express-session');
const { createCipheriv: encrypt, createDecipheriv } = require('node:crypto');
jwt.verify(token, key, { ignoreExpiration: true, 'ignoreNotBefore': true });
jwt.verify(token, key, { ignoreExpiration: true, ...dynamicOptions });
jwt.verify(token, key, { ignoreExpiration: true, ignoreExpiration: false });
jwt.verify(...values, key, { ignoreExpiration: true });
jwt.decode(token, { ignoreExpiration: true });
session({ cookie: { secure: false, httpOnly: false } });
session({ cookie: { secure: false }, cookie: { secure: true } });
session({ cookie: { secure: 'auto', httpOnly: true } });
encrypt('AES-128-ECB', key, null);
createDecipheriv('aes-128-ecb', key, null);
encrypt('aes-128-gcm', key, iv);
encrypt(algorithm, key, iv);
function fixture(jwt, encrypt) {
    jwt.verify(token, key, { ignoreExpiration: true });
    encrypt('aes-256-ecb', key, null);
}
"#;
    let ts = r#"import sessions from 'cookie-session';
import { verify as verifyToken } from 'jsonwebtoken';
import { createCipheriv } from 'node:crypto';
import { verify as custom } from './fixture';
const options = { 'ignoreNotBefore': true };
verifyToken(token, key, options);
sessions({ 'httpOnly': false, secure: true });
require('express-session')({ cookie: { secure: false } });
custom(token, key, { ignoreExpiration: true });
for (const createCipheriv of factories) { createCipheriv('aes-256-ecb', key, null); }
const view = <main />;
createCipheriv('aes-256-ecb', key, null);
"#;
    let sources = [("settings.js", js), ("settings.tsx", ts)];
    let findings = scan(&sources, &["settings.js", "settings.tsx"]);
    let mut actual: Vec<_> = findings
        .iter()
        .filter(|finding| finding.category == "security")
        .map(|finding| {
            let id = finding.source.rule_id.as_deref().unwrap();
            let site = &finding.location;
            (site.path.as_str(), site.range.start_line, id)
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            ("settings.js", 4, "node-jwt-ignores-expiration"),
            ("settings.js", 4, "node-jwt-ignores-not-before"),
            ("settings.js", 9, "express-session-cookie-without-http-only"),
            ("settings.js", 9, "express-session-cookie-without-secure"),
            ("settings.js", 12, "node-aes-ecb-encryption"),
            ("settings.tsx", 5, "node-jwt-ignores-not-before"),
            (
                "settings.tsx",
                7,
                "express-session-cookie-without-http-only"
            ),
            ("settings.tsx", 8, "express-session-cookie-without-secure"),
            ("settings.tsx", 12, "node-aes-ecb-encryption"),
        ],
        "{findings:#?}"
    );
}

#[test]
fn go_jwt_v5_reports_direct_parser_options_only() {
    let src = r#"package fixture
import tokens "github.com/golang-jwt/jwt/v5"
func parse() {
    tokens.NewParser(tokens.WithoutClaimsValidation())
    tokens.Parse(value, key, tokens.WithoutClaimsValidation())
    tokens.ParseWithClaims(value, claims, key, tokens.WithoutClaimsValidation())
    tokens.NewParser(tokens.WithExpirationRequired())
    takeOption(tokens.WithoutClaimsValidation())
}
func unrelated(tokens TestParser) { tokens.NewParser(tokens.WithoutClaimsValidation()) }
var parser = tokens.NewParser(tokens.WithoutClaimsValidation())
"#;
    let old = r#"package fixture
import tokens "github.com/golang-jwt/jwt/v4"
func parseOld() { tokens.NewParser(tokens.WithoutClaimsValidation()) }
"#;
    let findings = scan(
        &[("client.go", src), ("old/client.go", old)],
        &["client.go", "old/client.go"],
    );
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("go-jwt-v5-claims-validation-disabled")
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            ("client.go", 4),
            ("client.go", 5),
            ("client.go", 6),
            ("client.go", 11)
        ],
        "{findings:#?}"
    );
}

#[test]
fn attrs_defaults_require_bound_decorators_and_generated_fields() {
    let python = r#"from attrs import define, field
from attr import s, ib
from typing import ClassVar as Shared
@define
class Labels:
    plain: list = []
    explicit: dict = field(default=dict())
    independent: set = field(factory=set)
    class_settings: Shared[dict] = {}
    unannotated = []
@s(auto_attribs=True)
class Legacy:
    plain: dict = {}
    explicit: set = ib(set())
@define
class Mixed:
    annotated: list = []
    explicit = field(default={})
    ignored = []
@define
class UnknownCopy:
    options = field(default=[], converter=copy)
@define
class CustomInit:
    options = field(default=[])
    def __attrs_post_init__(self):
        self.options = list(self.options)
def shadow(define, list):
    @define
    class Local:
        names: list = list()
@define
class UnknownConstructor:
    names: list = local_list()
"#;
    let findings = scan(&[("attrs_models.py", python)], &["attrs_models.py"]);
    let mut lines: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-attrs-field-shares-mutable-default")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, [6, 7, 13, 14, 18]);
}

#[test]
fn django_save_only_reports_proven_preparation_without_persistence() {
    let python = r#"from django.db import models
from django.template.defaultfilters import slugify
class Edit(models.Model):
    title = models.CharField(max_length=30)
    slug = models.SlugField()
    def save(self, *args, **kw):
        if not self.slug:
            self.slug = slugify(self.title)
class Explicit(models.Model):
    label = models.CharField(max_length=30)
    def save(self, *args, **kw):
        self.label = "prepared"
class Delegates(models.Model):
    title = models.CharField(max_length=30)
    def save(self, *args, **kw):
        self.title = "prepared"
        super().save(*args, **kw)
class Returns(models.Model):
    title = models.CharField(max_length=30)
    def save(self, *args, **kw):
        self.title = "prepared"
        return
class DynamicMethod(models.Model):
    title = models.CharField(max_length=30)
    def save(self, *args, **kw):
        self.title = "prepared"
    if use_default:
        save = models.Model.save
class Chain(models.Model):
    title = models.CharField(max_length=30)
    def save(self, *args, **kw):
        self.title = "prepared"
    alias = save = models.Model.save
class Tuple(models.Model):
    title = models.CharField(max_length=30)
    def save(self, *args, **kw):
        self.title = "prepared"
        "note", super().save(*args, **kw)
class CustomDispatch(models.Model):
    title = models.CharField(max_length=30)
    def save(self, *args, **kw):
        self.title = "prepared"
    def __setattr__(self, key, value):
        persist(self, key, value)
"#;
    let findings = scan(&[("models.py", python)], &["models.py"]);
    let mut lines: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("django-model-save-override-does-not-persist")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, [6, 11]);
}

#[test]
fn sqlalchemy_filter_uses_proven_column_operators_without_guessing_custom_filters() {
    let python = r#"from sqlalchemy import Column, Integer, Table, column
from sqlalchemy.orm import Session
items = Table("items", metadata, Column("id", Integer), Column("tier", Integer))
records = Session(engine).query(items)
records.filter(items.c.id is None)
records.filter(items.c.id is not 3)
records.filter(items.c.id in [1, 2, 3])
records.filter(items.c.id not in (1, 2, 3))
records.filter(items.c.id == 1 and items.c.tier == 2)
records.filter(items.c.id == 1 or not items.c.tier.is_(None))
records.filter(not column("id").in_([1, 2]))
records.filter(items.c.id.is_(None))
records.filter(items.c.id.in_([1, 2]))
records.filter((items.c.id == 1) & (items.c.tier == 2))
records.filter(~items.c.id.in_([1, 2]))
records.filter(feature_flag and items.c.id == 1)
records.filter(items.c.unknown is None)
records.filter(items.c.keys is None)
custom.filter(items.c.id is None)
Session(engine, query_cls=CustomQuery).query(items).filter(items.c.id is None)
flag = items.c.id is None
collisions = Table(
    "collisions", metadata,
    Column("label1", Integer, key="clear"), Column("label2", Integer, key="as_readonly"),
    Column("label3", Integer, key="compare"), Column("label4", Integer, key="update"),
)
collision_query = Session(engine).query(collisions)
collision_query.filter(collisions.c.clear is None)
collision_query.filter(collisions.c.as_readonly is None)
collision_query.filter(collisions.c.compare is None)
collision_query.filter(collisions.c.update is None)
"#;
    let findings = scan(&[("filters.py", python)], &["filters.py"]);
    let mut lines: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-sqlalchemy-python-operator-in-filter")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, [5, 6, 7, 8, 9, 10, 11]);
}

#[test]
fn sqlalchemy_filter_reports_only_dynamic_text_on_proven_queries() {
    let python = r#"from sqlalchemy import text
from sqlalchemy.orm import Session
session = Session(engine)
query = session.query(User)
query.filter("name = '{}'".format(user_input))
query.filter(f"age = {minimum_age}")
query.filter("tier = %s" % tier)
query.filter(User.name == user_input)
query.filter(text("name = :name").bindparams(name=user_input))
query.filter("name = :name").params(name=user_input)
ordinary.filter(f"name = {user_input}")
Session(engine, query_cls=CustomQuery).query(User).filter(f"name = {user_input}")
"#;
    let findings = scan(&[("queries.py", python)], &["queries.py"]);
    let mut lines: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-sqlalchemy-dynamic-text-in-filter")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, [5, 6, 7]);
}

#[test]
fn sqlalchemy_counts_proven_queries_and_reports_only_discarded_delete_builders() {
    let python = r#"from sqlalchemy import Table as SQLTable, delete as drop_rows
from sqlalchemy.orm import Query, Session as DatabaseSession
rows = SQLTable("events", metadata)
session = DatabaseSession(engine)
len(session.query(Event).all())
q = Query([Event], session=session).filter(Event.enabled)
len(q.all())
with DatabaseSession(engine) as scoped:
    len(scoped.query(Event).all())
len(Query([Event]).all())
len(scalars.all())
def shadow(len):
    return len(session.query(Event).all())
def fake(DatabaseSession):
    return len(DatabaseSession(engine).query(Event).all())
drop_rows(Event).where(Event.inactive)
rows.delete().where(rows.c.inactive)
stmt = drop_rows(Event).where(Event.inactive)
session.execute(stmt)
session.execute(drop_rows(Event).where(Event.inactive))
def build():
    return drop_rows(Event).where(Event.inactive)
def custom(rows):
    rows.delete().where(rows.c.inactive)
len(DatabaseSession(engine, query_cls=CustomQuery).query(Event).all())
len(DatabaseSession(engine, **options).query(Event).all())
len(DatabaseSession(engine, query_cls=None).query(Event).all())
"#;
    let findings = scan(&[("queries.py", python)], &["queries.py"]);
    let mut actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(
                id,
                "python-sqlalchemy-count-materializes-query"
                    | "python-sqlalchemy-discards-delete-statement"
            )
            .then_some((finding.location.range.start_line, id))
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            (5, "python-sqlalchemy-count-materializes-query"),
            (7, "python-sqlalchemy-count-materializes-query"),
            (9, "python-sqlalchemy-count-materializes-query"),
            (16, "python-sqlalchemy-discards-delete-statement"),
            (17, "python-sqlalchemy-discards-delete-statement"),
            (27, "python-sqlalchemy-count-materializes-query"),
        ]
    );
}

#[test]
fn javascript_transport_reports_bound_requests_and_explicit_legacy_server_minimums() {
    let browser = r#"import request from "axios";
const endpoint = "HTTP://api.example.test:8080/value?key=example-secret";
fetch(endpoint);
request.get("http://api.example.test/a");
const settings = {url: "http://api.example.test/b"};
request(settings);
request({url: "http://api.example.test/c"});
fetch("http://docs.localhost./page");
fetch("http://127.0.0.42:8080");
fetch("http://127.1:8080");
fetch("http://[::ffff:127.0.0.1]/page");
fetch("https://api.example.test/a");
fetch("http://api.example.test:65536");
request({baseURL: "https://api.example.test", url: "http://api.example.test", allowAbsoluteUrls: false});
request.get("http://api.example.test", dynamicOptions);
function sameName(fetch, request) {
    fetch("http://api.example.test");
    request.get("http://api.example.test");
}
fetch("http://api.example.test", "GET");
fetch("http://api.example.test", ...unknownOptions);
"#;
    let node = r#"import https from "node:https";
import {createServer as createTls} from "node:tls";
https.createServer({minVersion: "TLSv1"});
const options = {minVersion: "TLSv1.1"};
createTls(options);
https.createServer({minVersion: "TLSv1.2"});
https.createServer({secureProtocol: "SSLv23_server_method"});
https.createServer({minVersion: "TLSv1", secureOptions: knownFlags});
https.createServer({minVersion: "TLSv1", ...overrides});
function unrelated(createTls) { createTls({minVersion: "TLSv1"}); }
"#;
    let replacements = r#"import request from "axios";
request.defaults.allowAbsoluteUrls = false;
request.get("http://api.example.test");
Object.assign(window, {fetch: custom});
window.fetch("http://api.example.test");
"#;
    let findings = scan(
        &[
            ("client.js", browser),
            ("server.ts", node),
            ("override.js", replacements),
        ],
        &["client.js", "server.ts", "override.js"],
    );
    let mut actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            if !matches!(
                id,
                "web-fetch-axios-cleartext-url" | "node-tls-server-allows-legacy-minimum-version"
            ) {
                return None;
            }
            assert!(!finding.location.snippet.contains("example-secret"));
            let related = &finding.related_locations.as_ref().unwrap()[0];
            assert!(!related.snippet.contains("example-secret"));
            Some((
                finding.location.path.as_str(),
                finding.location.range.start_line,
                related.range.start_line,
            ))
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        [
            ("client.js", 3, 2),
            ("client.js", 4, 4),
            ("client.js", 6, 5),
            ("client.js", 7, 7),
            ("server.ts", 3, 3),
            ("server.ts", 5, 4),
        ]
    );
}

#[test]
fn browser_postmessage_distinguishes_cross_window_wildcards_and_other_receivers() {
    let javascript = r#"const popup = window.open("/editor");
popup.postMessage(payload, "*");
window.top?.postMessage(payload, "*", [channel]);
const parentWindow = window.parent;
parentWindow.postMessage(payload, {targetOrigin: "*", transfer: [channel]});
window.postMessage(payload, "*");
popup.postMessage(payload, "https://example.com");
popup.postMessage(payload);
popup.postMessage(payload, {targetOrigin: "*", ...options});
popup.postMessage(payload, {targetOrigin: "*"}, ...args);
const file = window.open("file:///path/example.html");
file.postMessage(payload, "*");
const canvasWorker = new Worker("canvas.js");
canvasWorker.postMessage(payload, "*");
function mock(window) {
    window.top.postMessage(payload, "*");
}
function change() {
    let result = window.open("/editor");
    result = custom;
    result.postMessage(payload, "*");
}
popup.postMessage(payload, "*", ...args);
"#;
    let typescript = r#"const child = window.open("/child");
const opts = {targetOrigin: "*"};
child?.postMessage(payload, opts);
opener.postMessage(payload, {targetOrigin: "https://example.com"});
"#;
    let custom = r#"window.parent.postMessage = replacement;
window.parent.postMessage(payload, "*");
Object.assign(window, {open: replacement});
const popup = window.open("/editor");
popup.postMessage(payload, "*");
"#;
    let findings = scan(
        &[
            ("message.js", javascript),
            ("options.ts", typescript),
            ("replacement.js", custom),
        ],
        &["message.js", "options.ts", "replacement.js"],
    );
    let mut sites: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("web-postmessage-wildcard-target-origin")
        })
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
                finding.related_locations.as_ref().unwrap()[0]
                    .snippet
                    .as_str(),
            )
        })
        .collect();
    sites.sort_unstable();
    assert_eq!(
        sites,
        [
            ("message.js", 2, "\"*\""),
            ("message.js", 3, "\"*\""),
            ("message.js", 5, "\"*\""),
            ("options.ts", 3, "\"*\""),
        ]
    );
}

#[test]
fn react_markdown_requires_url_flow_to_a_bound_raw_html_pipeline() {
    let tsx = r#"import PageMarkup from "react-markdown";
import parseHtml from "rehype-raw";
import sanitize from "rehype-sanitize";
const text = new URLSearchParams(window.location.search).get("preview");
const nested = <PageMarkup rehypePlugins={[parseHtml]}>{text}</PageMarkup>;
const prop = <PageMarkup rehypePlugins={[parseHtml]} children={window.location.hash}/>;
const safe = <PageMarkup rehypePlugins={[parseHtml, sanitize]}>{text}</PageMarkup>;
const staticMarkup = <PageMarkup rehypePlugins={[parseHtml]}>{'Hello'}</PageMarkup>;
const another = <Editor rehypePlugins={[parseHtml]}>{text}</Editor>;
const modified = <PageMarkup rehypePlugins={[otherPlugin]}>{text}</PageMarkup>;
const filtered = <PageMarkup allowedElements={['b']} rehypePlugins={[parseHtml]}>{text}</PageMarkup>;
const spread = <PageMarkup rehypePlugins={[parseHtml]} {...options}>{text}</PageMarkup>;
const defaults = <PageMarkup>{text}</PageMarkup>;
function local(PageMarkup, parseHtml) {
    return <PageMarkup rehypePlugins={[parseHtml]}>{text}</PageMarkup>;
}
const multiline = <PageMarkup rehypePlugins={[parseHtml]}>
    {text}
</PageMarkup>;
"#;
    let findings = scan(&[("Page.tsx", tsx)], &["Page.tsx"]);
    let mut sites: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("react-markdown-url-input-to-raw-html")
        })
        .map(|finding| {
            (
                finding.location.range.start_line,
                finding.related_locations.as_ref().unwrap()[0]
                    .range
                    .start_line,
            )
        })
        .collect();
    sites.sort_unstable();
    assert_eq!(sites, [(5, 4), (6, 6), (17, 4)]);
}

#[test]
fn url_markup_requires_a_browser_source_and_a_raw_html_sink() {
    let js = r#"const target = document.querySelector('.preview');
const query = new URLSearchParams(window.location.search).get('label');
const markup = `<span>${query}</span>`;
target.innerHTML = markup;
target.insertAdjacentHTML('beforeend', decodeURIComponent(location.hash));
target.outerHTML = '<p>' + window.location.hash;
target.textContent = location.hash;
target.innerHTML = DOMPurify.sanitize(location.hash);
target.innerHTML = '<span>Example</span>';
fake.innerHTML = location.href;
function custom(document, location) {
    document.querySelector('.preview').innerHTML = location.hash;
}
"#;
    let tsx = r#"export function View() {
    const label = window.location.hash;
    return <div dangerouslySetInnerHTML={{ __html: label }} />;
}
const safe = <div>{window.location.hash}</div>;
const custom = <Component dangerouslySetInnerHTML={{ __html: window.location.hash }} />;
const overwritten = <div dangerouslySetInnerHTML={{ __html: location.hash }} {...props} />;
const sanitized = <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(location.hash) }} />;
"#;
    let findings = scan(
        &[("preview.js", js), ("View.tsx", tsx)],
        &["preview.js", "View.tsx"],
    );
    let sites: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(
                id,
                "web-url-input-to-dom-html" | "react-url-input-to-raw-html"
            )
            .then_some((&finding.location.range.start_line, id))
        })
        .collect();
    assert_eq!(
        sites,
        [
            (&4, "web-url-input-to-dom-html"),
            (&5, "web-url-input-to-dom-html"),
            (&6, "web-url-input-to-dom-html"),
            (&3, "react-url-input-to-raw-html"),
        ],
        "{findings:#?}"
    );
}

#[test]
fn zip_extraction_checks_joined_destinations_and_honors_local_path_guards() {
    let go = r#"package fixture
import files "os"
import paths "path/filepath"
import archives "archive/zip"
func unpack(reader *archives.Reader, root string) {
    for _, item := range reader.File {
        files.Create(paths.Join(root, item.Name))
        dest := paths.Join(root, item.Name)
        files.MkdirAll(dest, 0700)
        files.Create(paths.Join(root, "metadata"))
    }
}

func checked(reader *archives.ReadCloser, root string) {
    for _, item := range reader.File {
        if !paths.IsLocal(item.Name) { continue }
        files.Create(paths.Join(root, item.Name))
    }
}
func rooted(reader *archives.Reader, root *files.Root) {
    for _, item := range reader.File {
        root.Create(item.Name)
    }
}
type entries struct { File []struct { Name string } }
func similar(reader entries, root string) {
    for _, item := range reader.File {
        files.Create(paths.Join(root, item.Name))
    }
}
"#;
    let found = scan(&[("extract.go", go)], &["extract.go"]);
    let lines: Vec<_> = found
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("go-zip-entry-name-to-filesystem-write")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(lines, [7, 9], "{found:#?}");
}

#[test]
fn zip_extraction_tracks_locally_opened_readers_and_reaching_destinations() {
    let go = r#"package fixture
import (
    archives "archive/zip"
    files "os"
    paths "path/filepath"
    "io"
)
func unpack(file, root string) error {
    reader, err := archives.OpenReader(file) // reader source
    if err != nil { return err }
    defer reader.Close()
    for _, item := range reader.File {
        destination := paths.Join(root, item.Name)
        if item.FileInfo().IsDir() {
            _ = files.MkdirAll(destination, 0700) // report
            continue
        }
        alias := destination
        flags := files.O_WRONLY | (files.O_CREATE | files.O_TRUNC)
        handle, err := files.OpenFile(alias, flags, 0600) // report
        if err != nil { return err }
        _ = handle.Close()
    }
    return nil
}
func unpackEmbedded(input io.ReaderAt, size int64, root string) error {
    var reader *archives.Reader
    reader, err := archives.NewReader(input, size) // reader source
    if err != nil { return err }
    alias := reader
    {
        for _, item := range alias.File {
            _ = files.WriteFile(paths.Join(root, item.Name), nil, 0600) // report
        }
    }
    return nil
}
func guarded(reader *archives.Reader, root *files.Root) {
    for _, item := range reader.File {
        destination := paths.Join("output", item.Name)
        if paths.IsLocal(item.Name) {
            _ = files.WriteFile(destination, nil, 0600)
        }
        _, _ = files.OpenFile(destination, files.O_RDONLY, 0)
        if !paths.IsLocal(item.Name) { continue }
        _, _ = root.OpenFile(item.Name, files.O_CREATE|files.O_WRONLY, 0600)
        _ = files.MkdirAll(destination, 0700)
    }
}
func overwritten(reader *archives.Reader, prefix string, useFixed bool) {
    for _, item := range reader.File {
        destination := paths.Join(prefix, item.Name)
        destination = paths.Join(prefix, "fixed")
        _ = files.MkdirAll(destination, 0700)
        maybe := paths.Join(prefix, item.Name)
        if useFixed { maybe = paths.Join(prefix, "fixed") }
        _ = files.MkdirAll(maybe, 0700)
    }
}
type similar struct { File []struct { Name string } }
func shadowed(reader *archives.Reader, other similar, root string) {
    if reader := other; len(reader.File) > 0 {
        for _, item := range reader.File {
            _ = files.MkdirAll(paths.Join(root, item.Name), 0700)
        }
    }
}
"#;
    let found = scan(&[("extract.go", go)], &["extract.go"]);
    let hits: Vec<_> = found
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("go-zip-entry-name-to-filesystem-write")
        })
        .collect();
    let actual: Vec<_> = hits
        .iter()
        .map(|hit| hit.location.range.start_line)
        .collect();
    let expected: Vec<_> = go
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    assert_eq!(actual, expected, "{found:#?}");
    for hit in hits {
        assert!(hit.related_locations.iter().flatten().any(|related| {
            go.lines()
                .nth(related.range.start_line as usize - 1)
                .is_some_and(|line| line.ends_with("// reader source"))
        }));
    }
}

#[test]
fn express_signing_secrets_resolve_stable_bindings_and_redact_related_findings() {
    let source = r#"
import session from "express-session";
import { expressjwt } from "express-jwt";
const legacy = require("express-jwt");
let options = { secret: "fixture-session-object-never-echo" }; // session
const exposed = options.secret;
session(options);
let key = "fixture-session-binding-never-echo";
session({ secret: key, cookie: { secure: false } }); // session
session({ secret: "fixture-overlapping-never-echo", cookie: { httpOnly: false } }); // session
legacy({ secret: "fixture-jwt-legacy-never-echo" }); // jwt
const verifyKey = ("fixture-jwt-modern-never-echo" as const);
expressjwt({ secret: verifyKey, algorithms: ["HS256", "HS512"] }); // jwt
expressjwt({ secret: process.env.JWT_KEY, algorithms: ["HS256"] });
expressjwt({ secret: "ordinary-string", algorithms: ["RS256"] });
expressjwt({ secret: "ordinary-string", algorithms: ["HS256", "RS256"] });
expressjwt({ secret: "ordinary-string", algorithms: [, "HS256"] });
expressjwt({ secret: "ordinary-string", algorithms: configuredAlgorithms });
expressjwt({ secret: "ordinary-string" });
legacy({ secret: "-----BEGIN PUBLIC KEY-----" });
legacy({ secret: "ordinary-string", ...config });
legacy({ secret: "ordinary-string", secret: config.secret });
expressjwt({ secret: "ordinary-string", algorithms: ["HS256"], getToken: tokenProvider });
session({ secret: "ordinary-string", get cookie() { return configuredCookie(); } });
let changed = "ordinary-string";
changed = config.secret;
session({ secret: changed });
const escaped = { secret: "ordinary-string" };
configure(escaped);
session(escaped);
const late = { secret: "ordinary-string", algorithms: ["HS256"] };
expressjwt(late);
late.secret = process.env.JWT_KEY;
function unrelated(session) { session({ secret: "ordinary-string" }); }
"#;
    let found = scan(&[("auth.ts", source)], &["auth.ts"]);
    for (id, marker) in [
        ("express-session-hardcoded-secret", "// session"),
        ("express-jwt-hardcoded-secret", "// jwt"),
    ] {
        let mut actual: Vec<_> = found
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .map(|finding| finding.location.range.start_line)
            .collect();
        actual.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(index, line)| line.ends_with(marker).then_some(index as u32 + 1))
            .collect();
        assert_eq!(actual, expected, "{id}");
    }
    for id in [
        "express-session-cookie-without-secure",
        "express-session-cookie-without-http-only",
    ] {
        assert!(found
            .iter()
            .any(|finding| finding.source.rule_id.as_deref() == Some(id)));
    }
    assert!(!serde_json::to_string(&found)
        .unwrap()
        .contains("never-echo"));
}

#[test]
fn legacy_jose_checks_resolved_key_use_and_cross_alias_writes() {
    let source = r#"
const jose = require("jose");
const { JWT: tokens, JWK: keys } = jose;
const shared = "synthetic-jose-fixture-never-echo";
const wrapped = keys.asKey(shared);
tokens.sign(payload, wrapped, { algorithm: "HS256" }); // key
tokens.verify(incoming, "synthetic-direct-fixture-never-echo"); // key
tokens.verify(incoming, keys.None); // verification
tokens.verify(incoming, keys.None, { algorithms: ["HS256"] });
tokens.verify(incoming, keys.None, runtimePolicy);
tokens.verify(incoming, keys.None, ...runtimeOptions);
tokens.verify(incoming, "-----BEGIN PUBLIC KEY-----", { algorithms: ["RS256"] });
tokens.verify(incoming, process.env.SHARED_KEY);
tokens.sign(payload, keys.None);
tokens.sign(payload, shared, { header: { alg: "EdDSA" } });
tokens.sign(payload, keys.asKey(shared, { use: "enc" }));
tokens.sign(payload, keys.asKey(shared, ...runtimeParameters));
"#;
    let changed = r#"
const jose = require("jose");
const { JWT } = jose;
const { JWT: alternate } = jose;
alternate.verify = customVerify;
JWT.verify(incoming, "synthetic-other-fixture");
const jsonwebtoken = require("jsonwebtoken");
jsonwebtoken.verify = customVerify;
const { verify } = jsonwebtoken;
verify(incoming, runtimeKey, { ignoreExpiration: true });
"#;
    let found = scan(
        &[("legacy.js", source), ("overwritten.js", changed)],
        &["legacy.js", "overwritten.js"],
    );
    for (id, marker) in [
        ("jose-jwt-hardcoded-symmetric-key", "// key"),
        ("jose-jwt-unsecured-verification", "// verification"),
    ] {
        let mut actual: Vec<_> = found
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .map(|finding| {
                assert_eq!(finding.location.path, "legacy.js");
                finding.location.range.start_line
            })
            .collect();
        actual.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(index, line)| line.ends_with(marker).then_some(index as u32 + 1))
            .collect();
        assert_eq!(actual, expected, "{id}");
    }
    assert!(!found
        .iter()
        .any(|finding| finding.source.rule_id.as_deref() == Some("node-jwt-ignores-expiration")));
    assert!(!serde_json::to_string(&found)
        .unwrap()
        .contains("never-echo"));
}

#[test]
fn node_jwt_package_options_prove_package_identity_and_literal_semantics() {
    let source = r#"
const jwt = require("jsonwebtoken");
const { decode } = require("jwt-simple");
const key = "fixture-signing-key-never-echo";
jwt.sign(payload, key); // signing
jwt.sign(payload, "fixture-header-key-never-echo", { header: { alg: "HS384" } }); // signing
jwt.sign(payload, key, { algorithm: "RS256", header: { alg: "HS256" } }); // signing
jwt.sign(payload, key, (error, value) => finish(error, value)); // signing
jwt.sign(payload, key, { algorithm: "HS256", header: { alg: "RS256" } });
jwt.sign(payload, key, { algorithm: "none" });
jwt.sign(payload, key, { header: runtimeHeader });
jwt.sign(payload, key, ...runtimeSigningOptions);
jwt.verify(incoming, key);
jwt.sign(payload, "-----BEGIN PRIVATE KEY-----");
jwt.sign(payload, process.env.JWT_KEY);
decode(incoming, runtimeKey, true); // verification
const accidentallyString = "false";
decode(incoming, runtimeKey, accidentallyString); // verification
decode(incoming, runtimeKey, false);
decode(incoming, runtimeKey, "");
decode(incoming, runtimeKey, configuredFlag);
decode(incoming, runtimeKey, false, "HS256");
function locallyDefined(decode) { return decode(incoming, runtimeKey, true); }
"#;
    let found = scan(&[("tokens.js", source)], &["tokens.js"]);
    for (id, marker) in [
        ("node-jsonwebtoken-hardcoded-signing-key", "// signing"),
        ("node-jwt-simple-verification-disabled", "// verification"),
    ] {
        let mut actual: Vec<_> = found
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .map(|finding| finding.location.range.start_line)
            .collect();
        actual.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(index, line)| line.ends_with(marker).then_some(index as u32 + 1))
            .collect();
        assert_eq!(actual, expected, "{id}");
    }
    assert!(!serde_json::to_string(&found)
        .unwrap()
        .contains("never-echo"));
}

#[test]
fn django_mark_safe_reports_only_dynamic_arguments_to_the_bound_api() {
    let positive = include_str!("fixtures/rules/python-django-mark-safe-dynamic-html/positive.py");
    let negative = include_str!("fixtures/rules/python-django-mark-safe-dynamic-html/negative.py");
    let findings = scan(
        &[("positive.py", positive), ("negative.py", negative)],
        &["positive.py", "negative.py"],
    );
    let matching: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-django-mark-safe-dynamic-html")
        })
        .collect();
    assert_eq!(matching.len(), 1, "{matching:#?}");
    assert!(matching.iter().all(|finding| {
        finding.location.path == "positive.py"
            && finding
                .related_locations
                .as_ref()
                .is_some_and(|locations| !locations.is_empty())
    }), "{matching:#?}");
}

#[test]
fn django_template_context_requires_bound_calls_and_private_unmodified_namespaces() {
    let source = r#"
from builtins import globals as namespace
from django.shortcuts import render as renderer
from django.template import Context
from django.template.loader import render_to_string

def exposed(request):
    return renderer(request, "page.html", context=namespace())  # globals

def whole_function(title):
    context = locals()
    return render_to_string("page.html", context)  # locals

def selected_globals(request):
    context = namespace()
    context.clear()
    return renderer(request, "page.html", context)

def escaped_context(request):
    context = locals()
    customize(context)
    return renderer(request, "page.html", context)

def valid_only(request):
    renderer(request, context=globals())
    renderer(request, "page.html", context=globals(), nonsense=True)
    renderer(request, "page.html", {"title": globals()["title"]})
    renderer(request, "page.html", context=make_context())

def has_shadow(request, globals):
    return renderer(request, "page.html", context=globals())

Context({"title": name}, False)  # autoescape
Context(autoescape=(False))  # autoescape
Context({"key": "synthetic-context-canary-never-echo"}, autoescape=False)  # autoescape
Context({"autoescape": False})
Context()
Context(autoescape=runtime_value())
Context({}, True, autoescape=False)
"#;
    let overwritten = r#"
import django.shortcuts as shortcuts
import builtins
from django.template.loader import render_to_string

another = shortcuts
another.render = alternative_renderer
namespace = builtins
namespace.globals = alternate_namespace
shortcuts.render(request, "page.html", locals())
render_to_string("page.html", builtins.globals())
"#;
    let found = scan(
        &[("views.py", source), ("overwritten.py", overwritten)],
        &["views.py", "overwritten.py"],
    );
    for (id, marker) in [
        ("django-template-context-globals", "# globals"),
        ("django-template-context-locals", "# locals"),
        (
            "django-template-context-autoescape-disabled",
            "# autoescape",
        ),
    ] {
        let mut actual: Vec<_> = found
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .map(|finding| finding.location.range.start_line)
            .collect();
        actual.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(index, line)| line.ends_with(marker).then_some(index as u32 + 1))
            .collect();
        assert_eq!(actual, expected, "{id}");
    }
    assert!(!serde_json::to_string(&found)
        .unwrap()
        .contains("never-echo"));
}

#[test]
fn django_settings_check_proven_backend_identity_and_direct_secret_reuse() {
    let valid = r#"
TEMPLATES = [
    {"BACKEND": "django.template.backends.django.DjangoTemplates"},
    {"BACKEND": "django.template.backends.django.DjangoTemplates",
     "NAME": "text", "OPTIONS": {"autoescape": False}},
    {"BACKEND": "django.template.backends.jinja2.Jinja2",
     "OPTIONS": {"autoescape": False}},
]
"#;
    let duplicate = r#"
TEMPLATES = [
    {"BACKEND": "django.template.backends.django.DjangoTemplates"},
    {"BACKEND": "django.template.backends.django.DjangoTemplates",
     "OPTIONS": {"autoescape": False}},
]
"#;
    let hashids = r#"
from django.conf import settings as django_settings
from hashids import Hashids
from hashlib import sha256
Hashids(django_settings.SECRET_KEY)  # salt
secret = django_settings.SECRET_KEY
Hashids(salt=secret, min_length=8)  # salt
Hashids(salt=sha256(django_settings.SECRET_KEY.encode()).hexdigest())
Hashids(salt=independent_salt)
Hashids(independent_salt, salt=django_settings.SECRET_KEY)
def shadow(Hashids):
    return Hashids(salt=django_settings.SECRET_KEY)
"#;
    let found = scan(
        &[
            ("app/settings/production.py", valid),
            ("app/settings/duplicate.py", duplicate),
            ("app/example.py", valid),
            ("app/ids.py", hashids),
        ],
        &[
            "app/settings/production.py",
            "app/settings/duplicate.py",
            "app/example.py",
            "app/ids.py",
        ],
    );
    for (id, path, expected) in [
        (
            "django-template-backend-autoescape-disabled",
            "app/settings/production.py",
            &[5][..],
        ),
        ("django-hashids-uses-secret-key", "app/ids.py", &[5, 7][..]),
    ] {
        let mut actual: Vec<_> = found
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(id))
            .map(|finding| {
                assert_eq!(finding.location.path, path);
                finding.location.range.start_line
            })
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, expected, "{id}");
    }
}

#[test]
fn node_crypto_and_spawn_checks_resolve_aliases_and_keep_secrets_out_of_evidence() {
    let source = r#"
import crypto from "node:crypto";
import { spawn as run, spawnSync } from "node:child_process";
const hardcoded = "fixture-key-never-echo";
const alias = hardcoded;
crypto.createHmac("sha256", alias); // hmac
crypto.createHmac("sha256", "inline-fixture-key-never-echo"); // hmac
crypto.createHmac("sha256", process.env.HMAC_KEY);
crypto.createHmac("sha256", getSecret());
crypto.createCipher("aes-128-cbc", "legacy-fixture-password-never-echo"); // legacy
crypto.createDecipher("aes-128-cbc", configuredKey); // legacy
crypto.createCipheriv("aes-128-gcm", configuredKey, iv);
const preferShell = true;
const options = { shell: preferShell };
run("fixture", ["operand"], options); // shell
spawnSync("fixture", { shell: "/bin/sh" }); // shell
run("fixture", ["operand"], { shell: false });
run("fixture", ["operand"], { shell: true, ...runtimeOptions });
run("fixture", ["operand"], { ...runtimeOptions, shell: true }); // shell
run("fixture", ["operand"], { shell: process.env.ENABLE_SHELL });
function shadow(crypto, run) {
    crypto.createHmac("sha256", "unrelated");
    crypto.createCipher("aes-128-cbc", configuredKey);
    run("fixture", { shell: true });
}
"#;
    let ts = r#"
import { createHmac as sign } from "crypto";
const local = ("typescript-fixture-key-never-echo" as const);
sign("sha256", local); // hmac
import { spawnSync as run } from "child_process";
run("fixture", ["operand"], { shell: true }); // shell
"#;
    let found = scan(&[("app.js", source), ("app.ts", ts)], &["app.js", "app.ts"]);
    for (id, marker) in [
        ("node-hmac-hardcoded-key", "// hmac"),
        ("node-legacy-cipher-with-derived-iv", "// legacy"),
        ("node-child-process-spawn-with-shell", "// shell"),
    ] {
        let matches: Vec<_> = found
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(id))
            .collect();
        let options_line = source
            .lines()
            .position(|line| line.starts_with("const options"))
            .unwrap() as u32
            + 1;
        let mut expected: Vec<_> = [("app.js", source), ("app.ts", ts)]
            .into_iter()
            .flat_map(|(path, source)| {
                source
                    .lines()
                    .enumerate()
                    .filter(move |(_, line)| line.ends_with(marker))
                    .map(move |(index, line)| {
                        (
                            path,
                            if line.contains("], options)") {
                                options_line
                            } else {
                                index as u32 + 1
                            },
                        )
                    })
            })
            .collect();
        let mut actual: Vec<_> = matches
            .iter()
            .map(|hit| (hit.location.path.as_str(), hit.location.range.start_line))
            .collect();
        expected.sort_unstable();
        actual.sort_unstable();
        assert_eq!(actual, expected, "{id}");
        if id != "node-child-process-spawn-with-shell" {
            assert!(matches
                .iter()
                .all(|hit| !serde_json::to_string(hit).unwrap().contains("never-echo")));
        }
    }
}

#[test]
fn java_xml_factory_requires_restrictions_on_the_same_instance_on_every_path() {
    let source = r#"package fixture;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.TransformerFactory;

class Inputs {
    void builders(boolean hardened) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        var copy = factory;
        copy.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.newDocumentBuilder();
        copy.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
        factory.newDocumentBuilder(); // report
        var other = DocumentBuilderFactory.newDefaultInstance();
        copy.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        other.newDocumentBuilder(); // report
        if (hardened) {
            other.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        }
        other.newDocumentBuilder(); // report
        if (hardened) {
            other.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        } else {
            other.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        }
        other.newDocumentBuilder();
        factory = DocumentBuilderFactory.newInstance();
        factory.newDocumentBuilder(); // report
    }

    void attemptedHardening() throws Exception {
        var factory = SAXParserFactory.newInstance();
        try {
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        } catch (Exception ignored) {
        }
        factory.newSAXParser(); // report
    }

    void hardeningOrExit() throws Exception {
        var factory = SAXParserFactory.newInstance();
        try {
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        } catch (Exception ignored) {
            return;
        }
        factory.newSAXParser();
    }

    void appliesLocalHelper() throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        restrict(factory);
        factory.newDocumentBuilder();
    }

    private void restrict(DocumentBuilderFactory factory) throws Exception {
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    }

    void otherFactories(java.io.Reader input, javax.xml.transform.Source template) throws Exception {
        var sax = SAXParserFactory.newInstance();
        sax.newSAXParser(); // report
        var stream = XMLInputFactory.newFactory();
        stream.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.FALSE);
        stream.createXMLEventReader(input);
        stream.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.TRUE);
        stream.createXMLStreamReader(input); // report
        var transform = TransformerFactory.newInstance();
        transform.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        transform.newTransformer(template);
        transform.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "file");
        transform.newTemplates(template); // report
        transform.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        transform.newTemplates(template);
    }
}
"#;
    let positive = include_str!("fixtures/rules/java-xxe-unconfigured-parser/positive.java");
    let negative = include_str!("fixtures/rules/java-xxe-unconfigured-parser/negative.java");
    let findings = scan(
        &[
            ("Inputs.java", source),
            ("a/Main.java", positive),
            ("b/Main.java", negative),
        ],
        &["Inputs.java", "a/Main.java", "b/Main.java"],
    );
    let hits: Vec<_> = findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("java-xxe-unconfigured-parser"))
        .collect();
    let actual: Vec<_> = hits
        .iter()
        .filter(|hit| hit.location.path == "Inputs.java")
        .map(|hit| hit.location.range.start_line)
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// report"))
        .map(|(line, _)| line as u32 + 1)
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
    assert_eq!(hits.len(), expected.len() + 1);
    let old_positive = hits
        .iter()
        .find(|hit| hit.location.path == "a/Main.java")
        .unwrap();
    assert_eq!(
        old_positive.meta.as_ref().unwrap().get("cwe"),
        Some(&serde_json::json!(["CWE-611"]))
    );
    let aliases = hits[0].related_locations.as_ref().unwrap();
    assert!(aliases
        .iter()
        .any(|site| site.snippet.contains("newInstance")));
    assert!(aliases.iter().any(|site| site.snippet.contains("false")));
}

#[test]
fn spel_checks_dynamic_expression_arguments_on_spring_parsers() {
    let java = r#"package fixture;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;

class Filters {
    private final ExpressionParser field = new SpelExpressionParser();
    private static final String PREFIX = "enabled == ";
    private final String fixed = PREFIX + "true";

    void read(String input, ExpressionParser parameter, Other unrelated) {
        var parser = new SpelExpressionParser();
        parameter.parseExpression(input + " == true"); // report
        parser.parseExpression((PREFIX + input)); // report
        this.field.parseExpression(input, new ParserContext()); // report
        new org.springframework.expression.spel.standard.SpelExpressionParser().parseExpression(input); // report
        final String computed = input + " == true";
        parser.parseExpression(computed); // report
        final String allowed = "name" + " == 'safe'";
        parser.parseExpression(allowed);
        parser.parseExpression(this.fixed);
        parser.parseExpression("enabled" + " == " + (1 + 2));
        parser.parseExpression("fixed", new ParserContext());
        unrelated.parseExpression(input);
    }

    void shadow(String input) {
        Other field = new Other();
        field.parseExpression(input);
        this.field.parseExpression(input); // report
    }
}
"#;
    let other = r#"package fixture;
import sample.SpelExpressionParser;
class Unrelated {
    void run(String text, SpelExpressionParser parser) {
        parser.parseExpression(text);
    }
}
"#;
    let findings = scan(
        &[("Filters.java", java), ("Unrelated.java", other)],
        &["Filters.java", "Unrelated.java"],
    );
    let actual: Vec<_> = findings
        .iter()
        .filter(|hit| hit.source.rule_id.as_deref() == Some("java-spel-injection"))
        .map(|hit| {
            (
                hit.location.path.as_str(),
                hit.location.range.start_line,
                hit.related_locations.is_some(),
            )
        })
        .collect();
    let expected: Vec<_> = java
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// report"))
        .map(|(line, _)| ("Filters.java", line as u32 + 1, true))
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
}

#[test]
fn express_request_flow_checks_resolved_sink_positions_and_exact_url_guards() {
    let js = r#"import express from 'express';
import { Pool } from 'pg';
import { exec as run, execFile } from 'node:child_process';
import axios from 'axios';
const app = express();
const pool = new Pool();
app.get('/items', (req, res) => {
    const label = req.query.label;
    pool.query('SELECT name FROM item WHERE name = ' + label);
    pool.query('SELECT name FROM item WHERE name = $1', [label]);
    run(req.params.operation);
    execFile('fixture-tool', [req.params.operation]);
    axios.post(req.body.destination, {});
    axios.get('https://service.test/items', { params: { label } });
});
app.get('/fixed', (req, res) => {
    const url = req.query.destination;
    if (url !== 'https://service.test/items') return;
    axios.get(url);
});
app.get('/wrong-guard', (req, res) => {
    const url = req.query.destination;
    const alternative = 'https://service.test/items';
    if (alternative !== 'https://service.test/items') return;
    axios.get(url);
});
app.get('/overwrite', (req, res) => {
    req.query.destination = 'https://service.test/items';
    axios.get(req.query.destination);
});
another.get('/fake', (req, res) => { axios.get(req.query.destination); });
app.get('/config', (req, res) => {
    pool.query({ text: req.query.statement, values: [] });
    pool.query({ text: 'SELECT name FROM item WHERE id = $1', values: [req.query.id] });
});
"#;
    let findings = scan(&[("routes.js", js)], &["routes.js"]);
    let actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            id.starts_with("express-request-to-")
                .then_some((finding.location.range.start_line, id))
        })
        .collect();
    assert_eq!(
        actual,
        [
            (9, "express-request-to-pg-query-text"),
            (11, "express-request-to-node-exec"),
            (13, "express-request-to-axios-destination"),
            (25, "express-request-to-axios-destination"),
            (33, "express-request-to-pg-query-text"),
        ],
        "{findings:#?}"
    );
}

#[test]
fn go_server_exposure_requires_a_bound_handler_or_effective_origin_callback() {
    let source = r#"package service
import (
 web "net/http"
 socket "github.com/gorilla/websocket"
)

func serve(w web.ResponseWriter, r *web.Request) {
 files := web.FileServer(web.Dir("public"))
 web.Handle("/files/", files) // expected: go-http-stock-file-server-directory-listing
 mux := web.NewServeMux()
 mux.Handle("/assets/", web.StripPrefix("/assets/", web.FileServer(web.Dir("assets")))) // expected: go-http-stock-file-server-directory-listing
 permissive := socket.Upgrader{CheckOrigin: func(*web.Request) bool { return true }}
 permissive.Upgrade(w, r, nil) // expected: go-gorilla-websocket-unconditional-origin
}

func clean(w web.ResponseWriter, r *web.Request) {
 files := web.FileServer(web.Dir("public"))
 web.Handle("/files/", gate(files))
 current := web.FileServer(web.Dir("public"))
 current = curatedFiles()
 web.Handle("/curated/", current)
 secure := socket.Upgrader{}
 secure.Upgrade(w, r, nil)
 replaced := socket.Upgrader{CheckOrigin: func(*web.Request) bool { return true }}
 replaced.CheckOrigin = checkOrigin
 replaced.Upgrade(w, r, nil)
 guarded := socket.Upgrader{CheckOrigin: func(req *web.Request) bool { return checkOrigin(req) }}
 guarded.Upgrade(w, r, nil)
}

func shadowed(w web.ResponseWriter, r *web.Request, true bool) {
 configured := socket.Upgrader{CheckOrigin: func(*web.Request) bool { return true }}
 configured.Upgrade(w, r, nil)
}
"#;
    let mut found: Vec<_> = scan(&[("routes.go", source)], &["routes.go"])
        .into_iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id?;
            matches!(
                id.as_str(),
                "go-http-stock-file-server-directory-listing"
                    | "go-gorilla-websocket-unconditional-origin"
            )
            .then_some((finding.location.range.start_line, id))
        })
        .collect();
    found.sort();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(line, text)| {
            let (_, rule) = text.split_once("// expected: ")?;
            Some(((line + 1) as u32, rule.to_owned()))
        })
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn jndi_ldap_bind_checks_resolve_the_effective_local_environment_across_jvm_languages() {
    let kotlin = r#"import java.util.Hashtable as Settings
import javax.naming.Context
import javax.naming.directory.InitialDirContext as Directory

fun anonymousNamed() {
    val env = Settings<String, String>()
    env[Context.INITIAL_CONTEXT_FACTORY] = "com.sun.jndi.ldap.LdapCtxFactory"
    env[Context.PROVIDER_URL] = "ldaps://directory.example.invalid"
    env.put(Context.SECURITY_PRINCIPAL, "uid=reader")
    env.put(Context.SECURITY_AUTHENTICATION, "none")
    val context = Directory(env) // expected: java-jndi-anonymous-bind-with-principal
}

fun emptySimple(): Directory {
    val env = Settings<String, String>()
    env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory")
    env.put(Context.PROVIDER_URL, "ldap://directory.example.invalid")
    env.put("java.naming.security.principal", "uid=reader")
    env.put(Context.SECURITY_AUTHENTICATION, "simple")
    env[Context.SECURITY_CREDENTIALS] = ""
    return Directory(env) // expected: jndi-ldap-simple-bind-empty-password
}

fun configured(password: String) {
    val env = Settings<String, String>()
    env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory")
    env.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid")
    env.put(Context.SECURITY_PRINCIPAL, "uid=reader")
    env.put(Context.SECURITY_AUTHENTICATION, "simple")
    env.put(Context.SECURITY_CREDENTIALS, "")
    env[Context.SECURITY_CREDENTIALS] = password
    val context = Directory(env)
}

fun intentional() {
    val env = Settings<String, String>()
    env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory")
    env.put(Context.PROVIDER_URL, "ldap://directory.example.invalid")
    env.put(Context.SECURITY_AUTHENTICATION, "none")
    val context = Directory(env)
}

fun escaped() {
    val env = Settings<String, String>()
    env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory")
    env.put(Context.PROVIDER_URL, "ldap://directory.example.invalid")
    env.put(Context.SECURITY_PRINCIPAL, "uid=reader")
    env.put(Context.SECURITY_AUTHENTICATION, "none")
    configure(env)
    val context = Directory(env)
}
"#;
    let java = r#"import java.util.Hashtable;
import javax.naming.Context;
import javax.naming.directory.InitialDirContext;

class DirectoryJava {
    void emptySimple() throws Exception {
        var env = new Hashtable<String, String>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid");
        env.put(Context.SECURITY_PRINCIPAL, "uid=reader");
        env.put(Context.SECURITY_AUTHENTICATION, "simple");
        env.put(Context.SECURITY_CREDENTIALS, "");
        new InitialDirContext(env); // expected: jndi-ldap-simple-bind-empty-password
    }

    void noCredentialEvidence() throws Exception {
        var env = new Hashtable<String, String>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldaps://directory.example.invalid");
        env.put(Context.SECURITY_PRINCIPAL, "uid=reader");
        env.put(Context.SECURITY_AUTHENTICATION, "simple");
        new InitialDirContext(env);
    }
}
"#;
    let sources = [("DirectoryKotlin.kt", kotlin), ("DirectoryJava.java", java)];
    let findings = scan(&sources, &["DirectoryKotlin.kt", "DirectoryJava.java"]);
    let mut observed: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            if !matches!(
                id,
                "java-jndi-anonymous-bind-with-principal" | "jndi-ldap-simple-bind-empty-password"
            ) {
                return None;
            }
            assert_eq!(finding.related_locations.as_ref().unwrap().len(), 1);
            Some((
                finding.location.path.as_str(),
                finding.location.range.start_line,
                id,
            ))
        })
        .collect();
    observed.sort_unstable();
    let mut expected: Vec<_> = sources
        .into_iter()
        .flat_map(|(path, source)| {
            source.lines().enumerate().filter_map(move |(line, text)| {
                let (_, id) = text.split_once("// expected: ")?;
                Some((path, (line + 1) as u32, id))
            })
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(observed, expected, "{findings:#?}");
}

#[test]
fn constructor_dispatch_reports_resolved_overridable_calls() {
    let source = r#"class Base {
    Base(String value) {
        if (value != null) { this.configure(value); }
        cache();
        metric();
        local();
        Runnable later = () -> configure(value);
        Runnable listener = new Runnable() {
            public void run() { configure(value); }
        };
        new Base(null).configure(value);
        overload(value);
    }

    protected void configure(String value) {}
    private void local() {}
    final void cache() {}
    static void metric() {}
    void overload(String value) {}
    void overload(Object value) {}
}
final class Closed {
    Closed() { configure(); }
    void configure() {}
}
class Parent {
    final void resolve(String key) {}
}
class Child extends Parent {
    Child() { resolve("key"); }
    void resolve(Object key) {}
}
interface Provider {
    default void resolve(String key) {}
}
class Adapter implements Provider {
    Adapter() { resolve("key"); }
    void resolve(Object key) {}
}
"#;
    let found = scan(&[("Base.java", source)], &["Base.java"]);
    let calls: Vec<_> = found
        .iter()
        .map(|item| item.location.snippet.as_str())
        .collect();
    assert_eq!(
        calls,
        [
            "this.configure(value)",
            "overload(value)",
            "resolve(\"key\")"
        ],
        "{found:#?}"
    );
    assert_eq!(
        found[0].source.rule_id.as_deref(),
        Some("java-constructor-calls-overridable-method")
    );
    assert_eq!(found[0].location.snippet, "this.configure(value)");
    assert_eq!(
        found[0].related_locations.as_ref().unwrap()[0].snippet,
        "protected void configure(String value) {}"
    );
}

#[test]
fn outbound_http_calls_in_handlers_keep_the_parent_context() {
    let source = r#"package example
import ctx "context"
import web "net/http"
func proxy(w web.ResponseWriter, req *web.Request) {
    _, _ = web.NewRequest("GET", "https://example.test", nil)
    _, _ = web.NewRequestWithContext(ctx.Background(), "GET", "https://example.test", nil)
    _, _ = web.NewRequestWithContext(req.Context(), "GET", "https://example.test", nil)
    _, _ = web.NewRequestWithContext(ctx.WithoutCancel(req.Context()), "GET", "https://example.test", nil)
    go func() { _, _ = web.NewRequest("GET", "https://example.test", nil) }()
}
func helper() {
    _, _ = web.NewRequest("GET", "https://example.test", nil)
}
"#;
    let found = scan(&[("proxy.go", source)], &["proxy.go"]);
    assert_eq!(found.len(), 2, "{found:#?}");
    for finding in found {
        assert_eq!(
            finding.source.rule_id.as_deref(),
            Some("go-http-handler-discards-request-context")
        );
        assert_eq!(
            finding.related_locations.as_ref().unwrap()[0].snippet,
            "req"
        );
    }
}

#[test]
fn spring_reports_explicitly_unpaged_get_endpoints_with_known_repositories() {
    let source = r#"import org.springframework.data.domain.Pageable;
import org.springframework.data.repository.PagingAndSortingRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController class Endpoint {
    PagingAndSortingRepository<String, Long> rows;
    @GetMapping("/all") Object all() {
        return this.rows.findAll(Pageable.unpaged());
    }
    @GetMapping("/page") Object page(Pageable page) {
        return rows.findAll(page);
    }
    @GetMapping("/inventory") Object unrelated(Inventory rows) {
        return rows.findAll(Pageable.unpaged());
    }
    Object batch() {
        return rows.findAll(Pageable.unpaged());
    }
}
"#;
    let found = scan(&[("Endpoint.java", source)], &["Endpoint.java"]);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        found[0].source.rule_id.as_deref(),
        Some("java-spring-unpaged-repository-endpoint")
    );
    assert_eq!(
        found[0].location.snippet,
        "this.rows.findAll(Pageable.unpaged())"
    );
}

#[test]
fn open_telemetry_span_ownership_tracks_return_paths() {
    let source = r#"package demo
import "context"
import "go.opentelemetry.io/otel"
import oteltrace "go.opentelemetry.io/otel/trace"
func leak(ctx context.Context, tracer oteltrace.Tracer, early bool) {
    _, span := tracer.Start(ctx, "load")
    span.AddEvent("started")
    if early { return }
    span.End()
}
func close(ctx context.Context) {
    _, span := otel.Tracer("demo").Start(ctx, "load")
    defer span.End()
}
func forward(ctx context.Context, tracer oteltrace.Tracer) oteltrace.Span {
    _, span := tracer.Start(ctx, "load")
    return span
}
func other(ctx context.Context, unrelated OtherTracer) {
    _, span := unrelated.Start(ctx, "load")
    span.AddEvent("started")
}
func discard(parent context.Context) context.Context {
    ctx, _ := otel.Tracer("demo").Start(parent, "load")
    return ctx
}
"#;
    let found = scan(&[("trace.go", source)], &["trace.go"]);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_eq!(
        found[0].source.rule_id.as_deref(),
        Some("go-otel-span-not-ended")
    );
    assert_eq!(found[0].location.range.start_line, 6);
    assert_eq!(
        found[0].related_locations.as_ref().unwrap()[0]
            .range
            .start_line,
        8
    );
}

#[test]
fn otel_reports_a_fresh_context_only_when_a_parent_is_available() {
    let repo = tempfile::tempdir().unwrap();
    let path = "trace.go";
    std::fs::write(
        repo.path().join(path),
        r#"
package sample
import (
    ctxpkg "context"
    "go.opentelemetry.io/otel/trace"
)
func incoming(parent ctxpkg.Context, tracer trace.Tracer) {
    _, span := tracer.Start(ctxpkg.Background(), "child")
    defer span.End()
}
func preserved(parent ctxpkg.Context, tracer trace.Tracer) {
    _, span := tracer.Start(parent, "child")
    defer span.End()
}
func root(tracer trace.Tracer) {
    _, span := tracer.Start(ctxpkg.Background(), "root")
    defer span.End()
}
"#,
    )
    .unwrap();
    let findings = autoreview_core::run_framework_checks(repo.path(), &[path.into()]);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].source.rule_id.as_deref(),
        Some("go-otel-span-discards-parent-context")
    );
    assert_eq!(findings[0].location.snippet, "ctxpkg.Background()");
    assert_eq!(
        findings[0].related_locations.as_ref().unwrap()[0].snippet,
        "parent"
    );
}

#[test]
fn open_telemetry_scopes_must_have_an_owner() {
    let source = r#"import io.opentelemetry.api.trace.Span;
import io.opentelemetry.context.Context;
class Example {
    void leak(Span span) {
        span.makeCurrent();
    }
    void leakCurrent() {
        Context.current().makeCurrent();
    }
    void scoped(Span span) {
        try (var scope = span.makeCurrent()) { work(); }
    }
    void unrelated(Other span) {
        span.makeCurrent();
    }
    void local() {
        Span span = Span.current();
        span.makeCurrent();
    }
}
"#;
    let found = scan(&[("Example.java", source)], &["Example.java"]);
    let lines: Vec<_> = found
        .iter()
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(lines, [5, 8, 18], "{found:#?}");
}

#[test]
fn go_cancellation_follows_branch_exits_and_package_local_helpers() {
    let callers = r#"package demo
import "context"
func branch(parent context.Context, stop bool) {
    _, cancel := newContext(parent)
    if stop { return }
    cleanup(cancel)
}
func deferred(parent context.Context) {
    _, cancel := newContext(parent)
    defer cleanup(cancel)
}
func returned(parent context.Context) (context.Context, context.CancelFunc) {
    ctx, cancel := newContext(parent)
    return ctx, cancel
}
func partial(parent context.Context, stop bool) {
    _, cancel := newContext(parent)
    conditionalCleanup(cancel, stop)
}
func safeBranches(parent context.Context, stop bool) {
    _, cancel := context.WithCancel(parent)
    if stop { cancel(); return } else { defer cancel() }
}
func externalTransfer(parent context.Context) {
    _, cancel := newContext(parent)
    acceptOwnership(cancel)
}
"#;
    let helpers = r#"package demo
import stdctx "context"
func newContext(parent stdctx.Context) (stdctx.Context, stdctx.CancelFunc) {
    return stdctx.WithCancel(parent)
}
func cleanup(cancel stdctx.CancelFunc) { finish(cancel) }
func conditionalCleanup(cancel stdctx.CancelFunc, stop bool) {
    conditionalFinish(cancel, stop)
}
"#;
    let leaf = r#"package demo
import "context"
func finish(cancel context.CancelFunc) { defer cancel() }
func conditionalFinish(cancel context.CancelFunc, stop bool) {
    if stop { cancel() }
}
"#;
    let files = [
        ("service/callers.go", callers),
        ("service/helpers.go", helpers),
        ("service/leaf.go", leaf),
    ];
    let found = scan(&files, &["service/callers.go"]);
    let lines: Vec<_> = found
        .iter()
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(lines, [4, 17], "{found:#?}");
    assert!(
        found
            .iter()
            .all(|finding| finding.source.rule_id.as_deref()
                == Some("go-context-cancel-on-all-paths"))
    );
    let helper_change = scan(&files, &["service/leaf.go"]);
    assert!(helper_change
        .iter()
        .any(|finding| finding.location.path == "service/callers.go"
            && finding
                .related_locations
                .as_ref()
                .unwrap()
                .iter()
                .any(|site| site.path == "service/leaf.go")));
}

#[test]
fn spring_reports_only_resolved_same_instance_calls_in_ordinary_proxy_usage() {
    let java = r#"import org.springframework.transaction.annotation.Transactional;
class Service {
    public void orchestrate(Service other) {
        this.save();
        save();
        other.save();
        overloaded(1);
        direct();
    }
    @Transactional public void save() {}
    @Transactional public void overloaded(int value) {}
    public void overloaded(String value) {}
    @Transactional private void direct() {}
    @Transactional public void existingTransaction() { save(); }
}
"#;
    let found = scan(&[("Service.java", java)], &["Service.java"]);
    let lines: Vec<_> = found
        .iter()
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(lines, [4, 5, 7], "{found:#?}");
    let woven = format!(
        "import org.springframework.transaction.annotation.EnableTransactionManagement;\n{java}\n@EnableTransactionManagement(mode = AdviceMode.ASPECTJ) class Config {{}}"
    );
    assert!(scan(&[("Service.java", &woven)], &["Service.java"]).is_empty());
}

fn cross_file_evidence(findings: &[autoreview_schema::AgentFinding]) -> Vec<(&str, &str)> {
    findings
        .iter()
        .map(|finding| {
            let target = &finding.related_locations.as_ref().unwrap()[0];
            (finding.location.snippet.as_str(), target.path.as_str())
        })
        .collect()
}

#[test]
fn constructor_resolves_inherited_protected_methods_and_interface_defaults() {
    let base = r#"package parents;
public class Parent {
    protected void prepare(String task) {}
    protected final void prepare(Object task) {}
    protected final void fixed() {}
    void packageOnly() {}
    private void hidden() {}
}
"#;
    let contract = r#"package parents;
public interface Contract {
    default void check() {}
}
"#;
    let child = r#"package app;
import parents.Parent;
import parents.Contract;
public class Child extends Parent implements Contract {
    Child(String task) {
        prepare(task);
        this.prepare((Object) task);
        super.prepare(task);
        fixed();
        check();
        checkDeferred(() -> check());
    }
    private void checkDeferred(Runnable later) {}
}
"#;
    let found = scan(
        &[
            ("parents/Parent.java", base),
            ("parents/Contract.java", contract),
            ("app/Child.java", child),
        ],
        &["app/Child.java"],
    );
    assert_eq!(
        cross_file_evidence(&found),
        [
            ("prepare(task)", "parents/Parent.java"),
            ("check()", "parents/Contract.java")
        ],
        "{found:#?}"
    );
}

#[test]
fn inherited_transaction_resolution_honors_dispatch_and_override_metadata() {
    let parent = r#"package model;
import org.springframework.transaction.annotation.Transactional;
public class BaseService {
    @Transactional public void save(String name) {}
    public void save(Object name) {}
    @Transactional public void inherited() {}
    @Transactional public void overridden() {}
}
"#;
    let api = r#"package model;
import org.springframework.transaction.annotation.Transactional;
public interface TaskApi {
    @Transactional default void refresh() {}
}
"#;
    let worker = r#"package application;
import model.BaseService;
import model.TaskApi;
import org.springframework.transaction.annotation.Transactional;
class Worker extends BaseService implements TaskApi {
    public void run(Worker proxy, String value, Object payload) {
        this.save(value);
        super.save(value);
        save(payload);
        save(null);
        proxy.save(value);
        inherited();
        overridden();
        refresh();
    }
    @Override public void overridden() {}
    @Transactional public void alreadyTransactional() { inherited(); }
}
"#;
    let found = scan(
        &[
            ("model/BaseService.java", parent),
            ("model/TaskApi.java", api),
            ("application/Worker.java", worker),
        ],
        &["application/Worker.java"],
    );
    assert_eq!(
        cross_file_evidence(&found),
        [
            ("this.save(value)", "model/BaseService.java"),
            ("super.save(value)", "model/BaseService.java"),
            ("inherited()", "model/BaseService.java"),
            ("overridden()", "model/BaseService.java"),
            ("refresh()", "model/TaskApi.java"),
        ],
        "{found:#?}"
    );
}

#[test]
fn inherited_lookup_ignores_inaccessible_and_unresolved_candidates() {
    let base = r#"package common;
import org.springframework.transaction.annotation.Transactional;
public class Base {
    @Transactional void checkpoint() {}
    @Transactional private void reset() {}
    @Transactional protected void write(Object value) {}
}
"#;
    let bridge = r#"package unrelated;
public class Bridge extends common.Base {}
"#;
    let child = r#"package common;
import org.springframework.transaction.annotation.Transactional;
class Child extends unrelated.Bridge {
    Child() { reset(); }
    void run() {
        checkpoint();
        write(value());
    }
    private void reset() {}
    private void checkpoint() {}
    protected void write(String text) {}
    String value() { return ""; }
}
class UnknownHierarchy extends vendor.Parent {
    void run() { write("text"); }
    @Transactional void write(Object object) {}
}
"#;
    let found = scan(
        &[
            ("Base.java", base),
            ("Bridge.java", bridge),
            ("Child.java", child),
        ],
        &["Child.java"],
    );
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn hibernate_correlates_typed_results_with_lazy_mapping_and_materialization() {
    let model = r#"package model;
import jakarta.persistence.*;
import java.util.List;
@Entity class Book {
    @OneToMany List<Page> pages;
    @ManyToMany(fetch = FetchType.EAGER) List<Author> authors;
    List<Page> getPages() { return pages; }
    List<Author> getAuthors() { return authors; }
}
"#;
    let app = r#"package app;
import jakarta.persistence.EntityManager;
import java.util.List;
import model.Book;
class App {
    void report(EntityManager em) {
        var books = em.createQuery("select b from Book b", Book.class).getResultList();
        for (Book book : books) {
            print(book.getPages().size());
            print(book.getAuthors().size());
        }
        for (Book book : em.createQuery("select b from Book b join fetch b.pages", Book.class).getResultList()) {
            print(book.getPages().size());
        }
        for (Book book : em.createQuery("from Book", Book.class).getResultList()) {
            var unused = book.getPages();
        }
    }
}
"#;
    let found = scan(
        &[("model/Book.java", model), ("app/App.java", app)],
        &["app/App.java"],
    );
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].location.range.start_line, 9);
    assert_eq!(
        found[0].related_locations.as_ref().unwrap()[0].path,
        "model/Book.java"
    );
    assert_eq!(
        found[0].related_locations.as_ref().unwrap()[1]
            .range
            .start_line,
        7
    );
}

#[test]
fn testify_range_comparison_requires_unmodified_known_slice_and_import() {
    let good = r#"package test
import check "github.com/stretchr/testify/assert"
type Items []int
func test(t interface{}) {
    var values Items
    for i, item := range values {
        switch i { default: check.Equal(t, item, values[i]) }
    }
}
"#;
    let found = scan(&[("slice.go", good)], &["slice.go"]);
    assert_eq!(
        found
            .iter()
            .filter(|item| item.source.rule_id.as_deref()
                == Some("go-testify-range-element-self-comparison"))
            .count(),
        1,
        "{found:#?}"
    );
    for replacement in [
        "values[i] = 3; check.Equal(t, item, values[i])",
        "i++; check.Equal(t, item, values[i])",
        "item = 3; check.Equal(t, item, values[i])",
        "alias := values; alias[i] = 3; check.Equal(t, item, values[i])",
        "modify(&values[i]); check.Equal(t, item, values[i])",
        "item.Mutate(); check.Equal(t, item, values[i])",
        "values[i].Mutate(); check.Equal(t, item, values[i])",
        "check.Equal(t, item, expected[i])",
    ] {
        let bad = good.replace("check.Equal(t, item, values[i])", replacement);
        let found = scan(&[("slice.go", &bad)], &["slice.go"]);
        assert!(
            !found.iter().any(|item| item.source.rule_id.as_deref()
                == Some("go-testify-range-element-self-comparison")),
            "{replacement}: {found:#?}"
        );
    }
    for bad in [
        good.replace("type Items []int", "type Items string"),
        good.replace("github.com/stretchr/testify/assert", "example.test/assert"),
        good.replace("var values Items", "var values Items; check := fake"),
        good.replace("var values Items", "var values Items; values = other"),
        good.replace("var values Items", "var values Items; type Items string"),
    ] {
        let found = scan(&[("slice.go", &bad)], &["slice.go"]);
        assert!(
            !found.iter().any(|item| item.source.rule_id.as_deref()
                == Some("go-testify-range-element-self-comparison")),
            "{found:#?}"
        );
    }
}

#[test]
fn asgi_cors_requires_a_known_app_middleware_and_literal_wildcard_origin() {
    let source = r#"from fastapi import FastAPI as API
from fastapi.middleware.cors import CORSMiddleware as FastCORS
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
app = API()
starlette = Starlette()
public = ["*"]
app.add_middleware(FastCORS, allow_origins=public)
starlette.add_middleware(middleware_class=CORSMiddleware, allow_origins=("https://example.org", "*"))
app.add_middleware(FastCORS, allow_origins=["https://example.org"], allow_headers=["*"])
app.add_middleware(FastCORS, allow_origin_regex=".*")
app.add_middleware(FastCORS, allow_origins=configured_origins())
app.add_middleware(FastCORS, allow_origins=["*"], **settings)
other.add_middleware(FastCORS, allow_origins=["*"])
app.add_middleware(OtherMiddleware, allow_origins=["*"])
def setup(app, FastCORS):
    app.add_middleware(FastCORS, allow_origins=["*"])
def configure():
    origins = ["*"]
    origins.clear()
    app.add_middleware(FastCORS, allow_origins=origins)
"#;
    let findings = scan(&[("application.py", source)], &["application.py"]);
    let lines: Vec<_> = findings
        .into_iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("python-asgi-cors-wildcard-origins")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(lines, [8, 9]);
}

#[test]
fn anthropic_required_budget_is_checked_on_bound_sdk_calls() {
    let js = r#"const SDK = require("@anthropic-ai/sdk");
const client = new SDK();
client.messages.create({model: model, messages: []});
client.messages.create({model: model, messages: [], max_tokens: 64});
client.messages.create({ ...options });
client.messages.create({ [slot]: 64 });
other.messages.create({});
function shadow(client) { client.messages.create({}); }
"#;
    let python = r#"from anthropic import AsyncAnthropic as SDK
client = SDK()
client.messages.create(model=model, messages=[])
client.messages.create(model=model, messages=[], max_tokens=64)
client.messages.create(**options)
other.messages.create()
def shadow(client):
    client.messages.create()
"#;
    let matches = scan(&[("client.js", js), ("client.py", python)], &["client.js", "client.py"]);
    let mut locations: Vec<_> = matches
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("anthropic-messages-missing-max-tokens")
        })
        .map(|finding| (finding.location.path.as_str(), finding.location.range.start_line))
        .collect();
    locations.sort_unstable();
    assert_eq!(locations, [("client.js", 3), ("client.py", 3)]);
}

#[test]
fn python_provider_refusal_rules_require_bound_unchecked_json_consumption() {
    let positive = r#"from anthropic import Anthropic
from openai import OpenAI as ChatClient
from json import loads as parse_json
import json

def anthropic_data():
    client = Anthropic()
    response = client.messages.create(model=model, messages=[], max_tokens=64)
    payload = response.content[0].text
    return parse_json(payload)

def openai_data():
    client = ChatClient()
    response = client.chat.completions.create(model=model, messages=[])
    return json.loads(response.choices[0].message.content)
"#;
    let clean = r#"from anthropic import Anthropic
from openai import OpenAI
import json

def guarded_anthropic():
    client = Anthropic()
    response = client.messages.create(model=model, messages=[], max_tokens=64)
    if response.stop_reason != "end_turn":
        return None
    return json.loads(response.content[0].text)

def guarded_openai():
    client = OpenAI()
    response = client.chat.completions.create(model=model, messages=[])
    if response.choices[0].message.refusal is None:
        return json.loads(response.choices[0].message.content)

def display_only():
    client = OpenAI()
    response = client.chat.completions.create(model=model, messages=[])
    return response.choices[0].message.content

def delegated():
    client = OpenAI()
    response = client.chat.completions.create(model=model, messages=[])
    validate_response(response)
    return json.loads(response.choices[0].message.content)

def guarded_parse_error():
    client = OpenAI()
    response = client.chat.completions.create(model=model, messages=[])
    try:
        return json.loads(response.choices[0].message.content)
    except (TypeError, json.JSONDecodeError):
        return None

def shadowed(client, json):
    response = client.messages.create(model=model, messages=[], max_tokens=64)
    return json.loads(response.content[0].text)

def streamed():
    client = OpenAI()
    response = client.chat.completions.create(model=model, messages=[], stream=True)
    return json.loads(response.choices[0].message.content)
"#;
    let findings = scan(
        &[("positive.py", positive), ("clean.py", clean)],
        &["positive.py", "clean.py"],
    );
    let mut matched: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let rule = finding.source.rule_id.as_deref()?;
            rule.ends_with("-parse-without-refusal-check").then_some((
                rule,
                finding.location.path.as_str(),
                finding.location.range.start_line,
            ))
        })
        .collect();
    matched.sort_unstable();
    assert_eq!(
        matched,
        [
            (
                "python-anthropic-parse-without-refusal-check",
                "positive.py",
                10
            ),
            (
                "python-openai-parse-without-refusal-check",
                "positive.py",
                15
            ),
        ]
    );
}

#[test]
fn node_provider_refusal_rules_require_bound_unchecked_json_consumption() {
    let source = include_str!("../../../docs/semgrep-audit/ai-refusal/javascript.js");
    let findings = scan(&[("application.js", source)], &["application.js"]);
    let mut matched: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let rule = finding.source.rule_id.as_deref()?;
            rule.ends_with("-parse-without-refusal-check")
                .then_some((rule, finding.location.range.start_line))
        })
        .collect();
    matched.sort_unstable();
    assert_eq!(
        matched,
        [
            ("node-anthropic-parse-without-refusal-check", 8),
            ("node-openai-parse-without-refusal-check", 14),
        ],
    );
    let custom_json = format!("JSON.parse = parseOtherFormat;\n{source}");
    let findings = scan(&[("application.js", &custom_json)], &["application.js"]);
    assert!(findings.iter().all(|finding| {
        !finding
            .source
            .rule_id
            .as_deref()
            .is_some_and(|id| id.ends_with("-parse-without-refusal-check"))
    }));
}

#[test]
fn django_json_and_queryset_checks_require_bound_framework_receivers() {
    let workspace = tempfile::tempdir().unwrap();
    let source = r#"from django.http import HttpResponse, JsonResponse
from django.db import models
import json

class Entry(models.Model):
    pass

def reply():
    body = json.dumps({"status": "ready"})
    return HttpResponse(body, content_type="application/json")

def clean():
    body = json.dumps({"status": "ready"})
    return HttpResponse(body, content_type="text/plain")

Entry.objects.filter(active=True).len()
Entry.objects.filter(active=True).count()
unknown.objects.filter().len()
JsonResponse({"status": "ready"})
"#;
    let path = "views.py".to_owned();
    std::fs::write(workspace.path().join(&path), source).unwrap();
    let findings = autoreview_core::run_framework_checks(workspace.path(), &[path]);
    let mut hits: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(
                id,
                "django-manual-json-response" | "django-queryset-nonexistent-len-method"
            )
            .then_some((finding.location.range.start_line, id))
        })
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        [
            (9, "django-manual-json-response"),
            (16, "django-queryset-nonexistent-len-method")
        ]
    );
}

#[test]
fn bound_ai_requests_in_literal_loops_require_an_observable_exit() {
    let directory = tempfile::tempdir().unwrap();
    let source = r#"from openai import OpenAI
from anthropic import Anthropic
client = OpenAI()
assistant = Anthropic()

while True:
    result = client.chat.completions.create(messages=[])
    print(result)

while True:
    result = client.chat.completions.create(messages=[])
    if result:
        break

def once():
    while True:
        result = assistant.messages.create(messages=[])
        return result

while True:
    unbound.chat.completions.create(messages=[])
"#;
    let path = "loop.py".to_owned();
    std::fs::write(directory.path().join(&path), source).unwrap();
    let findings = autoreview_core::run_framework_checks(directory.path(), &[path]);
    let hits: Vec<_> = findings.iter().filter(|finding| {
        finding.source.rule_id.as_deref() == Some("python-ai-sdk-call-in-loop-without-exit")
    }).map(|finding| finding.location.range.start_line).collect();
    assert_eq!(hits, [7]);
}

#[test]
fn bound_gemini_requests_use_the_shared_loop_analysis() {
    let directory = tempfile::tempdir().unwrap();
    let source = r#"from google import genai
import google.generativeai as legacy

model = legacy.GenerativeModel("gemini-2.0-flash")

while True:
    model.generate_content("status")

async def repeated():
    client = genai.Client()
    while True:
        await client.aio.models.generate_content(model="gemini-2.0-flash", contents="status")

while True:
    unrelated.generate_content("status")
"#;
    let path = "gemini.py".to_owned();
    std::fs::write(directory.path().join(&path), source).unwrap();
    let findings = autoreview_core::run_framework_checks(directory.path(), &[path]);
    let hits: Vec<_> = findings.iter().filter(|finding| {
        finding.source.rule_id.as_deref() == Some("python-ai-sdk-call-in-loop-without-exit")
    }).map(|finding| finding.location.range.start_line).collect();
    assert_eq!(hits, [7, 12]);
}

fn assert_rule_markers(source: &str, findings: &[autoreview_schema::AgentFinding], rules: &[&str]) {
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(line, source)| source.ends_with("// report").then_some(line as u32 + 1))
        .collect();
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref().is_some_and(|id| rules.contains(&id)))
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
}

#[test]
fn node_stream_checks_resolve_the_file_api_and_local_chunk() {
    let source = r#"
import { createReadStream as open, createWriteStream } from 'node:fs';
open(path).on('data', chunk => consume(chunk.toString('utf8'))); // report
open(path).on('data', (chunk: Buffer) => { result += chunk.toString(); }); // report
open(path, { encoding: 'utf8' }).on('data', chunk => consume(chunk.toString()));
open(path).setEncoding('utf8').on('data', chunk => consume(chunk.toString()));
open(path).on('data', chunk => consume(another.toString()));
open(path).on('data', chunk => consume(chunk.toString('hex')));
function custom(open) {
    open(path).on('data', chunk => consume(chunk.toString()));
}
function write(chunks: Buffer[]) {
    const sink = createWriteStream(path);
    for (const chunk of chunks) {
        sink.write(chunk); // report
    }
}
function drain(chunks: Buffer[]) {
    const sink = createWriteStream(path);
    for (const chunk of chunks) {
        if (!sink.write(chunk)) awaitDrain(sink);
    }
}
function unrelated(createWriteStream, chunks) {
    const sink = createWriteStream(path);
    for (const chunk of chunks) sink.write(chunk);
}
"#;
    let findings = scan(&[("streams.ts", source)], &["streams.ts"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "javascript-node-stream-decodes-utf8-per-chunk",
            "javascript-node-file-write-loop-ignores-backpressure",
        ],
    );
}

#[test]
fn async_io_checks_follow_the_same_deadline_and_pipeline_result() {
    let source = r#"
import { pipeline as transfer } from 'node:stream/promises';
async function load(url: string) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const response = await fetch(url, { signal: controller.signal });
    clearTimeout(timer);
    return await response.text(); // report
}
async function keepDeadline(url: string) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
        const response = await fetch(url, { signal: controller.signal });
        return await response.text();
    } finally {
        clearTimeout(timer);
    }
}
async function otherTimer(url: string, other: ReturnType<typeof setTimeout>) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const response = await fetch(url, { signal: controller.signal });
    clearTimeout(other);
    return await response.text();
}
async function run(input: Readable, output: Writable) {
    await transfer(input, output).catch(() => {}); // report
    return {ok: true};
}
async function checked(input: Readable, output: Writable) {
    await transfer(input, output);
    return {ok: true};
}
async function recovery(input: Readable, output: Writable) {
    await transfer(input, output).catch(() => {});
    return {queued: true};
}
async function custom(transfer: Function, source: Readable, output: Writable) {
    await transfer(source, output).catch(() => {});
    return {ok: true};
}
"#;
    let findings = scan(&[("async_io.ts", source)], &["async_io.ts"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "javascript-fetch-clears-deadline-before-body-read",
            "javascript-node-pipeline-error-reports-success",
        ],
    );
}

#[test]
fn js_loop_checks_require_exact_buffer_and_set_identities() {
    let source = r#"
import { Buffer as Bytes } from 'node:buffer';
function pack(chunks: Bytes[]) {
    let body = Bytes.alloc(0);
    for (const chunk of chunks) {
        body = Bytes.concat([body, chunk]); // report
    }
    return body;
}
function once(chunks: Bytes[]) {
    return Bytes.concat(chunks);
}
function otherPrefix(chunks: Bytes[], prefix: Bytes) {
    let body = Bytes.alloc(0);
    for (const chunk of chunks) {
        body = Bytes.concat([prefix, chunk]);
    }
    return body;
}
function shadowedBuffer(Bytes: typeof Buffer, chunks: Buffer[]) {
    let body = Bytes.alloc(0);
    for (const chunk of chunks) {
        body = Bytes.concat([body, chunk]);
    }
    return body;
}
function tags(values: string[]) {
    for (const key of values) {
        if (new Set(['ready', 'done']).has(key)) record(key); // report
    }
}
function cached(values: string[]) {
    const allowed = new Set(['ready', 'done']);
    for (const key of values) {
        if (allowed.has(key)) record(key);
    }
}
function changing(values: string[]) {
    for (const key of values) {
        if (new Set(['ready', current()]).has(key)) record(key);
    }
}
function shadowedSet(Set: typeof globalThis.Set, values: string[]) {
    for (const key of values) {
        if (new Set(['ready', 'done']).has(key)) record(key);
    }
}
"#;
    let findings = scan(&[("loop-work.ts", source)], &["loop-work.ts"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "javascript-node-concat-recopies-growing-buffer",
            "javascript-loop-rebuilds-literal-membership-set",
        ],
    );
}

#[test]
fn browser_lifecycle_checks_requires_the_same_url_binding_and_signal() {
    let source = r#"
function replace(blob: Blob, next: Blob) {
    let url = URL.createObjectURL(blob);
    url = URL.createObjectURL(next);
    URL.revokeObjectURL(url); // report
}
function preserved(blob: Blob, next: Blob) {
    let url = URL.createObjectURL(blob);
    const previous = url;
    url = URL.createObjectURL(next);
    URL.revokeObjectURL(previous);
    URL.revokeObjectURL(url);
}
function custom(URL: typeof globalThis.URL, blob: Blob, next: Blob) {
    let url = URL.createObjectURL(blob);
    url = URL.createObjectURL(next);
    URL.revokeObjectURL(url);
}
function install() {
    const controller = new AbortController();
    const signal = controller.signal;
    signal.addEventListener('abort', () => observe());
    signal.removeEventListener('abort', () => observe()); // report
    return controller;
}
function removed() {
    const controller = new AbortController();
    const signal = controller.signal;
    const callback = () => observe();
    signal.addEventListener('abort', callback);
    signal.removeEventListener('abort', callback);
    return controller;
}
function different(other: AbortSignal) {
    const controller = new AbortController();
    const signal = controller.signal;
    signal.addEventListener('abort', () => observe());
    other.removeEventListener('abort', () => observe());
    return controller;
}
function customSignal(AbortController: typeof globalThis.AbortController) {
    const controller = new AbortController();
    const signal = controller.signal;
    signal.addEventListener('abort', () => observe());
    signal.removeEventListener('abort', () => observe());
}
"#;
    let findings = scan(
        &[("browser-lifecycle.ts", source)],
        &["browser-lifecycle.ts"],
    );
    assert_rule_markers(
        source,
        &findings,
        &[
            "javascript-object-url-overwritten-before-revocation",
            "javascript-abort-listener-cleanup-uses-new-callback",
        ],
    );
}

#[test]
fn node_boundary_checks_follow_credentials_and_owned_race_timer() {
    let source = r#"
import { env as runtime } from 'node:process';
import { log as report } from 'node:console';
import { setTimeout as queueTimeout } from 'node:timers';
function emit() {
    const credential = runtime.GITHUB_TOKEN;
    report('provider connected', credential); // report
    report('provider known', Boolean(credential));
    report(runtime.LOG_LEVEL);
}
function shadow(report: (...args: unknown[]) => void) {
    report(runtime.GITHUB_TOKEN);
}
function other(runtime: Record<string, string>) {
    report(runtime.GITHUB_TOKEN);
}
function download(url: string) {
    return Promise.race([fetch(url), new Promise((resolve, reject) => {
        queueTimeout(() => reject(new Error('deadline expired')), 250); // report
    })]);
}
function kept(url: string) {
    let timer: ReturnType<typeof queueTimeout>;
    const timeout = new Promise((resolve, reject) => {
        timer = queueTimeout(() => reject(new Error('deadline expired')), 250);
    });
    return Promise.race([fetch(url), timeout]).finally(() => clearTimeout(timer));
}
function custom(url: string, queueTimeout: typeof globalThis.setTimeout) {
    return Promise.race([fetch(url), new Promise((resolve, reject) => {
        queueTimeout(() => reject(new Error('deadline expired')), 250);
    })]);
}
"#;
    let findings = scan(&[("node-boundaries.ts", source)], &["node-boundaries.ts"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "javascript-node-console-logs-environment-credential",
            "javascript-node-fetch-race-discards-timeout-handle",
        ],
    );
    let finding = findings
        .iter()
        .find(|finding| {
            finding.source.rule_id.as_deref()
                == Some("javascript-node-console-logs-environment-credential")
        })
        .unwrap();
    assert!(!format!("{finding:#?}").contains("provider connected"));
    assert!(!format!("{finding:#?}").contains("GITHUB_TOKEN"));
}

#[test]
fn async_scheduling_checks_prove_the_limiter_and_forced_exit_apis() {
    let source = r#"
import cap from 'p-limit';
import { Worker as Job } from 'node:worker_threads';
import { exit as stop } from 'node:process';
const gate = cap(2);
function eager(url: string) {
    const request = fetch(url);
    return gate(() => request); // report
}
function deferred(url: string) {
    return gate(() => fetch(url));
}
function shadowed(url: string, gate: (fn: Function) => unknown) {
    const request = fetch(url);
    return gate(() => request);
}
function different(url: string, other: Promise<Response>) {
    const request = fetch(url);
    return gate(() => other);
}
function forced(path: string) {
    const worker = new Job(path);
    void worker.terminate();
    stop(0); // report
}
async function settled(path: string) {
    const worker = new Job(path);
    await worker.terminate();
    stop(0);
}
function shadowedExit(path: string, stop: (code: number) => void) {
    const worker = new Job(path);
    void worker.terminate();
    stop(0);
}
function otherWorker(path: string, other: Job) {
    const worker = new Job(path);
    void other.terminate();
    stop(0);
}
"#;
    let findings = scan(&[("scheduling.ts", source)], &["scheduling.ts"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "javascript-p-limit-wraps-started-fetch",
            "javascript-node-exits-before-worker-termination",
        ],
    );
}

#[test]
fn node_io_checks_prove_the_decoded_limit_and_file_response_boundaries() {
    let source = r#"
import { readFileSync as read, createWriteStream } from 'node:fs';
import { createServer as serve } from 'node:http';
import { gunzipSync as decode } from 'node:zlib';
function unpack(path: string) {
    const bytes = read(path);
    if (bytes.byteLength > 1024) throw new RangeError('input budget');
    return decode(bytes); // report
}
function capped(path: string) {
    const bytes = read(path);
    if (bytes.byteLength > 1024) throw new RangeError('input budget');
    return decode(bytes, { maxOutputLength: 4096 });
}
function different(path: string, other: Buffer) {
    const bytes = read(path);
    if (other.byteLength > 1024) throw new RangeError('input budget');
    return decode(bytes);
}
function custom(path: string, decode: (bytes: Buffer) => Buffer) {
    const bytes = read(path);
    if (bytes.byteLength > 1024) throw new RangeError('input budget');
    return decode(bytes);
}
serve((req, res) => {
    const file = createWriteStream(path);
    file.end(payload);
    res.writeHead(201);
    res.end('Saved'); // report
});
serve(async (req, res) => {
    const file = createWriteStream(path);
    file.end(payload);
    await finished(file);
    res.writeHead(201);
    res.end('Saved');
});
serve((req, res) => {
    const file = createWriteStream(path);
    file.end(payload);
    res.writeHead(202);
    res.end('Scheduled');
});
serve((req, res) => {
    const file = createWriteStream(path);
    file.end(payload);
    res.writeHead(201);
    other.end('Saved');
});
"#;
    let findings = scan(&[("node-io.ts", source)], &["node-io.ts"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "javascript-node-compressed-limit-leaves-decoded-output-uncapped",
            "javascript-node-http-success-before-file-write-finishes",
        ],
    );
}

#[test]
fn jdbc_result_rules_require_the_same_result_or_statement() {
    let source = r#"
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
class Example {
    Integer read(ResultSet rs) throws SQLException {
        int amount = rs.getInt("amount");
        String label = rs.getString("label");
        return rs.wasNull() ? null : amount; // report
    }
    Integer current(ResultSet rs) throws SQLException {
        int amount = rs.getInt("amount");
        return rs.wasNull() ? null : amount;
    }
    Integer independent(ResultSet rs, ResultSet other) throws SQLException {
        int amount = rs.getInt("amount");
        String label = other.getString("label");
        return rs.wasNull() ? null : amount;
    }
    boolean reused(Statement stmt, String query) throws SQLException {
        ResultSet first = stmt.executeQuery(query);
        stmt.executeQuery(query);
        return first.next(); // report
    }
    boolean separate(Statement stmt, Statement other, String query) throws SQLException {
        ResultSet first = stmt.executeQuery(query);
        other.executeQuery(query);
        return first.next();
    }
    boolean reassignedInArgument(Statement stmt, Statement other, String query) throws SQLException {
        ResultSet first = stmt.executeQuery((stmt = other).toString());
        stmt.executeQuery(query);
        return first.next();
    }
    Integer invalidColumn(ResultSet rs) throws SQLException {
        int amount = rs.getInt(0);
        String label = rs.getString(1);
        return rs.wasNull() ? null : amount;
    }
}
class Homonym {
    interface ResultSet {
        int getInt(String key);
        String getString(String key);
        boolean wasNull();
    }
    Integer read(ResultSet rs) {
        int amount = rs.getInt("amount");
        String label = rs.getString("label");
        return rs.wasNull() ? null : amount;
    }
}
"#;
    let findings = scan(&[("Example.java", source)], &["Example.java"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "java-jdbc-was-null-checks-later-column",
            "java-jdbc-statement-reexecution-closes-result",
        ],
    );
}

#[test]
fn kotlin_jdbc_rules_require_explicit_jdbc_types_and_same_bindings() {
    let source = r#"
import java.sql.ResultSet as Rows
import java.sql.PreparedStatement as Query
fun amount(rows: Rows): Int? {
    val value = rows.getInt("amount")
    val label = rows.getString("label")
    return if (rows.wasNull()) null else value // report
}
fun current(rows: Rows): Int? {
    val value = rows.getInt("amount")
    return if (rows.wasNull()) null else value
}
fun independent(rows: Rows, other: Rows): Int? {
    val value = rows.getInt("amount")
    val label = other.getString("label")
    return if (rows.wasNull()) null else value
}
fun sameColumn(rows: Rows): Int? {
    val value = rows.getInt("amount")
    val text = rows.getString("AMOUNT")
    return if (rows.wasNull()) null else value
}
fun reexecute(stmt: Query): Boolean {
    val first = stmt.executeQuery()
    stmt.executeQuery()
    return first.next() // report
}
fun independent(stmt: Query, other: Query): Boolean {
    val first: Rows = stmt.executeQuery()
    other.executeQuery()
    return first.next()
}
fun shadowed(stmt: Query, other: Query): Boolean {
    val stmt = other
    val first: Rows = stmt.executeQuery()
    stmt.executeQuery()
    return first.next()
}
fun Query.executeQuery(useCache: Boolean): Rows = TODO()
fun extension(stmt: Query): Boolean {
    val first: Rows = stmt.executeQuery()
    stmt.executeQuery(true)
    return first.next()
}
interface CustomRows {
    fun getInt(name: String): Int
    fun getString(name: String): String
    fun wasNull(): Boolean
}
fun homonym(rows: CustomRows): Int? {
    val value = rows.getInt("amount")
    val label = rows.getString("label")
    return if (rows.wasNull()) null else value
}
"#;
    let findings = scan(&[("Jdbc.kt", source)], &["Jdbc.kt"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "kotlin-jdbc-was-null-checks-later-column",
            "kotlin-jdbc-statement-reexecution-closes-result",
        ],
    );
}

#[test]
fn java_nio_partial_write_requires_pending_data_on_the_same_buffer() {
    let source = r#"
import java.nio.ByteBuffer;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.io.IOException;
class Transfer {
    void resupply(ReadableByteChannel in, WritableByteChannel out, ByteBuffer buffer)
            throws IOException {
        buffer.flip();
        out.write(buffer);
        if (buffer.hasRemaining()) {
            buffer.clear(); // report
            in.read(buffer);
        }
    }

    void keepPending(ReadableByteChannel in, WritableByteChannel out, ByteBuffer buffer)
            throws IOException {
        buffer.flip();
        out.write(buffer);
        if (buffer.hasRemaining()) {
            buffer.compact();
            in.read(buffer);
        }
    }

    void keepOther(ReadableByteChannel in, WritableByteChannel out, ByteBuffer buffer,
                   ByteBuffer scratch) throws IOException {
        buffer.flip();
        out.write(buffer);
        if (buffer.hasRemaining()) {
            scratch.clear();
            in.read(scratch);
        }
    }

    void drain(ReadableByteChannel in, WritableByteChannel out, ByteBuffer buffer)
            throws IOException {
        buffer.flip();
        out.write(buffer);
        if (!buffer.hasRemaining()) {
            buffer.clear();
            in.read(buffer);
        }
    }

    void unrelated(ReadableByteChannel in, CustomChannel out, ByteBuffer buffer)
            throws IOException {
        buffer.flip();
        out.write(buffer);
        if (buffer.hasRemaining()) {
            buffer.clear();
            in.read(buffer);
        }
    }
    interface CustomChannel {
        int write(ByteBuffer buffer);
    }
}
"#;
    let findings = scan(&[("Transfer.java", source)], &["Transfer.java"]);
    let rules = ["java-nio-clears-buffer-after-partial-write"];
    assert_rule_markers(source, &findings, &rules);
    let finding = findings
        .iter()
        .find(|finding| finding.source.rule_id.as_deref() == Some(rules[0]))
        .unwrap();
    let related = finding.related_locations.as_ref().unwrap();
    for expected in [9, 10, 11, 13] {
        assert!(related.iter().any(|location| location.range.start_line == expected));
    }
}

#[test]
fn httpclient_streaming_body_must_reach_cleanup_on_the_error_path() {
    let source = r#"
import java.io.InputStream;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
class Download {
    byte[] direct(HttpClient client, HttpRequest request) throws Exception {
        HttpResponse<InputStream> response = client.send(request, BodyHandlers.ofInputStream());
        if (response.statusCode() >= 400) {
            return null; // report
        }
        try (InputStream body = response.body()) {
            return body.readAllBytes();
        }
    }

    byte[] nestedFactory(HttpClient client, HttpRequest request) throws Exception {
        HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        if (400 <= response.statusCode()) return null; // report
        try (InputStream body = response.body()) {
            return body.readAllBytes();
        }
    }

    byte[] closeOnError(HttpClient client, HttpRequest request) throws Exception {
        HttpResponse<InputStream> response = client.send(request, BodyHandlers.ofInputStream());
        if (response.statusCode() >= 400) {
            response.body().close();
            return null;
        }
        try (InputStream body = response.body()) {
            return body.readAllBytes();
        }
    }

    byte[] ownBeforeStatus(HttpClient client, HttpRequest request) throws Exception {
        HttpResponse<InputStream> response = client.send(request, BodyHandlers.ofInputStream());
        try (InputStream body = response.body()) {
            if (response.statusCode() >= 400) return null;
            return body.readAllBytes();
        }
    }

    byte[] anotherStatus(HttpClient client, HttpRequest request, HttpResponse<InputStream> other)
            throws Exception {
        HttpResponse<InputStream> response = client.send(request, BodyHandlers.ofInputStream());
        if (other.statusCode() >= 400) return null;
        try (InputStream body = response.body()) {
            return body.readAllBytes();
        }
    }

    byte[] buffered(HttpClient client, HttpRequest request) throws Exception {
        HttpResponse<byte[]> response = client.send(request, BodyHandlers.ofByteArray());
        if (response.statusCode() >= 400) return null;
        return response.body();
    }
}
"#;
    let findings = scan(&[("Download.java", source)], &["Download.java"]);
    assert_rule_markers(source, &findings, &["java-httpclient-status-path-abandons-body"]);
}

#[test]
fn completable_future_cancel_does_not_end_the_bound_stream_supplier() {
    let source = r#"
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;
class Lines {
    void early(Path path) throws Exception {
        Stream<String> lines = Files.lines(path);
        CompletableFuture<Long> result = CompletableFuture.supplyAsync(lines::count);
        result.cancel(true);
        lines.close(); // report
    }

    void earlyInsideScope(Path path) throws Exception {
        try (Stream<String> lines = Files.lines(path)) {
            CompletableFuture<Long> result = CompletableFuture.supplyAsync(lines::count);
            result.cancel(false);
            lines.close(); // report
        }
    }

    void completed(Path path) throws Exception {
        Stream<String> lines = Files.lines(path);
        CompletableFuture<Long> result = CompletableFuture.supplyAsync(lines::count);
        result.join();
        result.cancel(true);
        lines.close();
    }

    void differentFuture(Path path, CompletableFuture<Long> other) throws Exception {
        Stream<String> lines = Files.lines(path);
        CompletableFuture<Long> result = CompletableFuture.supplyAsync(lines::count);
        other.cancel(true);
        lines.close();
    }

    void differentResource(Path path, Stream<String> other) throws Exception {
        Stream<String> lines = Files.lines(path);
        CompletableFuture<Long> result = CompletableFuture.supplyAsync(other::count);
        result.cancel(true);
        lines.close();
    }

    void directExecutor(Path path) throws Exception {
        Stream<String> lines = Files.lines(path);
        CompletableFuture<Long> result = CompletableFuture.supplyAsync(lines::count, Runnable::run);
        result.cancel(true);
        lines.close();
    }

    void inMemory() throws Exception {
        Stream<String> lines = Stream.of("text");
        CompletableFuture<Long> result = CompletableFuture.supplyAsync(lines::count);
        result.cancel(true);
        lines.close();
    }
}
"#;
    let findings = scan(&[("Lines.java", source)], &["Lines.java"]);
    assert_rule_markers(
        source,
        &findings,
        &["java-completable-future-cancel-closes-active-resource"],
    );
}

#[test]
fn kotlin_coroutine_ownership_checks_require_the_context_and_same_bindings() {
    let source = r#"
import java.beans.PropertyChangeListener
import java.beans.PropertyChangeSupport
import java.nio.file.Files
import java.nio.file.Path
import kotlin.collections.MutableList
import kotlin.io.use
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.withTimeout as deadline

suspend fun read(path: Path): ByteArray {
    val stream = deadline(1000) { Files.newInputStream(path) } // report
    return stream.use { it.readBytes() }
}
suspend fun readWithin(path: Path): ByteArray {
    return deadline(1000) { Files.newInputStream(path).use { it.readBytes() } }
}
suspend fun noAcquisition(path: Path) {
    val stream = deadline(0) { Files.newInputStream(path) }
    stream.close()
}
fun add(flow: MutableStateFlow<MutableList<String>>) {
    val values = flow.value
    values.add("value")
    flow.value = values // report
}
fun copy(flow: MutableStateFlow<MutableList<String>>) {
    val values = flow.value.toMutableList()
    values.add("value")
    flow.value = values
}
fun different(flow: MutableStateFlow<MutableList<String>>, other: MutableStateFlow<MutableList<String>>) {
    val values = flow.value
    values.add("value")
    other.value = values
}
fun updates(listener: PropertyChangeListener): Flow<Unit> = callbackFlow {
    val first = PropertyChangeSupport(Any())
    val other = PropertyChangeSupport(Any())
    first.addPropertyChangeListener(listener)
    awaitClose { other.removePropertyChangeListener(listener) } // report
}
fun matching(listener: PropertyChangeListener): Flow<Unit> = callbackFlow {
    val first = PropertyChangeSupport(Any())
    val other = PropertyChangeSupport(Any())
    first.addPropertyChangeListener(listener)
    awaitClose { first.removePropertyChangeListener(listener) }
}
fun alias(listener: PropertyChangeListener): Flow<Unit> = callbackFlow {
    val first = PropertyChangeSupport(Any())
    val other = first
    first.addPropertyChangeListener(listener)
    awaitClose { other.removePropertyChangeListener(listener) }
}
"#;
    let findings = scan(&[("Ownership.kt", source)], &["Ownership.kt"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "kotlin-timeout-resource-ownership-gap",
            "kotlin-stateflow-republishes-mutated-list",
            "kotlin-callback-flow-cleans-up-different-listener-owner",
        ],
    );
}

#[test]
fn java_decompression_checks_which_side_of_the_decoder_is_bounded() {
    let source = r#"
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;
class Decode {
    byte[] gzip(InputStream wire, int encodedCap) throws Exception {
        try (GZIPInputStream decoded = new GZIPInputStream(new ByteArrayInputStream(wire.readNBytes(encodedCap)))) {
            return decoded.readAllBytes(); // report
        }
    }
    byte[] deflate(InputStream wire) throws Exception {
        try (InflaterInputStream decoded = new InflaterInputStream(new ByteArrayInputStream(wire.readNBytes(2048)))) {
            return decoded.readAllBytes(); // report
        }
    }
    byte[] bounded(InputStream wire, int encodedCap, int decodedCap) throws Exception {
        try (GZIPInputStream decoded = new GZIPInputStream(new ByteArrayInputStream(wire.readNBytes(encodedCap)))) {
            return decoded.readNBytes(decodedCap);
        }
    }
    byte[] distinct(InputStream wire, InputStream other) throws Exception {
        try (GZIPInputStream decoded = new GZIPInputStream(new ByteArrayInputStream(wire.readNBytes(2048)))) {
            return other.readAllBytes();
        }
    }
    byte[] limitedToEmpty(InputStream wire) throws Exception {
        try (GZIPInputStream decoded = new GZIPInputStream(new ByteArrayInputStream(wire.readNBytes(0)))) {
            return decoded.readAllBytes();
        }
    }
}
"#;
    let findings = scan(&[("Decode.java", source)], &["Decode.java"]);
    assert_rule_markers(
        source,
        &findings,
        &["java-encoded-input-limit-leaves-decoded-bytes-uncapped"],
    );
}

#[test]
fn java_async_write_keeps_the_submitted_buffer_view_live_until_completion() {
    let source = r#"
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousFileChannel;
import java.util.concurrent.Future;
class Write {
    void partial(AsynchronousFileChannel file, ByteBuffer buffer) {
        Future<Integer> pending = file.write(buffer.slice(), 0L);
        if (!pending.isDone()) {
            buffer.put((byte) 1); // report
        }
    }
    void duplicate(AsynchronousFileChannel file, ByteBuffer buffer) {
        Future<Integer> pending = file.write(buffer.asReadOnlyBuffer(), 0L);
        if (!pending.isDone()) buffer.put((byte) 1); // report
    }
    void separate(AsynchronousFileChannel file, ByteBuffer buffer, ByteBuffer other) {
        Future<Integer> pending = file.write(other.slice(), 0L);
        if (!pending.isDone()) {
            buffer.put((byte) 1);
        }
    }
    void completed(AsynchronousFileChannel file, ByteBuffer buffer) {
        Future<Integer> pending = file.write(buffer.slice(), 0L);
        if (pending.isDone()) {
            buffer.put((byte) 1);
        }
    }
    void clearIsNotWrite(AsynchronousFileChannel file, ByteBuffer buffer) {
        Future<Integer> pending = file.write(buffer.slice(), 0L);
        if (!pending.isDone()) {
            buffer.clear();
        }
    }
}
"#;
    let findings = scan(&[("Write.java", source)], &["Write.java"]);
    assert_rule_markers(
        source,
        &findings,
        &["java-async-channel-write-shares-reused-buffer"],
    );
}

#[test]
fn new_framework_contracts_check_the_same_webflux_buffer() {
    let source = r#"
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.core.io.buffer.NettyDataBufferFactory;
import org.springframework.http.server.reactive.ServerHttpResponse;
import reactor.core.publisher.Mono;
class Replies {
    Mono<Void> early(NettyDataBufferFactory factory, ServerHttpResponse response) {
        var buffer = factory.allocateBuffer(16);
        DataBufferUtils.release(buffer);
        return response.writeWith(Mono.just(buffer)); // report
    }
    Mono<Void> reregistered(NettyDataBufferFactory factory, ServerHttpResponse response) {
        var buffer = factory.allocateBuffer(16);
        return response.writeWith(Mono.just(buffer));
    }
    Mono<Void> distinct(NettyDataBufferFactory factory, ServerHttpResponse response) {
        var a = factory.allocateBuffer(16);
        var b = factory.allocateBuffer(16);
        DataBufferUtils.release(a);
        return response.writeWith(Mono.just(b));
    }
    Mono<Void> unknown(CustomFactory factory, ServerHttpResponse response) {
        var buffer = factory.allocateBuffer(16);
        DataBufferUtils.release(buffer);
        return response.writeWith(Mono.just(buffer));
    }
}
"#;
    let findings = scan(&[("Replies.java", source)], &["Replies.java"]);
    assert_rule_markers(source, &findings, &["java-webflux-releases-response-buffer-before-write"]);
}

#[test]
fn new_framework_contracts_check_kotlin_flow_effects() {
    let source = r#"
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

fun startup(): MutableSharedFlow<Int> {
    val events: MutableSharedFlow<Int> = MutableSharedFlow()
    kotlin.check(events.tryEmit(1)) // report
    return events
}
fun replay(): MutableSharedFlow<Int> {
    val events: MutableSharedFlow<Int> = MutableSharedFlow(1)
    kotlin.check(events.tryEmit(1))
    return events
}
fun custom(): CustomFlow {
    val events = CustomFlow()
    kotlin.check(events.tryEmit(1))
    return events
}
fun duplicated(value: MutableStateFlow<Int>, path: Path) {
    value.update { // report
        Files.writeString(path, "event", StandardOpenOption.APPEND)
        it + 1
    }
}
fun pure(value: MutableStateFlow<Int>, path: Path) {
    value.update { it + 1 }
    Files.writeString(path, "event", StandardOpenOption.APPEND)
}
fun unknown(value: OtherStateFlow, path: Path) {
    value.update {
        Files.writeString(path, "event", StandardOpenOption.APPEND)
        it + 1
    }
}
"#;
    let findings = scan(&[("Effects.kt", source)], &["Effects.kt"]);
    assert_rule_markers(source, &findings, &["kotlin-shared-flow-confirms-unobserved-startup-event", "kotlin-state-flow-update-repeats-file-append"]);
}

#[test]
fn new_framework_contracts_check_go_stream_batch_and_reconcile() {
    let source = r#"
package sample
import (
    "context"
    "errors"
    "time"
    grpc "google.golang.org/grpc"
    "github.com/jackc/pgx/v5"
    ctrl "sigs.k8s.io/controller-runtime"
)
func half(ctx context.Context, conn *grpc.ClientConn, desc *grpc.StreamDesc, name string) error {
    stream, err := conn.NewStream(ctx, desc, name)
    if err != nil { return err }
    return stream.CloseSend() // report
}
func consume(ctx context.Context, conn *grpc.ClientConn, desc *grpc.StreamDesc, name string, reply any) error {
    stream, err := conn.NewStream(ctx, desc, name)
    if err != nil { return err }
    if err := stream.CloseSend(); err != nil { return err }
    return stream.RecvMsg(reply)
}
func notGRPC(ctx context.Context, conn *CustomConn, desc *grpc.StreamDesc, name string) error {
    stream, err := conn.NewStream(ctx, desc, name)
    if err != nil { return err }
    return stream.CloseSend()
}
func busy(ctx context.Context, conn *pgx.Conn, work *pgx.Batch) error {
    batch := conn.SendBatch(ctx, work)
    _, err := conn.Exec(ctx, "select 1") // report
    return errors.Join(err, batch.Close())
}
func separable(ctx context.Context, conn *pgx.Conn, work *pgx.Batch) error {
    batch := conn.SendBatch(ctx, work)
    if err := batch.Close(); err != nil { return err }
    _, err := conn.Exec(ctx, "select 1")
    return err
}
func unknown(ctx context.Context, conn *CustomConn, work *pgx.Batch) error {
    batch := conn.SendBatch(ctx, work)
    _, err := conn.Exec(ctx, "select 1")
    return errors.Join(err, batch.Close())
}
func (bad Controller) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
    return ctrl.Result{RequeueAfter: time.Second}, errors.New("retry") // report
}
func (good Timer) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
    return ctrl.Result{RequeueAfter: time.Second}, nil
}
func (unknown Other) Reconcile(ctx context.Context, req MyRequest) (MyResult, error) {
    return MyResult{RequeueAfter: time.Second}, errors.New("retry")
}
"#;
    let findings = scan(&[("effects.go", source)], &["effects.go"]);
    assert_rule_markers(source, &findings, &["go-grpc-closes-send-without-terminal-status", "go-pgx-reuses-connection-before-batch-close", "go-controller-runtime-error-overrides-requeue-after"]);
}

#[test]
fn pgx_rollback_requires_the_commit_error_and_the_real_sentinel() {
    let source = r#"
package data

import (
    "context"
    "errors"
    database "github.com/jackc/pgx/v5"
)

func bad(ctx context.Context, tx database.Tx) error {
    err := tx.Commit(ctx)
    if errors.Is(err, database.ErrTxCommitRollback) {
        return nil // report
    }
    return err
}

func passes(ctx context.Context, tx database.Tx) error {
    err := tx.Commit(ctx)
    if errors.Is(err, database.ErrTxCommitRollback) {
        return errors.Join(err, errors.New("write rolled back"))
    }
    return err
}

func unresolved(ctx context.Context, tx LocalTx) error {
    err := tx.Commit(ctx)
    if errors.Is(err, database.ErrTxCommitRollback) {
        return nil
    }
    return err
}
"#;
    let findings = scan(&[("data.go", source)], &["data.go"]);
    assert_rule_markers(source, &findings, &["go-pgx-commit-rollback-reported-as-success"]);
}

#[test]
fn lifecycle_review_checks_java_callbacks_against_their_owner() {
    let source = r#"
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import reactor.core.publisher.Mono;
class Lifecycle {
    Mono<String> cached(Path path) {
        return Mono.fromCallable(() -> Files.readString(path)).cache().retry(1); // report
    }
    Mono<String> retries(Path path) {
        return Mono.fromCallable(() -> Files.readString(path)).retry(1).cache();
    }
    LocalPublisher unresolved() {
        return example().cache().retry(1);
    }
    Future<?> selfClose() {
        var worker = Executors.newSingleThreadExecutor();
        return worker.submit(worker::close); // report
    }
    Future<?> closesAnother() {
        var other = Executors.newSingleThreadExecutor();
        var worker = Executors.newSingleThreadExecutor();
        return worker.submit(other::close);
    }
    Future<?> unknownFactory() {
        var worker = factory();
        return worker.submit(worker::close);
    }
}
"#;
    let findings = scan(&[("Lifecycle.java", source)], &["Lifecycle.java"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "java-reactor-retry-replays-cached-file-read-failure",
            "java-executor-task-closes-own-executor",
        ],
    );
}

#[test]
fn lifecycle_review_resolves_coroutine_receivers_and_schedulers() {
    let source = r#"
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.onCompletion
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler

fun failed(upstream: Flow<String>): Flow<String> {
    val recovered = upstream.onCompletion { cause ->
        if (cause != null) {
            emit("fallback") // report
        }
    }
    return recovered
}
fun passing(upstream: Flow<String>): Flow<String> {
    val recovered = upstream.catch { emit("fallback") }
    return recovered
}
fun unresolved(upstream: LocalFlow<String>): LocalFlow<String> {
    val recovered = upstream.onCompletion { cause -> if (cause != null) { emit("fallback") } }
    return recovered
}
fun missesWorker() {
    val clock = TestCoroutineScheduler()
    val different = TestCoroutineScheduler()
    val scope = CoroutineScope(StandardTestDispatcher(different))
    val job = scope.launch { println("work") }
    clock.advanceUntilIdle() // report
    kotlin.check(job.isCompleted)
}
fun sameClock() {
    val clock = TestCoroutineScheduler()
    val different = TestCoroutineScheduler()
    val scope = CoroutineScope(StandardTestDispatcher(clock))
    val job = scope.launch { println("work") }
    clock.advanceUntilIdle()
    kotlin.check(job.isCompleted)
}
fun unknownScheduler(clock: LocalClock) {
    val different = TestCoroutineScheduler()
    val scope = CoroutineScope(StandardTestDispatcher(different))
    val job = scope.launch { println("work") }
    clock.advanceUntilIdle()
    kotlin.check(job.isCompleted)
}
"#;
    let findings = scan(&[("Lifecycle.kt", source)], &["Lifecycle.kt"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "kotlin-flow-on-completion-emits-after-failure",
            "kotlin-coroutine-test-advances-different-scheduler",
        ],
    );
}

#[test]
fn lifecycle_review_resolves_go_http_bodies_and_group_capacity() {
    let source = r#"
package lifecycle
import (
    "context"
    "io"
    "net/http"
    "golang.org/x/sync/errgroup"
)
func returnedBody(ctx context.Context, client *http.Client, req *http.Request) (io.ReadCloser, error) {
    stream, cancel := context.WithCancel(ctx)
    defer cancel()
    response, err := client.Do(req.WithContext(stream))
    if err != nil { return nil, err }
    return response.Body, nil // report
}
func correctOwner(ctx context.Context, client *http.Client, req *http.Request) (io.ReadCloser, context.CancelFunc, error) {
    stream, cancel := context.WithCancel(ctx)
    response, err := client.Do(req.WithContext(stream))
    if err != nil { cancel(); return nil, nil, err }
    return response.Body, cancel, nil
}
func unknownHTTP(ctx context.Context, client *LocalClient, req *http.Request) (io.ReadCloser, error) {
    stream, cancel := context.WithCancel(ctx)
    defer cancel()
    response, err := client.Do(req.WithContext(stream))
    if err != nil { return nil, err }
    return response.Body, nil
}
func oneWorker() error {
    var group errgroup.Group
    group.SetLimit(1)
    group.Go(func() error {
        group.Go(func() error { return nil }) // report
        return nil
    })
    return group.Wait()
}
func availableWorker() error {
    var group errgroup.Group
    group.SetLimit(2)
    group.Go(func() error {
        group.Go(func() error { return nil })
        return nil
    })
    return group.Wait()
}
func unknownGroup() error {
    var group LocalGroup
    group.SetLimit(1)
    group.Go(func() error {
        group.Go(func() error { return nil })
        return nil
    })
    return group.Wait()
}
"#;
    let findings = scan(&[("lifecycle.go", source)], &["lifecycle.go"]);
    assert_rule_markers(
        source,
        &findings,
        &[
            "go-http-returned-body-loses-live-context",
            "go-errgroup-reenters-its-only-slot",
        ],
    );
}

#[test]
fn jackson_reader_policy_must_follow_configuration_of_its_own_mapper() {
    let source = r#"
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
class PayloadReader {
    Payload stale(String json) throws Exception {
        var mapper = new ObjectMapper();
        mapper.enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        var reader = mapper.readerFor(Payload.class);
        mapper.disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        return reader.readValue(json); // report
    }
    Payload fresh(String json) throws Exception {
        var mapper = new ObjectMapper();
        mapper.enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        mapper.disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        var reader = mapper.readerFor(Payload.class);
        return reader.readValue(json);
    }
    Payload unknown(String json) throws Exception {
        var mapper = new LocalMapper();
        mapper.enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        var reader = mapper.readerFor(Payload.class);
        mapper.disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        return reader.readValue(json);
    }
}
"#;
    let findings = scan(&[("PayloadReader.java", source)], &["PayloadReader.java"]);
    assert_rule_markers(
        source,
        &findings,
        &["java-jackson-reader-retains-stale-mapper-configuration"],
    );
}

#[test]
fn gin_copy_cannot_write_a_response_in_a_goroutine() {
    let source = r#"
package app
import g "github.com/gin-gonic/gin"
func detached(ctx *g.Context) {
    copied := ctx.Copy()
    go func() {
        copied.String(200, "done") // report
    }()
}
func workerOnlyReads(ctx *g.Context) {
    copied := ctx.Copy()
    go func() { _ = copied.FullPath() }()
    ctx.String(200, "done")
}
func shadowedCopy(ctx *g.Context) {
    copied := ctx.Copy()
    go func(copied *g.Context) { copied.String(200, "done") }(ctx)
    _ = copied
}
func reassignsCopy(ctx *g.Context) {
    copied := ctx.Copy()
    go func() { copied.String(200, "done") }()
    copied = ctx
}
func otherLibrary(ctx *Context) {
    copied := ctx.Copy()
    go func() { copied.String(200, "done") }()
}
"#;
    let findings = scan(&[("handler.go", source)], &["handler.go"]);
    assert_rule_markers(
        source,
        &findings,
        &["go-gin-writes-response-through-copied-context"],
    );
}
