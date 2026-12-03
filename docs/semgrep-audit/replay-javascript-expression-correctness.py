"""Replay pinned JavaScript correctness and supplemental JavaScript/TypeScript cases.

Usage: python3 replay-javascript-expression-correctness.py CLI UPSTREAM DETECTOR_COMMIT
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
UPSTREAM = "javascript/lang/correctness"
TEMPLATE = "javascript-unexpanded-template-placeholder"
COMPARISON = "javascript-redundant-stable-self-comparison"
KEY = "javascript-stringified-object-key"
WRITE = "javascript-overwritten-local-assignment"
RULES = (TEMPLATE, COMPARISON, KEY, WRITE)
RAW_FIXTURES = (
    (
        "missing-template-string-indicator",
        "missing-template-string-indicator.js",
        [15],
        [3, 8, 20, 26],
    ),
    ("eqeq-is-bad", "useless-eqeq.js", [3], [6, 9]),
    ("no-stringify-keys", "no-stringify-keys.jsx", [6, 9, 12, 15], [18, 21]),
    ("useless-assignment", "useless-assign.js", [2, 6, 10], [14, 18, 22, 26, 30, 34, 38]),
)

CASES = {
    "resolved_template": """function describeLocation() {
  const start = { line: 4 };
  return `this is {start.line}`; // template
}
""",
    "stable_comparison": """function isReady() {
  const x = "ready";
  return x == x; // comparison
}
""",
    "private_module_writes": """export {};
var x1 = 1; // write
x1 = 2;
let x2 = 1; // write
x2 = 2;
let x3 = 0;
x3 = 1; // write
x3 = 2;
let needsOldValue = 1;
needsOldValue = needsOldValue + 1;
""",
    "exported_writes": """let value = 1;
value = 2;
export { value };
""",
    "stringified_keys": """const obj = { first: 1, second: 2 };
const hashed = Object.create(null);
const stringify = JSON.stringify;

hashed[JSON.stringify(obj)] = obj; // key
const directResult = hashed[JSON.stringify(obj)]; // key
hashed[stringify(obj)] = obj; // key
const aliasResult = hashed[stringify(obj)]; // key
""",
    "stringified_key_through_const": """const obj = { first: 1, second: 2 };
const hashed = Object.create(null);
const serialized = JSON.stringify(obj);
hashed[serialized] = obj; // key
""",
    "template_controls": """function describeLocation() {
  const start = { line: 4 };
  return `this is ${start.line}`;
}

function literalText() {
  const start = { line: 4 };
  return "this is {start.line}";
}

function renderMessage(formatter) {
  const start = { line: 4 };
  return formatter`this is {start.line}`;
}

function showPlaceholders() {
  const start = { line: 4 };
  return `Use {{start.line}} in the localization catalog`;
}

function leaveIcuPlaceholder() {
  const name = "reader";
  return `Welcome {name}`;
}
""",
    "comparison_controls": """import assert from "node:assert/strict";

function deliberateAssertion() {
  const x = "ready";
  assert(x == x);
}

function isNotNumber(x) {
  return x != x;
}

function knownNaN() {
  const x = Number.NaN;
  return x !== x;
}

function compareDifferentBindings() {
  const oldStatus = "ready";
  const newStatus = "pending";
  return oldStatus == newStatus;
}

function readChangingProperty(record) {
  return record.version == record.version;
}
""",
    "stringified_key_controls": """import stableStringify from "json-stable-stringify";

const record = { first: 1, second: 2 };
const cache = Object.create(null);
cache[stableStringify(record)] = record;
const label = JSON.stringify(record);
const message = `Serialized record: ${label}`;
cache[JSON.stringify("existing text key")] = record;

function useLocalSerializer(JSON) {
  const localRecord = { first: 1, second: 2 };
  return cache[JSON.stringify(localRecord)];
}

function exactPropertyOrdering() {
  return cache[JSON.stringify(record, ["first", "second"])];
}
""",
}

MARKERS = {"// template": TEMPLATE, "// comparison": COMPARISON, "// key": KEY, "// write": WRITE}


def git(root, *args):
    return subprocess.check_output(
        [
            "git", "-C", root, "-c", "user.name=Fixture replay",
            "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
            *args,
        ],
        stderr=subprocess.PIPE,
    )


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write_pinned(repo, upstream):
    folder = repo / "pinned"
    folder.mkdir()
    records = []
    for rule, upstream_path, positive, clean in RAW_FIXTURES:
        path = f"{UPSTREAM}/{upstream_path}"
        source = git(upstream, "show", f"{PIN}:{path}")
        (folder / upstream_path).write_bytes(source)
        records.append({
            "semgrep_rule_id": rule,
            "semgrep_fixture_path": path,
            "fixture_sha256": hashlib.sha256(source).hexdigest(),
            "pinned_positive_lines": positive,
            "pinned_clean_lines": clean,
        })
    return records


def write_cases(repo):
    expected = []
    for extension in ("js", "ts"):
        for name, source in CASES.items():
            path = f"{name}.{extension}"
            (repo / path).write_text(source)
            for number, line in enumerate(source.splitlines(), 1):
                for suffix, rule in MARKERS.items():
                    if line.endswith(suffix):
                        expected.append([rule, path, number])
    return expected


def replay(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    result = subprocess.run(
        [
            cli, "diff", "--base", base, "--head", head,
            "--expected-head", head, "--static-only", "--report-json", report,
        ],
        cwd=repo,
        capture_output=True,
        env=dict(
            os.environ,
            AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULES),
            XDG_CACHE_HOME=str(output / "cache"),
        ),
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert result.returncode == 0 or (result.returncode == 1 and coverage), result.stderr.decode()
    hits = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULES:
            location = finding["location"]
            hits.append([rule, location["path"], location["range"]["startLine"]])
    return sorted(hits), coverage


def main():
    cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
    with tempfile.TemporaryDirectory(prefix="autoreview-js-expression-correctness-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        records = write_pinned(repo, upstream)
        expected = write_cases(repo)
        config = repo / ".autoreview" / "config.yaml"
        config.parent.mkdir()
        results = []
        for policy_enabled in (False, True):
            config.write_text(
                "artifactChecks:\n  javascriptStringifiedObjectKeys: true\n"
                if policy_enabled else "{}\n"
            )
            head = commit(repo, f"Stringified object key policy enabled: {policy_enabled}")
            observed, coverage = replay(cli, repo, output, base, head)
            wanted = sorted(hit for hit in expected if policy_enabled or hit[0] != KEY)
            assert observed == wanted, (policy_enabled, observed, wanted)
            results.append({
                "stringified_object_key_policy_enabled": policy_enabled,
                "fixture_commit": head,
                "exact_native_hits": observed,
                "other_analysis_coverage": coverage,
            })
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": sys.argv[3],
            "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
            "pinned_fixtures": records,
            "fixture_semantics": [
                ("The raw template and equality fixtures leave start and x unbound. "
                 "Separate adapted cases establish provenance."),
                ("The raw serialized-key fixture leaves obj unbound and redeclares const "
                 "result. The independent adapted cases bind a plain object and correctly "
                 "name both result variables."),
                ("JavaScript and TypeScript counterparts contain identical source. "
                 "Assertions, NaN idioms, tags, doubled braces, ordinary text, stable "
                 "serialization, explicit key ordering, and shadowed globals stay quiet."),
                ("The raw overwritten-assignment fixture uses script globals and includes an "
                 "undeclared assignment. A separate module fixture proves private bindings."),
            ],
            "results": results,
        }, indent=2))


if __name__ == "__main__":
    main()
