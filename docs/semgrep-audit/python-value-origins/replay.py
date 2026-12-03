"""Replay pinned Python value-origin mappings under an exact native rule filter."""

import argparse
import ast
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from textwrap import dedent


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BASELINE = "b47ffb59cb2cabb774b7087d77142f60d4f82ef3"
CLI_HASH = "ebe4553873af0dbeea5f3a2c34e06364e099ace724366e18dd5613fd3595eaf3"
DEFAULTS = "python-mutates-mutable-default"
ATTRS = "python-attrs-field-shares-mutable-default"
STRING = "python-string-identity-comparison"
INIT = "python-init-returns-value"
BRANCH = "python-redundant-elif-condition"
UPSTREAM = {
    "default-mutable-dict": ("python/lang/correctness/common-mistakes/default-mutable-dict", DEFAULTS),
    "default-mutable-list": ("python/lang/correctness/common-mistakes/default-mutable-list", DEFAULTS),
    "attr-mutable-initializer": ("python/attr/correctness/mutable-initializer", ATTRS),
    "string-is-comparison": ("python/lang/correctness/common-mistakes/is-comparison-string", STRING),
    "return-in-init": ("python/lang/correctness/return-in-init", INIT),
    "useless-if-conditional": ("python/lang/maintainability/useless-ifelse", BRANCH),
}
IDS = sorted({native for _, native in UPSTREAM.values()})


@dataclass(frozen=True)
class Probe:
    rule: str
    name: str
    source: str
    proposed: str

    @property
    def path(self):
        return f"controls/{self.name}.py"

    @property
    def line(self):
        lines = [i for i, row in enumerate(self.source.splitlines(), 1) if row.endswith("# anchor")]
        assert len(lines) == 1, self.name
        return lines[0]


def probe(rule, name, source, proposed):
    return Probe(rule, name, dedent(source).strip("\n") + "\n", proposed)


PROBES = (
    probe(DEFAULTS, "default_list_literal", '''
        def accumulate(label, history=[]):
            history.append(label)  # anchor
    ''', "hit"),
    probe(DEFAULTS, "default_list_module_alias", '''
        EMPTY_HISTORY = []
        DEFAULT_HISTORY = EMPTY_HISTORY

        def accumulate(label, history=DEFAULT_HISTORY):
            history.append(label)  # anchor
    ''', "hit"),
    probe(DEFAULTS, "default_list_builtin_alias", '''
        from builtins import list as make_list
        make_history = make_list

        def accumulate(label, history=make_history()):
            history.append(label)  # anchor
    ''', "hit"),
    probe(DEFAULTS, "default_list_copied", '''
        EMPTY_HISTORY = []

        def accumulate(label, history=EMPTY_HISTORY):
            snapshot = history.copy()
            snapshot.append(label)  # anchor
            return snapshot
    ''', "quiet"),
    probe(DEFAULTS, "default_list_nested_fresh", '''
        def build_accumulator():
            initial = []

            def accumulate(label, history=initial):
                history.append(label)  # anchor

            return accumulate
    ''', "configurable_intent"),
    probe(DEFAULTS, "default_list_shadowed", '''
        def build_accumulator(list):
            def accumulate(label, history=list()):
                history.append(label)  # anchor
            return accumulate
    ''', "quiet"),
    probe(DEFAULTS, "default_dict_literal", '''
        def register(label, cache={}):
            cache[label] = len(cache)  # anchor
    ''', "hit"),
    probe(DEFAULTS, "default_dict_module_alias", '''
        EMPTY_CACHE = {}
        DEFAULT_CACHE = EMPTY_CACHE

        def register(label, cache=DEFAULT_CACHE):
            tracked = cache
            tracked[label] = len(tracked)  # anchor
    ''', "hit"),
    probe(DEFAULTS, "default_dict_builtin_alias", '''
        import builtins as builtin
        make_cache = builtin.dict

        def register(label, cache=make_cache()):
            cache.update({label: 1})  # anchor
    ''', "hit"),
    probe(DEFAULTS, "default_dict_rebound_at_use", '''
        INITIAL = {}
        INITIAL = None

        def register(label, cache=INITIAL):
            if cache is None:
                cache = {}
            cache[label] = 1  # anchor
    ''', "quiet"),
    probe(DEFAULTS, "default_dict_original_after_alias_rebind", '''
        INITIAL = {}
        DEFAULT = INITIAL
        INITIAL = None

        def register(label, cache=DEFAULT):
            cache[label] = 1  # anchor
    ''', "hit"),
    probe(DEFAULTS, "default_dict_dynamic_factory", '''
        def create_register(factory):
            def register(label, cache=factory()):
                cache[label] = 1  # anchor
            return register
    ''', "quiet"),
    probe(ATTRS, "attrs_literal", '''
        from attrs import define

        @define
        class Project:
            labels: list[str] = []  # anchor
    ''', "hit"),
    probe(ATTRS, "attrs_annotated_module_alias", '''
        from attrs import define

        DEFAULT_LABELS = []

        @define
        class Project:
            labels: list[str] = DEFAULT_LABELS  # anchor
    ''', "hit"),
    probe(ATTRS, "attrs_annotation_constructor_alias", '''
        import builtins as builtin
        import attrs

        make_cache = builtin.dict

        @attrs.define
        class Project:
            labels: dict[str, str] = attrs.field(default=make_cache())  # anchor
    ''', "hit"),
    probe(ATTRS, "attrs_legacy_bound_annotated", '''
        import attr as legacy

        @legacy.s(auto_attribs=True)
        class Project:
            labels: list = []  # anchor
    ''', "hit"),
    probe(ATTRS, "attrs_factory", '''
        import attrs

        @attrs.define
        class Project:
            labels: list[str] = attrs.field(factory=list)  # anchor
    ''', "quiet"),
    probe(ATTRS, "attrs_no_generated_field", '''
        import attrs

        @attrs.define
        class Project:
            name: str = attrs.field(default="base")
            shared = []  # anchor
    ''', "quiet"),
    probe(ATTRS, "attrs_explicit_omits_annotated", '''
        import attrs

        @attrs.define
        class Project:
            name = attrs.field(default="base")
            shared: list = []  # anchor
    ''', "quiet"),
    probe(ATTRS, "attrs_classvar", '''
        from attrs import define
        from typing import ClassVar

        @define
        class Project:
            shared: ClassVar[list] = []  # anchor
    ''', "quiet"),
    probe(STRING, "identity_pinned_literal", '''
        def is_ready(value):
            return value is "ready"  # anchor
    ''', "hit"),
    probe(STRING, "identity_two_string_aliases", '''
        LEFT = "ready"
        RIGHT = "read" "y"

        def is_ready():
            return LEFT is RIGHT  # anchor
    ''', "hit"),
    probe(STRING, "identity_constructor_local_alias", '''
        import builtins

        def is_ready(value):
            text = builtins.str(value)
            expected = "ready"
            return text is not expected  # anchor
    ''', "hit"),
    probe(STRING, "identity_singleton", '''
        def describe(state):
            value = str(state)
            return value is None  # anchor
    ''', "quiet"),
    probe(STRING, "identity_unknown_annotation", '''
        def same(left: str, right: str):
            return left is right  # anchor
    ''', "quiet"),
    probe(STRING, "identity_shadowed_constructor", '''
        def compare(str, value):
            first = str(value)
            second = str(value)
            return first is second  # anchor
    ''', "quiet"),
    probe(STRING, "identity_bytes", '''
        def compare(value):
            return value is b"OK"  # anchor
    ''', "preserve_native_extension"),
    probe(INIT, "init_literal_value", '''
        class Row:
            def __init__(self):
                return []  # anchor
    ''', "hit"),
    probe(INIT, "init_aliased_literal", '''
        class Row:
            def __init__(self):
                columns = []
                result = columns
                return result  # anchor
    ''', "hit"),
    probe(INIT, "init_aliased_builtin", '''
        from builtins import list as make_list

        class Row:
            def __init__(self, data):
                return make_list(data)  # anchor
    ''', "hit"),
    probe(INIT, "init_aliased_none", '''
        class Row:
            def __init__(self):
                result = None
                return result  # anchor
    ''', "quiet"),
    probe(INIT, "init_unknown_callback", '''
        class Row:
            def __init__(self, load):
                return load(self)  # anchor
    ''', "quiet"),
    probe(INIT, "init_inside_other_function", '''
        class Row:
            def __init__(self):
                def values():
                    result = []
                    return result  # anchor
                self.values = values()
    ''', "quiet"),
    probe(BRANCH, "branch_immediate_literal", '''
        def label():
            ready = False
            if ready:
                return "first"
            elif ready:  # anchor
                return "second"
    ''', "hit"),
    probe(BRANCH, "branch_aliased_primitive", '''
        def label():
            enabled = False
            ready = enabled
            if ready:
                return "first"
            elif ready:  # anchor
                return "second"
    ''', "hit"),
    probe(BRANCH, "branch_non_immediate_primitive", '''
        def label():
            ready = ""
            label = "other"
            if ready:
                return "first"
            elif ready:  # anchor
                return "second"
            return label
    ''', "hit"),
    probe(BRANCH, "branch_effectful_truth", '''
        class Retry:
            def __init__(self):
                self.attempts = 0

            def __bool__(self):
                self.attempts += 1
                return self.attempts > 1

        def label():
            ready = Retry()
            alias = ready
            if alias:
                return "first"
            elif alias:  # anchor
                return "second"
    ''', "quiet"),
    probe(BRANCH, "branch_unknown_truth_type", '''
        def label(enabled):
            ready = enabled
            if ready:
                return "first"
            elif ready:  # anchor
                return "second"
    ''', "quiet"),
    probe(BRANCH, "branch_different_primitive", '''
        def label():
            ready = False
            enabled = True
            if ready:
                return "first"
            elif enabled:  # anchor
                return "second"
    ''', "quiet"),
)


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args], check=True, capture_output=True,
    ).stdout


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage(repo, upstream):
    pinned = {}
    (repo / "pinned").mkdir()
    (repo / "controls").mkdir()
    for upstream_id, (stem, native) in UPSTREAM.items():
        spec = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.py")
        assert re.search(rf"^\s*- id: {re.escape(upstream_id)}\s*$", spec.decode(), re.MULTILINE)
        ast.parse(source, filename=f"{stem}.py")
        markers = {"ruleid": [], "ok": [], "todoruleid": []}
        for i, row in enumerate(source.decode().splitlines(), 1):
            marker = re.fullmatch(rf"\s*#\s*(ruleid|ok|todoruleid):\s*{re.escape(upstream_id)}\s*", row)
            if marker:
                markers[marker.group(1)].append(i + 1)
        path = f"pinned/{Path(stem).name}.py"
        (repo / path).write_bytes(source)
        pinned[upstream_id] = {"upstream_path": f"{stem}.yaml", "native_id": native, "fixture_path": path,
                               "definition_sha256": hashlib.sha256(spec).hexdigest(),
                               "fixture_sha256": hashlib.sha256(source).hexdigest(), "markers": markers}
    for case in PROBES:
        ast.parse(case.source, filename=case.path)
        (repo / case.path).write_text(case.source)
    return pinned


def observe(cli, repo, output, base, head):
    report = output / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head, "--static-only",
         "--report-json", report], cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS), XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    hits = []
    for finding in data["findings"]:
        native = finding["source"].get("ruleId")
        if native in IDS:
            loc = finding["location"]
            hits.append([native, loc["path"], loc["range"]["startLine"]])
    return sorted(hits), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare-baseline", type=Path)
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--detector-commit", default=BASELINE)
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    if args.detector_commit == BASELINE:
        assert digest == CLI_HASH, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-python-value-origins-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pinned = stage(repo, args.upstream)
        head = commit(repo, "Pinned Python runtime correctness and origin controls")
        hits, coverage = observe(args.cli, repo, output, base, head)
    if args.compare_baseline:
        baseline = json.loads(args.compare_baseline.read_bytes())
        want = {tuple(hit) for hit in baseline["exact_native_hits"]}
        if args.candidate:
            want.update((probe.rule, probe.path, probe.line) for probe in PROBES
                        if probe.rule != INIT and probe.proposed == "hit")
        actual = {tuple(hit) for hit in hits}
        assert actual == want and len(actual) == len(hits), (want - actual, actual - want)
        assert baseline["coverage"] == coverage
    probes = [{"path": case.path, "line": case.line, "native_id": case.rule,
               "candidate_disposition": case.proposed,
               "exact_native_hit": [case.rule, case.path, case.line] in hits}
              for case in PROBES]
    print(json.dumps({"semgrep_pin": PIN, "detector_commit": args.detector_commit, "cli_sha256": digest,
                      "exact_rule_ids": IDS, "fixture_head": head, "pinned": pinned, "coverage": coverage,
                      "probes": probes, "exact_native_hits": hits}, indent=2))


if __name__ == "__main__":
    main()
