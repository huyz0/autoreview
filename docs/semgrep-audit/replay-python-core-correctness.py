"""Replay pinned Python collection and class correctness fixtures."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
LIST = "python-conditional-list-concat-precedence"
SET = "python-duplicate-literal-set-element"
CONFLICT = "python-inherited-method-conflict"
HASH = "python-hashes-unhashable-equality-class"
RULE_IDS = (LIST, SET, CONFLICT, HASH)
PINNED = {
    "pinned_list.py": "python/lang/maintainability/improper-list-concat.py",
    "pinned_set.py": "python/lang/maintainability/useless-literal-set.py",
    "pinned_bases.py": "python/lang/correctness/baseclass-attribute-override.py",
    "pinned_hash.py": "python/lang/best-practice/missing-hash-with-eq.py",
}
SUPPLEMENTAL = {
    "grouped_list.py": (
        "def labels(is_active):\n"
        "    configured = ['base'] + (['active'] if is_active else ['inactive'])\n"
        "    explicit = (['base'] + ['active']) if is_active else ['inactive']\n"
        "    text = 'base' + 'active' if is_active else 'inactive'\n"
        "    return configured, explicit, text\n"
    ),
    "adapted_set.py": (
        "duplicate_pair = set([(1, 'a'), (2, 'b'), (1, 'a')])\n"
        "distinct_pairs = set([(1, 'a'), (2, 'b'), (1, 'c')])\n"
    ),
    "shadowed_set.py": (
        "def set(*values):\n"
        "    return list(values)\n\n"
        "history = set([(1, 'a'), (1, 'a')])\n"
    ),
    "unambiguous_bases.py": (
        "class First:\n"
        "    def convert(self, value):\n"
        "        return str(value)\n\n"
        "class Second:\n"
        "    def convert(self, value):\n"
        "        return repr(value)\n\n"
        "class Child(First, Second):\n"
        "    def convert(self, value):\n"
        "        return (First.convert(self, value), Second.convert(self, value))\n\n"
        "class CooperativeFirst:\n"
        "    def prepare(self, value):\n"
        "        return super().prepare(value.strip())\n\n"
        "class CooperativeSecond:\n"
        "    def prepare(self, value):\n"
        "        return super().prepare(value.lower())\n\n"
        "class Terminal:\n"
        "    def prepare(self, value):\n"
        "        return value\n\n"
        "class Cooperative(CooperativeFirst, CooperativeSecond, Terminal):\n"
        "    pass\n"
    ),
    "adapted_hash.py": (
        "class Token:\n"
        "    def __eq__(self, other):\n"
        "        return isinstance(other, Token)\n\n"
        "missing_hash = hash(Token())\n\n"
        "class HashableToken:\n"
        "    def __eq__(self, other):\n"
        "        return isinstance(other, HashableToken)\n"
        "    def __hash__(self):\n"
        "        return hash(HashableToken)\n\n"
        "explicit_hash = hash(HashableToken())\n"
        "other_value = hash('token')\n\n"
        "class DeliberatelyUnhashable:\n"
        "    __hash__ = None\n"
        "    def __eq__(self, other):\n"
        "        return isinstance(other, DeliberatelyUnhashable)\n"
    ),
    "shadowed_hash.py": (
        "class LocalToken:\n"
        "    def __eq__(self, other):\n"
        "        return isinstance(other, LocalToken)\n\n"
        "def hash(value):\n"
        "    return type(value).__name__\n\n"
        "label = hash(LocalToken())\n"
    ),
}


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def observe(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo,
        capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULE_IDS),
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    assert run.returncode == 0 and not data.get("analysisCoverage"), (
        run.returncode, data.get("analysisCoverage"), run.stderr.decode()
    )
    observed = {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULE_IDS:
            loc = finding["location"]
            observed.setdefault(rule, {}).setdefault(loc["path"], []).append(
                loc["range"]["startLine"]
            )
    for files in observed.values():
        for lines in files.values():
            lines.sort()
    return observed


def main():
    cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
    automatic = {
        LIST: {"pinned_list.py": [3, 7]},
        SET: {"adapted_set.py": [1]},
        HASH: {"adapted_hash.py": [5]},
    }
    cases = []
    with tempfile.TemporaryDirectory(prefix="autoreview-python-core-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        for local, upstream_path in PINNED.items():
            (repo / local).write_bytes(git(upstream, "show", f"{PIN}:{upstream_path}"))
        for local, contents in SUPPLEMENTAL.items():
            (repo / local).write_text(contents, encoding="utf-8")
        config = repo / ".autoreview/config.yaml"
        config.parent.mkdir()
        for enabled in (False, True):
            config.write_text(
                "artifactChecks:\n  pythonBaseMethodConflicts: true\n" if enabled else "{}\n",
                encoding="utf-8",
            )
            head = commit(repo, f"Replay with method conflict policy enabled: {enabled}")
            observed = observe(cli, repo, output, base, head)
            expected = dict(automatic)
            if enabled:
                expected[CONFLICT] = {"pinned_bases.py": [17]}
            assert observed == expected, (enabled, observed, expected)
            cases.append({
                "python_base_method_conflicts": enabled,
                "fixture_commit": head,
                "exact_native_hits": observed,
            })
    with cli.open("rb") as binary:
        cli_digest = hashlib.file_digest(binary, "sha256").hexdigest()
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": cli_digest,
        "pinned_fixtures": PINNED,
        "semantic_differences": [
            ("Both pinned set calls use an invalid number of positional arguments. "
             "The adapted fixture passes one iterable and repeats an entire tuple."),
            ("Pinned equality class declarations are clean until a proven instance "
             "is used in a builtin hash call."),
            "The pinned direct base method collision is conditional on repository policy.",
        ],
        "clean_controls": {
            LIST: ["pinned_list.py:10", "grouped_list.py"],
            SET: ["pinned_set.py", "adapted_set.py:2", "shadowed_set.py"],
            CONFLICT: ["pinned_bases.py:23", "unambiguous_bases.py"],
            HASH: ["pinned_hash.py", "adapted_hash.py:13", "adapted_hash.py:14", "shadowed_hash.py"],
        },
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
