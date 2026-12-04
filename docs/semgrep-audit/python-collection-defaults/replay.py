"""Static replay for eager collection defaults on stock dict aggregation."""

import argparse
import ast
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "f3aaca50971b76ea01b8c642a1abfe4b6e5781c8"
ARCHIVE_SHA256 = "716eecc657bb90a7e16704929c4ddd76398541c19b995d003342cd12b491593c"
FIXTURE_BASE = "be46f7225e7b57e8c7392dc5e8d6a630db2afb35"
STEM = "python/lang/best-practice/manual-collections-create"
PIN_IDS = {f"manual-defaultdict-{name}-create" for name in ("dict", "set", "list")}
CALIBRATION = {"python-duplicate-literal-dict-key", "python-overwritten-local-dict-key"}
PROPOSED = "python-redundant-setdefault-default-allocation"
CONTROLS = {
    "controls/grouping.py": """def grouped_labels():
    entries = (("runtime", "engine"), ("runtime", "supervisor"), ("audit", "ledger"))
    grouped = {}
    for component, label in entries:
        grouped.setdefault(component, []).append(label)
    return grouped

def grouped_tags():
    entries = (("io", "disk"), ("io", "network"), ("parse", "lexer"))
    grouped = {}
    for component, tag in entries:
        grouped.setdefault(component, set()).add(tag)
    return grouped

def grouped_options():
    entries = (("web", {"port": 8080}), ("web", {"workers": 4}), ("batch", {"workers": 2}))
    grouped = {}
    for component, settings in entries:
        grouped.setdefault(component, {}).update(settings)
    return grouped

def lazy_initialization():
    entries = (("runtime", "engine"), ("runtime", "supervisor"))
    grouped = {}
    for component, label in entries:
        if component not in grouped:
            grouped[component] = []
        grouped[component].append(label)
    return grouped

def one_value_per_key():
    explicit = {"runtime": "engine", "audit": "ledger"}
    grouped = {}
    for component, label in explicit.items():
        grouped.setdefault(component, []).append(label)
    return grouped

def empty_input():
    records = ()
    grouped = {}
    for key, value in records:
        grouped.setdefault(key, []).append(value)
    return grouped
""",
    "controls/boundaries.py": """def factory_has_side_effects(report_new_bucket):
    entries = (("ops", "start"), ("ops", "stop"))
    grouped = {}
    for key, value in entries:
        grouped.setdefault(key, report_new_bucket()).append(value)
    return grouped

def shadowed_builtin(set):
    entries = (("docs", "usage"), ("docs", "reference"))
    grouped = {}
    for key, value in entries:
        grouped.setdefault(key, set()).add(value)
    return grouped

def callback_retains_accumulator(publish):
    entries = (("ops", "start"), ("ops", "stop"))
    grouped = {}
    alias = grouped
    publish(alias)
    for key, value in entries:
        grouped.setdefault(key, []).append(value)
    return grouped

def callback_may_reset_buckets(reset):
    entries = (("ops", "start"), ("ops", "stop"))
    grouped = {}
    for key, value in entries:
        reset(grouped)
        grouped.setdefault(key, []).append(value)
    return grouped

def overwritten_entry():
    entries = (("ops", "start"), ("ops", "stop"))
    grouped = {}
    for key, value in entries:
        grouped.pop(key, None)
        grouped.setdefault(key, []).append(value)
    return grouped

def caller_supplied_mapping(grouped):
    entries = (("ops", "start"), ("ops", "stop"))
    for key, value in entries:
        grouped.setdefault(key, []).append(value)
    return grouped

def raw_events(entries):
    grouped = {}
    for key, value in entries:
        grouped.setdefault(key, []).append(value)
    return grouped

def builtin_type_and_missing_key_are_observed(report):
    entries = (("ops", "start"), ("ops", "stop"))
    grouped = {}
    for key, value in entries:
        grouped.setdefault(key, []).append(value)
    report(type(grouped))
    try:
        return grouped["never-seen"]
    except KeyError:
        return None
""",
    "controls/adjacent_rules.py": """def literal_collision():
    return {"active": True, "active": False}

def overwritten_local():
    state = {}
    state["active"] = True
    state["active"] = False
    return state
""",
}


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, source):
    if path.endswith(".py"):
        ast.parse(source, filename=path)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source)


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage(repo, env, upstream):
    definition = git(upstream, env, "show", f"{PIN}:{STEM}.yaml")
    source = git(upstream, env, "show", f"{PIN}:{STEM}.py")
    definitions = {match.decode() for match in re.findall(rb"^\s*- id: (\S+)\s*$", definition, re.M)}
    assert PIN_IDS <= definitions
    files = {path: text.encode() for path, text in CONTROLS.items()}
    files["pins/manual-collections-create.py"] = source
    for path, value in files.items():
        put(repo, path, value)
    markers = {rule: {"ruleid": [], "ok": []} for rule in sorted(PIN_IDS)}
    for line, text in enumerate(source.decode().splitlines(), 1):
        if match := re.fullmatch(r"\s*#\s*(ruleid|ok):\s*([\w-]+)\s*", text):
            style, rule = match.groups()
            if rule in markers:
                markers[rule][style].append(line + 1)
    evidence = {"definition": f"{STEM}.yaml", "source": f"{STEM}.py",
                "definition_sha256": sha256(definition).hexdigest(), "markers": markers}
    return evidence, {path: sha256(files[path]).hexdigest() for path in sorted(files)}


def check_catalog(cli, repo, env):
    catalog = json.loads(subprocess.check_output([cli, "rules", "list", "--json"],
                                                cwd=repo, env=env, timeout=15))
    native_ids = {entry["id"] for entry in catalog if entry["kind"] == "framework"}
    assert CALIBRATION <= native_ids
    names = sorted(rule for rule in native_ids
                   if rule.startswith("python-") and re.search(r"defaultdict|setdefault", rule))
    assert not names and PROPOSED not in native_ids, names
    return {"calibration_ids": sorted(CALIBRATION), "defaultdict_or_setdefault_ids": names}


def observe(cli, repo, report, env, base, head):
    process = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(CALIBRATION)),
                           XDG_CACHE_HOME=str(report.parent / "cache")),
        capture_output=True, timeout=40,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    hits = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in CALIBRATION:
            continue
        primary = finding["location"]
        related = sorted([loc["path"], loc["range"]["startLine"]]
                         for loc in finding.get("relatedLocations") or [])
        hits.append([rule, primary["path"], primary["range"]["startLine"], related])
    return sorted(hits), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("upstream", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("--expected", type=Path)
    args = parser.parse_args()
    with args.cli.open("rb") as file:
        checksum = file_digest(file, "sha256").hexdigest()
    assert checksum == ARCHIVE_SHA256, checksum
    env = dict(os.environ, GIT_CONFIG_COUNT="2",
               GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
               GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    with tempfile.TemporaryDirectory(prefix="autoreview-python-collections-") as folder:
        stage_dir = Path(folder)
        repo = stage_dir / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", b"Static Python collection API verification\n")
        base = commit(repo, env, "Prepare collection default baseline")
        upstream, hashes = stage(repo, env, args.upstream)
        head = commit(repo, env, "Stage exact and authored collection cases")
        catalog = check_catalog(args.cli, repo, env)
        hits, coverage = observe(args.cli, repo, stage_dir / "report.json", env, base, head)
    receipt = {"archive_commit": ARCHIVE, "archive_sha256": checksum, "fixture_base": FIXTURE_BASE,
               "semgrep_pin": PIN, "upstream": upstream, "source_sha256": hashes, "catalog": catalog,
               "exact_findings": hits, "analysis_coverage": coverage}
    if args.expected:
        expected = json.loads(args.expected.read_bytes())
        assert receipt == expected, {"expected": expected, "actual": receipt}
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
