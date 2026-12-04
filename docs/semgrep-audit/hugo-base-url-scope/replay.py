"""Replay exact Hugo base URL diagnostics without running Hugo."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
COMMIT = "0de360f4d1dfd4944232a13b7468ef44e3efd4df"
ARCHIVE_HASH = "2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60"
RULE = "hugo-base-url-missing-scheme-or-host"
CANDIDATE = "hugo-production-base-url-loopback"
DEFINITIONS = ("localhost-base-url", "invalid-base-url")
STEM = "generic/hugo/best-practice"

SOURCES = {
    "explicit-toml/config/_default/hugo.toml": 'title = "Documentation"\nbaseURL = "https://docs.example.test/"\n',
    "explicit-toml/config/development/hugo.toml": 'baseURL = "http://localhost:1313/"\n',
    "explicit-toml/config/production/hugo.toml": 'title = "Published docs"\nbaseURL = "http://127.0.0.1:1313/"\n',
    "explicit-yaml/config/_default/hugo.yaml": 'baseURL: https://docs.example.test/\n',
    "explicit-yaml/config/production/hugo.yaml": 'title: Documentation\nbaseURL: "http://LOCALHOST.:1313/"\n',
    "explicit-json/config/_default/hugo.json": '{"baseURL":"https://docs.example.test/"}\n',
    "explicit-json/config/production/hugo.json": '{\n  "baseURL": "http://[::1]:1313/"\n}\n',
    "default-inherited/config/_default/hugo.yaml": 'title: Documentation\nbaseURL: http://localhost:1313/\n',
    "default-inherited/config/production/hugo.yaml": 'title: Published documentation\n',
    "overridden/config/_default/hugo.toml": 'baseURL = "http://localhost:1313/"\n',
    "overridden/config/production/hugo.toml": 'baseURL = "https://docs.example.test/"\n',
    "dev-only/hugo.toml": 'baseURL = "https://docs.example.test/"\n',
    "dev-only/config/development/hugo.toml": 'baseURL = "http://127.0.0.7:1313/"\n',
    "preview/config/_default/hugo.json": '{"baseURL":"https://docs.example.test/"}\n',
    "preview/config/staging/hugo.json": '{"baseURL":"http://localhost:1313/"}\n',
    "ci-override/config/_default/hugo.toml": 'baseURL = "http://localhost:1313/"\n',
    "ci-override/config/production/hugo.toml": 'baseURL = "http://127.0.0.1:1313/"\n',
    "ci-dynamic/hugo.toml": 'baseURL = "http://localhost:1313/"\n',
    ".github/workflows/hugo-preview.yml": """name: Hugo controls
on: workflow_dispatch
jobs:
  explicit_cli:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: ci-override
    env:
      HUGO_BASEURL: https://env.example.test/
    steps:
      - run: hugo build --environment production --baseURL https://release.example.test/
  override_from_vars:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: ci-dynamic
    env:
      HUGO_BASEURL: ${{ vars.PUBLIC_DOCS_HOST }}
    steps:
      - run: hugo build --environment production
""",
    "preview-string/hugo.toml": 'baseURL = "https://docs.example.test/localhost/?preview=127.0.0.1"\n',
    "near-host/hugo.toml": 'baseURL = "https://localhost.example.test/"\n',
    "ambiguous/hugo.toml": 'baseURL = "http://localhost:1313/"\nbaseurl = "/duplicate"\n',
    "ambiguous-json/hugo.json": '{"baseURL":"http://localhost:1313/","baseURL":"/duplicate"}\n',
    "wrong-type/hugo.yaml": 'baseURL: false\n',
    "nested/hugo.json": '{ "params": { "baseURL": "http://127.0.0.1:1313/" } }\n',
    "blank/hugo.yaml": 'baseURL: ""\n',
    "resources/hugo.toml": 'baseURL = "https://docs.example.test/"\n',
    "resources/data/hugo.yaml": 'baseURL: local-resource-label\n',
    "formats/toml/config/production/hugo.toml": 'title = "Settings"\nbaseURL = "/not-absolute/"\n',
    "formats/yaml/config/_default/hugo.yaml": 'title: Settings\nbaseURL: >-\n  /not-absolute/\n',
    "formats/json/config/production/hugo.json": '{\n  "baseURL": "//docs.example.test/"\n}\n',
    "formats/dev/hugo.yaml": 'baseURL: https://release.example.test/\n',
    "formats/dev/config/development/hugo.yaml": 'baseURL: /preview/\n',
    "formats/overridden/config/_default/hugo.toml": 'baseURL = "/not-absolute/"\n',
    "formats/overridden/config/production/hugo.yaml": 'baseURL: https://release.example.test/\n',
}
EXPECTED = {
    "formats/toml/config/production/hugo.toml": [[2, 2]],
    "formats/yaml/config/_default/hugo.yaml": [[2, 3]],
    "formats/json/config/production/hugo.json": [[2, 2]],
    "formats/dev/config/development/hugo.yaml": [[1, 1]],
    "formats/overridden/config/_default/hugo.toml": [[1, 1]],
}
SELECTED = [
    "pins/localhost-base-url", "explicit-toml", "explicit-yaml", "explicit-json",
    "default-inherited", "overridden", "dev-only", "preview", "preview-string",
    "near-host", "ambiguous", "ambiguous-json", "wrong-type", "nested", "blank",
    "resources",
]
CANDIDATE_EXPECTED = {
    "pins/localhost-base-url/hugo.toml": [[2, 2]],
    "explicit-toml/config/production/hugo.toml": [[2, 2]],
    "explicit-yaml/config/production/hugo.yaml": [[2, 2]],
    "explicit-json/config/production/hugo.json": [[2, 2]],
    "default-inherited/config/_default/hugo.yaml": [[2, 2]],
}


def no_maintenance_environment():
    env = dict(os.environ)
    index = int(env.get("GIT_CONFIG_COUNT", "0"))
    for offset, (key, value) in enumerate((("maintenance.auto", "false"), ("gc.auto", "0"))):
        env[f"GIT_CONFIG_KEY_{index + offset}"] = key
        env[f"GIT_CONFIG_VALUE_{index + offset}"] = value
    env["GIT_CONFIG_COUNT"] = str(index + 2)
    return env


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True, timeout=15, env=env,
    ).stdout


def put(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content.encode() if isinstance(content, str) else content)


def commit(repo, env, message):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", message)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage_pins(repo, upstream, env):
    proof = {}
    for name in DEFINITIONS:
        stem = f"{STEM}/{name}"
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, env, "show", f"{PIN}:{stem}.toml")
        assert re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE) == [name.encode()]
        path = f"pins/{name}/hugo.toml"
        put(repo, path, source)
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{name}\s*", value):
                markers[match[1]].append(line + 1)
        proof[name] = {"definition": f"{stem}.yaml", "source": f"{stem}.toml", "fixture_path": path,
                       "definition_sha256": sha256(definition).hexdigest(),
                       "source_sha256": sha256(source).hexdigest(), "markers": markers}
    return proof


def observe(cli, repo, receipt, base, head, env, rule=RULE, expected=EXPECTED):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=rule, XDG_CACHE_HOME=str(receipt.parent / "cache"))
    run = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", receipt],
        cwd=repo, env=env, capture_output=True, timeout=50,
    )
    assert receipt.is_file(), run.stderr.decode()
    report = json.loads(receipt.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    coverage = report.get("analysisCoverage", [])
    assert run.returncode == 0 and not coverage, (coverage, run.stderr.decode())
    exact = {}
    for finding in report["findings"]:
        if finding["source"].get("ruleId") == rule:
            location = finding["location"]
            formed = location["range"]
            exact.setdefault(location["path"], []).append(
                [formed["startLine"], formed.get("endLine") or formed["startLine"]])
    assert exact == expected, exact
    return exact, coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    if args.candidate_sha is None:
        assert digest == ARCHIVE_HASH, digest
    env = no_maintenance_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-hugo-config-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static Hugo deployment configuration fixtures\n")
        base = commit(repo, env, "Fixture baseline")
        pins = stage_pins(repo, args.upstream, env)
        for path, text in SOURCES.items():
            put(repo, path, text)
        head = commit(repo, env, "Stage raw fixtures and Hugo configuration roles")
        exact, coverage = observe(args.cli, repo, stage / "report.json", base, head, env)
        result = {"archive_commit": args.candidate_sha or COMMIT, "archive_sha256": digest,
                  "semgrep_pin": PIN, "base": base, "head": head, "pins": pins, "native_rule": RULE,
                  "controls_sha256": {p: sha256(s.encode()).hexdigest() for p, s in SOURCES.items()},
                  "exact_findings": exact, "analysis_coverage": coverage}
        if args.candidate_sha:
            off, _ = observe(args.cli, repo, stage / "off.json", base, head, env, CANDIDATE, {})
            put(repo, ".autoreview/config.yaml", "artifactChecks:\n  hugoPublicProductionSites: " + json.dumps(SELECTED) + "\n")
            selected = commit(repo, env, "Select conventional public production sites")
            on, _ = observe(args.cli, repo, stage / "on.json", base, selected, env, CANDIDATE, CANDIDATE_EXPECTED)
            result["candidate"] = {"native_rule": CANDIDATE, "selected_head": selected, "off": off, "on": on}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
