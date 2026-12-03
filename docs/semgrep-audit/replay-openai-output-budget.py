"""Replay pinned Chat Completions positions under explicit repository policy."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "openai-chat-completion-output-budget-required"
ROOT = "ai/ai-best-practices/openai-missing-max-tokens"
EXPECTED = {
    "openai-missing-max-tokens-javascript.js": [7],
    "openai-missing-max-tokens-python.py": [6],
}
cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


with tempfile.TemporaryDirectory(prefix="autoreview-openai-output-budget-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty fixture base")
    (repo / ".autoreview").mkdir()
    for filename in EXPECTED:
        (repo / filename).write_bytes(git(upstream, "show", f"{PIN}:{ROOT}/{filename}"))
    (repo / "control.js").write_text(
        'const OpenAI = require("openai");\n'
        'const client = new OpenAI();\n'
        'client.chat.completions.create({model: "gpt-4", messages: [], max_completion_tokens: 256});\n'
        'unrelated.chat.completions.create({model: "gpt-4", messages: []});\n'
    )
    (repo / "control.py").write_text(
        'from openai import OpenAI\nclient = OpenAI()\n'
        'client.chat.completions.create(model="gpt-4", messages=[], max_completion_tokens=256)\n'
        'unrelated.chat.completions.create(model="gpt-4", messages=[])\n'
    )
    report = output / "report.json"
    cases = []
    for case, config, expected in (
        ("policy disabled", "{}\n", {}),
        ("output budget required", "artifactChecks:\n  openAiChatCompletionBudget: true\n", EXPECTED),
    ):
        (repo / ".autoreview" / "config.yaml").write_text(config)
        head = commit(repo, case)
        report.unlink(missing_ok=True)
        run = subprocess.run(
            [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
             "--static-only", "--report-json", report],
            cwd=repo, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(output / "cache")),
        )
        assert run.returncode == 0 and report.is_file(), run.stderr.decode()
        data = json.loads(report.read_bytes())
        assert data["target"]["commits"]["head"] == head
        observed = {}
        for finding in data["findings"]:
            if finding["source"].get("ruleId") == RULE:
                loc = finding["location"]
                observed.setdefault(loc["path"], []).append(loc["range"]["startLine"])
        assert observed == expected, (observed, expected)
        assert not data.get("analysisCoverage"), data.get("analysisCoverage")
        cases.append({"case": case, "fixture_commit": head, "exact_native_hits": observed})
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "rule_id": RULE,
        "upstream_paths": [f"{ROOT}/{filename}" for filename in EXPECTED],
        "cases": cases,
    }, indent=2))
