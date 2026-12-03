"""Statically replay the pinned Python SDK loop and reachable clean controls."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "python-ai-sdk-call-in-loop-without-exit"
FIXTURE = "ai/ai-best-practices/agent-unbounded-loop/agent-unbounded-loop.py"
cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
gemini_controls = '--gemini' in sys.argv[4:]


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", root, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


with tempfile.TemporaryDirectory(prefix="autoreview-sdk-loop-") as directory:
    output = Path(directory)
    repo = output / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    source = git(upstream, "show", f"{PIN}:{FIXTURE}")
    (repo / "pinned.py").write_bytes(source)
    _, marker, clean = source.partition(b"# With a break condition")
    assert marker
    setup = b"\n".join(source.splitlines()[:2]) + b"\n\n"
    (repo / "reachable_break.py").write_bytes(setup + marker + clean)
    (repo / "bounded_return.py").write_bytes(
        setup + b"def request():\n    while True:\n"
        b"        return client.chat.completions.create(messages=[])\n"
    )
    (repo / "unrelated.py").write_text(
        "while True:\n    unrelated.chat.completions.create(messages=[])\n"
    )
    if gemini_controls:
        (repo / "legacy_gemini.py").write_text(
            "import google.generativeai as genai\n"
            "model = genai.GenerativeModel('gemini-2.0-flash')\n\n"
            "while True:\n    model.generate_content('status')\n"
        )
        (repo / "modern_gemini.py").write_text(
            "from google import genai\n\n"
            "async def poll():\n    client = genai.Client()\n    while True:\n"
            "        await client.aio.models.generate_content(model='gemini-2.0-flash', contents='status')\n"
        )
        (repo / "gemini_with_exit.py").write_text(
            "from google import genai\nclient = genai.Client()\n"
            "while True:\n"
            "    result = client.models.generate_content(model='gemini-2.0-flash', contents='status')\n"
            "    if result:\n        break\n"
        )
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", "Pinned SDK loop and separate clean control")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    report = output / "report.json"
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
    expected = {"pinned.py": [7]}
    if gemini_controls:
        expected.update({"legacy_gemini.py": [5], "modern_gemini.py": [6]})
    assert observed == expected, observed
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": sys.argv[3],
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "rule_id": RULE,
        "upstream_path": FIXTURE,
        "fixture_commit": head,
        "exact_native_hits": observed,
        "gemini_controls": gemini_controls,
        "clean_control_context": "Pinned break loop was also replayed as a separate reachable case.",
        "other_analysis_coverage": data.get("analysisCoverage", []),
    }, indent=2))
