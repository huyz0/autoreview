import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

pin = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
upstream = Path(sys.argv[2]).resolve(strict=True)
cli = Path(sys.argv[1]).resolve()
message_id = "semgrep-config-empty-rule-message"
separator_id = "semgrep-config-missing-pattern-list-separator"
native_ids = (message_id, separator_id)


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], stderr=subprocess.PIPE)


def pinned(name, rule):
    path = f"yaml/semgrep/{name}.test.yaml"
    text = git(upstream, "show", f"{pin}:{path}").decode()
    line = next(i for i, value in enumerate(text.splitlines(), 2) if f"ruleid: {rule}" in value)
    return path, text, line


blank_path, blank, blank_line = pinned("empty-message", "empty-message")
fused_path, fused, fused_line = pinned("key-indentation", "yaml-key-indentation-check")
fixed_blank = blank.replace("message: >-\n", "message: >-\n      Check the result of the subprocess call.\n", 1)
fixed_fused = fused.replace("-pattern: |\n        bar", "- pattern: |\n          bar", 1)
assert fixed_blank != blank and fixed_fused != fused

cases = [
    ("Pinned blank message", blank_path, blank, {message_id: [blank_line]}),
    ("Pinned missing list separator", fused_path, fused, {separator_id: [fused_line]}),
    ("Blank message repaired", blank_path, fixed_blank, {}),
    ("List separator repaired", fused_path, fixed_fused, {}),
]

with tempfile.TemporaryDirectory(prefix="semgrep-config-pinned-") as temp:
    directory = Path(temp)
    repo = directory / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Fixture replay")
    git(repo, "config", "user.email", "fixture@example.invalid")
    git(repo, "commit", "-qm", "Initialize fixture", "--allow-empty")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    receipts = []
    for title, path, source, expected in cases:
        git(repo, "checkout", "--quiet", "--detach", base)
        fixture = repo / path
        fixture.parent.mkdir(parents=True, exist_ok=True)
        fixture.write_text(source)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", title)
        head = git(repo, "rev-parse", "HEAD").decode().strip()
        report = directory / "report.json"
        run = subprocess.run(
            [str(cli), "diff", "--base", base, "--head", head, "--static-only",
             "--changed-lines", "--aspects", "correctness", "--expected-head", head,
             "--report-json", str(report)],
            cwd=repo, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(native_ids),
                     XDG_CACHE_HOME=str(directory / "cache")),
        )
        assert run.returncode == 0 and report.is_file(), f"static replay failed: {title}"
        data = json.loads(report.read_text())
        hits = {}
        for finding in data["findings"]:
            rule = finding["source"].get("ruleId")
            if rule in native_ids:
                assert finding["location"]["path"] == path
                hits.setdefault(rule, []).append(finding["location"]["range"]["startLine"])
        assert hits == expected, f"{title}: observed {hits}, expected {expected}"
        receipts.append({"case": title, "fixture_path": path, "fixture_commit": head,
                         "exact_native_hits": hits})
        print(title, head[:12], hits)
        report.unlink()
