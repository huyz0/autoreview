import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

pin = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
upstream = Path(sys.argv[2]).resolve(strict=True)
cli = Path(sys.argv[1]).resolve()
mcp_id = "claude-code-project-mcp-auto-approval"
sandbox_id = "claude-code-project-sandbox-weakened"
native_ids = (mcp_id, sandbox_id)


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], stderr=subprocess.PIPE)


def pinned(name):
    upstream_path = f"ai/ai-best-practices/{name}/{name}.settings.json"
    return git(upstream, "show", f"{pin}:{upstream_path}").decode()


def remove_annotations(source):
    return "\n".join("" if line.lstrip().startswith("//") else line for line in source.split("\n"))


auto = pinned("claude-settings-auto-enable-mcp")
sandbox = pinned("claude-settings-bypass-permissions")
auto_annotations_removed = remove_annotations(auto)
sandbox_annotations_removed = remove_annotations(sandbox)
auto_line = next(i for i, line in enumerate(auto.splitlines(), 1)
                 if '"enableAllProjectMcpServers": true' in line)
sandbox_line = next(i for i, line in enumerate(sandbox.splitlines(), 1)
                    if '"enableWeakerNestedSandbox": true' in line)

auto_isolated = "\n".join([*auto_annotations_removed.splitlines()[:auto_line - 1],
                           auto.splitlines()[auto_line - 1].rstrip(","), "}\n"])
sandbox_adapted = "\n".join(["{", '  "sandbox": {', '    "enabled": true,',
                             *([""] * (sandbox_line - 4)),
                             "  " + sandbox.splitlines()[sandbox_line - 1].rstrip(","), "  }", "}\n"])
assert json.loads(auto_annotations_removed)["enableAllProjectMcpServers"] is False
assert json.loads(auto_isolated)["enableAllProjectMcpServers"] is True
assert json.loads(sandbox_adapted)["sandbox"] == {"enabled": True, "enableWeakerNestedSandbox": True}

cases = [
    ("MCP raw pinned annotations", auto, {}),
    ("MCP pinned annotation removal and overridden duplicate", auto_annotations_removed, {}),
    ("MCP isolated pinned positive", auto_isolated, {mcp_id: [auto_line]}),
    ("Sandbox raw pinned annotations", sandbox, {}),
    ("Sandbox pinned flattened keys and obsolete mode", sandbox_annotations_removed, {}),
    ("Sandbox pinned true value in its documented scope", sandbox_adapted, {sandbox_id: [sandbox_line]}),
]

with tempfile.TemporaryDirectory(prefix="claude-settings-pinned-") as directory:
    root = Path(directory) / "repo"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.name", "Fixture replay")
    git(root, "config", "user.email", "fixture@example.invalid")
    git(root, "commit", "-qm", "Initialize fixture", "--allow-empty")
    base = git(root, "rev-parse", "HEAD").decode().strip()
    fixture = root / ".claude/settings.json"
    fixture.parent.mkdir()
    for title, source, expected in cases:
        fixture.write_text(source)
        git(root, "add", "-A")
        git(root, "commit", "-qm", title)
        head = git(root, "rev-parse", "HEAD").decode().strip()
        report = Path(directory) / "report.json"
        run = subprocess.run(
            [str(cli), "diff", "--base", base, "--head", head, "--static-only",
             "--changed-lines", "--aspects", "security", "--expected-head", head, "--report-json", str(report)],
            cwd=root, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(native_ids),
                     XDG_CACHE_HOME=str(Path(directory) / "cache")),
        )
        assert run.returncode == 0 and report.is_file(), f"static replay failed: {title}"
        blob = json.loads(report.read_text())
        hits = {}
        for finding in blob["findings"]:
            rule = finding["source"].get("ruleId")
            if rule in native_ids:
                hits.setdefault(rule, []).append(finding["location"]["range"]["startLine"])
        assert hits == expected, f"{title}: observed {hits}, expected {expected}"
        print(title, head[:12], hits)
        report.unlink()
