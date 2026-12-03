import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CORS = "python-asgi-cors-wildcard-origins"
BIDI = "bidi-control-character"
CORS_PATH = "python/fastapi/security/wildcard-cors.py"
BIDI_PATH = "generic/unicode/security/bidi.py"

cli, upstream = (Path(value).resolve(strict=True) for value in sys.argv[1:3])
detector_commit = sys.argv[3]


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo), "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def pinned(path):
    return git(upstream, "show", f"{PIN}:{path}")


CORS_CONTROL = b'''from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware as CORS

app = Starlette()
app.add_middleware(CORS, allow_origins=("*",))
app.add_middleware(CORS, allow_origins=["https://example.org"], allow_headers=["*"])
app.add_middleware(CORS, allow_origins=config())
temporary = ["*"]
temporary.clear()
app.add_middleware(CORS, allow_origins=temporary)
'''

expected = {
    CORS_PATH: {CORS: [12, 21]},
    BIDI_PATH: {BIDI: [43] * 6},
    "controls/starlette_policy.py": {CORS: [5]},
    "controls/directional_marks.txt": {},
}

with tempfile.TemporaryDirectory(prefix="autoreview-cors-bidi-") as directory:
    root = Path(directory)
    git(root, "init", "-q")
    git(root, "commit", "--allow-empty", "-qm", "Replay base")
    base = git(root, "rev-parse", "HEAD").decode().strip()
    sources = {
        CORS_PATH: pinned(CORS_PATH),
        BIDI_PATH: pinned(BIDI_PATH),
        "controls/starlette_policy.py": CORS_CONTROL,
        "controls/directional_marks.txt": "\u200eexample\u200f\n".encode(),
    }
    for path, source in sources.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source)
    git(root, "add", "--all")
    git(root, "commit", "-qm", "Pinned fixtures and clean controls")
    head = git(root, "rev-parse", "HEAD").decode().strip()
    report = root / "report.json"
    environment = dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=f"{CORS},{BIDI}",
                       XDG_CACHE_HOME=str(root / "cache"))
    subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=root, env=environment, capture_output=True, check=True,
    )
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"]["head"] == head
    observed = {path: {} for path in sources}
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in (CORS, BIDI):
            site = finding["location"]
            observed[site["path"]].setdefault(rule, []).append(site["range"]["startLine"])
    assert observed == expected, observed
    catalog = json.loads(subprocess.check_output([cli, "rules", "list", "--json"], cwd=root))
    entries = {entry["id"]: entry["kind"] for entry in catalog if entry["id"] in (CORS, BIDI)}
    assert entries == {CORS: "framework", BIDI: "native"}, entries
    for rule in entries:
        description = json.loads(subprocess.check_output(
            [cli, "rules", "describe", rule, "--json"], cwd=root
        ))
        assert description["id"] == rule and description["note"], description
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": detector_commit,
        "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
        "fixture_commit": head,
        "exact_rule_lines": observed,
        "catalog_entries": entries,
        "coverage_issues": len(result.get("analysisCoverage", [])),
    }, indent=2))
