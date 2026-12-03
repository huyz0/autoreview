import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

pin = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
upstream = Path(sys.argv[2]).resolve(strict=True)
cli = Path(sys.argv[1]).resolve()
secret_id = "dockerfile-secret-in-build-arg-or-env"
zypper_id = "dockerfile-zypper-metadata-cache-retained"
native_ids = (secret_id, zypper_id)


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], stderr=subprocess.PIPE)


def pinned(path):
    return git(upstream, "show", f"{pin}:{path}").decode()


secret_path = "dockerfile/security/secret-in-build-arg.dockerfile"
zypper_path = "dockerfile/best-practice/missing-zypper-clean.dockerfile"
secret = pinned(secret_path)
zypper = pinned(zypper_path)
secret_positive_lines = [n for n, line in enumerate(secret.splitlines(), 2) if "ruleid: secret-in-build-arg" in line]
zypper_positive_lines = [n for n, line in enumerate(zypper.splitlines(), 2) if "ruleid: missing-zypper-clean" in line]
pinned_canary = re.search(r'^ARG AUTH_TOKEN="([^"]+)"$', secret, re.MULTILINE)[1].encode()
canary = b"demo-docker-closure-placeholder"
adapted_zypper = zypper.replace("zypper install -y httpd=2.4.46", "zypper refresh").replace("zypper clean", "zypper clean --all")
assert adapted_zypper != zypper
cases = [
    ("Pinned credential names", secret_path, secret, {secret_id: secret_positive_lines}),
    ("Pinned Zypper ordinary installs", zypper_path, zypper, {}),
    ("Pinned Zypper control shape with explicit metadata refresh and all-cache cleanup",
     zypper_path, adapted_zypper, {zypper_id: zypper_positive_lines}),
    ("Ordinary package-cache cleanup leaves refresh metadata", "controls/Dockerfile",
     "FROM opensuse/leap:15.6\nRUN zypper refresh && zypper clean\n", {zypper_id: [2]}),
    ("Credential-name and secret-mount clean controls", "controls/Dockerfile",
     "FROM alpine:3.21\n"
     "ARG SECRET_KEY_BASE_FILE=/run/secrets/app\n"
     "ARG SERVICE_SECRET_KEY_BASE=dev-name\n"
     "ENV DJANGO_SECRET_KEY_FILE=/run/secrets/app\n"
     "ARG SERVICE_KEY=identifier\n"
     "RUN --mount=type=secret,id=secret_key true\n", {}),
    ("Existing names and case-insensitive secret-key variables remain redacted", "controls/Dockerfile",
     "FROM alpine:3.21\n"
     f"ARG AUTH_TOKEN={canary.decode()}\n"
     f"ENV web_secret_key={canary.decode()}\n", {secret_id: [2, 3]}),
]

with tempfile.TemporaryDirectory(prefix="dockerfile-closure-") as temp:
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
        cache = directory / "cache"
        run = subprocess.run(
            [str(cli), "diff", "--base", base, "--head", head, "--static-only",
             "--changed-lines", "--expected-head", head, "--report-json", str(report)],
            cwd=repo, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(native_ids), XDG_CACHE_HOME=str(cache)),
        )
        assert run.returncode == 0 and report.is_file(), f"static replay failed: {title}"
        outputs = [run.stdout, run.stderr, report.read_bytes()]
        outputs.extend(f.read_bytes() for f in cache.glob("autoreview/*/runs/*/report.*"))
        assert not any(value in output for value in [pinned_canary, canary] for output in outputs), title
        hits = {}
        for finding in json.loads(outputs[2])["findings"]:
            rule = finding["source"].get("ruleId")
            if rule in native_ids:
                assert finding["location"]["path"] == path
                hits.setdefault(rule, []).append(finding["location"]["range"]["startLine"])
        for lines in hits.values():
            lines.sort()
        assert hits == expected, f"{title}: observed {hits}, expected {expected}"
        receipts.append({"case": title, "fixture_path": path, "fixture_commit": head,
                         "exact_native_hits": hits, "credential_excerpts_redacted": True})
        print(title, head[:12], hits)
        report.unlink()

Path(__file__).with_name("receipt.json").write_text(json.dumps({
    "semgrep_pin": pin,
    "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
    "fixture_base": base,
    "cases": receipts,
}, indent=2) + "\n")
