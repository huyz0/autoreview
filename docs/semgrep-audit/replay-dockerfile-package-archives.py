"""Replay package archive and repository metadata cleanup as distinct effects."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
APT = "dockerfile-apt-package-archives-retained"
ZYPPER = "dockerfile-zypper-package-archives-retained"
APT_LISTS = "dockerfile-apt-package-lists-retained"
ZYPPER_METADATA = "dockerfile-zypper-metadata-cache-retained"
APK = "dockerfile-apk-cache-retained"
RULES = (APT, ZYPPER, APT_LISTS, ZYPPER_METADATA, APK)
PINNED = {
    "remove-package-cache": ([4, 7, 20], [11, 15, 24]),
    "missing-zypper-clean": ([5], [7, 9]),
    "missing-apk-no-cache": ([4, 9, 22], [13, 16, 19, 28, 35]),
}
APT_SOURCE = """FROM internal-debian-with-apt-cache:stable
RUN apt-get install -y ca-certificates
RUN apt-get install -y curl && apt-get clean
RUN apt-get install -y curl && apt-get autoclean
RUN apt-get update && apt-get clean
RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*
RUN apt-get clean && apt-get install -y git
RUN --mount=type=cache,target=/var/cache/apt apt-get install -y git
RUN apt-get install -y git && rm -rf /var/cache/apt/archives/*
RUN ["apt-get", "install", "-y", "git"]
RUN apt-get install -y git && false
RUN apt-get install -y git && apt-get clean || true
RUN echo "apt-get install git"
"""
ZYPPER_SOURCE = """FROM opensuse/leap:15.6
RUN zypper --non-interactive install --download-only ca-certificates
RUN zypper -n install -d ca-certificates && zypper clean
RUN zypper -n install -d ca-certificates && zypper clean --metadata
RUN zypper refresh && zypper clean
RUN zypper refresh && zypper -n install -d ca-certificates && zypper clean --all
RUN --mount=type=cache,target=/var/cache/zypp/packages zypper -n install -d ca-certificates
RUN ["zypper", "--non-interactive", "install", "--download-only", "ca-certificates"]
RUN zypper -n install ca-certificates
"""


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage(repo, upstream):
    evidence = {}
    (repo / "upstream").mkdir()
    (repo / "scope").mkdir()
    (repo / "outside").mkdir()
    (repo / "scope/apt.Dockerfile").write_text(APT_SOURCE, encoding="utf-8")
    (repo / "outside/apt.Dockerfile").write_text(APT_SOURCE, encoding="utf-8")
    (repo / "scope/zypper.Dockerfile").write_text(ZYPPER_SOURCE, encoding="utf-8")
    for rule, anchors in PINNED.items():
        path = f"dockerfile/best-practice/{rule}.dockerfile"
        raw = git(upstream, "show", f"{PIN}:{path}")
        observed = []
        for mark in ("ruleid", "ok"):
            marker = re.compile(rf"^\s*# {mark}: {re.escape(rule)}\s*$")
            observed.append([i + 2 for i, row in enumerate(raw.decode().splitlines())
                             if marker.match(row)])
        assert tuple(observed) == anchors, (path, observed, anchors)
        local = f"upstream/{rule}.Dockerfile"
        (repo / local).write_bytes(raw)
        evidence[rule] = {
            "upstream_path": path.replace(".dockerfile", ".yaml"),
            "pinned_fixture": path, "staged": local, "sha256": sha256(raw).hexdigest(),
            "positives": anchors[0], "clean": anchors[1],
        }
    return evidence


def observe(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULES),
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), result.stderr.decode()
    review = json.loads(report.read_bytes())
    assert result.returncode == 0 and not review.get("analysisCoverage"), (
        result.returncode, review.get("analysisCoverage"), result.stderr.decode(),
    )
    assert review["target"]["commits"]["head"] == head
    hits = {}
    for finding in review["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULES:
            loc = finding["location"]
            hits.setdefault(rule, {}).setdefault(loc["path"], []).append(loc["range"]["startLine"])
    return {rule: {path: sorted(lines) for path, lines in files.items()} for rule, files in hits.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    always = {
        APK: {"upstream/missing-apk-no-cache.Dockerfile": [22]},
        APT_LISTS: {"upstream/remove-package-cache.Dockerfile": [4, 11],
                    "scope/apt.Dockerfile": [5], "outside/apt.Dockerfile": [5]},
        ZYPPER_METADATA: {"scope/zypper.Dockerfile": [5]},
    }
    if not args.baseline:
        always[ZYPPER] = {"scope/zypper.Dockerfile": [2, 4, 8]}
    with tempfile.TemporaryDirectory(prefix="autoreview-docker-archives-") as tmp:
        output = Path(tmp)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        evidence = stage(repo, args.upstream)
        cfg = repo / ".autoreview/config.yaml"
        cfg.parent.mkdir()
        cases = []
        for label, paths in (("policy off", []), ("matching scope", ["scope/*.Dockerfile"]),
                             ("nonmatching scope", ["unrelated/*.Dockerfile"])):
            if args.baseline and paths:
                continue
            cfg.write_text(json.dumps({"artifactChecks": {"dockerfileAptRetainedArchives": paths}}))
            head = commit(repo, label)
            hits = observe(args.cli, repo, output, base, head)
            expected = dict(always)
            if label == "matching scope":
                expected[APT] = {"scope/apt.Dockerfile": [2, 4, 6, 7, 10, 12]}
            assert hits == expected, (label, hits, expected)
            cases.append({"case": label, "fixture_commit": head, "exact_native_hits": hits})
    with args.cli.open("rb") as executable:
        digest = file_digest(executable, "sha256").hexdigest()
    print(json.dumps({
        "semgrep_pin": PIN, "detector_commit": args.detector_commit, "cli_sha256": digest,
        "upstream_mappings": evidence, "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
