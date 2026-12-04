"""Replay the exact scoped Django CSRF session POST rule."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import tempfile

import replay


RULE = "python-django-csrf-exempt-session-post"
SETTING = "djangoCsrfExemptSessionPosts"
SELECTED = "controls/browser_views.py"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--detector-commit", required=True)
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    replay.COMPARATORS.add(RULE)
    with tempfile.TemporaryDirectory(prefix="autoreview-django-session-post-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        replay.git(repo, "init", "-q")
        replay.put(repo, "requirements.txt", "Django==5.2\n")
        base = replay.commit(repo, "Django fixture dependency")
        pins = replay.stage_pins(repo, args.upstream)
        controls = replay.stage_controls(repo)
        cases = {}
        for label, paths, expected in (
            ("policy off", [], []),
            ("excluded URLConf", ["excluded/**"], []),
            ("selected URLConf", [SELECTED, "controls/csrf_shadow.py", "pinned/*.py"],
             [[RULE, SELECTED, line] for line in (9, 22)]),
        ):
            replay.put(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": {SETTING: paths}}))
            head = replay.commit(repo, label)
            run = replay.scan(args.cli, repo, output, base, head)
            hits = [finding for finding in run["exact_comparators"] if finding[0] == RULE]
            assert hits == expected, (label, hits, expected)
            assert all(skip.get("rule") != RULE for skip in run["analysis_coverage"]), run
            cases[label] = run
    print(json.dumps({"detector_commit": args.detector_commit, "cli_sha256": digest,
                      "semgrep_pin": replay.PIN, "pinned": pins, "controls": controls,
                      "cases": cases}, indent=2))


if __name__ == "__main__":
    main()
