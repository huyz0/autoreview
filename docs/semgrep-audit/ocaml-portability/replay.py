"""Replay the OCaml portability matrix or measure the adjacent baseline rule."""

import argparse
from hashlib import sha256, file_digest
import json
import os
from pathlib import Path
import subprocess
import tempfile

HOME_DIR = Path(__file__).resolve().parent
LEGACY = "ocaml-temporary-file-reopened-by-name"
LEGACY_FIXTURE = "legacy/stdlib_race.ml"
LEGACY_SOURCE = b"""let reopen_sample () =
  let path = Stdlib.Filename.temp_file "sample" ".txt" in
  Stdlib.open_out path
"""


def git(repo, *args):
    return subprocess.check_output([
        "git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
        "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args,
    ], stderr=subprocess.PIPE)


def write(repo, path, data):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage_fixtures(repo, upstream, matrix):
    for mapping in matrix["mappings"]:
        for key, field in (("upstream_path", "definition_sha256"), ("fixture_path", "fixture_sha256")):
            path = mapping[key]
            data = git(upstream, "show", f"{matrix['semgrep_pin']}:{path}")
            assert sha256(data).hexdigest() == mapping[field], path
            if key == "fixture_path":
                write(repo, f"production/pinned/{Path(path).name}", data)
    for path, fixture in matrix["controls"].items():
        write(repo, path, (HOME_DIR / fixture).read_bytes())
    write(repo, LEGACY_FIXTURE, LEGACY_SOURCE)


def replay(cli, repo, output, base, case, rule_id):
    config = {"artifactChecks": {"ocamlPortability": case["scopes"]}} if case["scopes"] else {}
    write(repo, ".autoreview/config.yaml", json.dumps(config).encode())
    head = commit(repo, case["label"])
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "correctness,security", "--static-only", "--report-json", report_path],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=f"{rule_id},{LEGACY}",
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report_path.is_file(), result.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head, report["target"]
    assert result.returncode == 0 and not report.get("analysisCoverage"), (
        result.returncode, report.get("analysisCoverage"), result.stderr.decode(),
    )
    native, baseline = {}, {}
    for finding in report["findings"]:
        id_ = finding["source"].get("ruleId")
        if id_ not in (rule_id, LEGACY):
            continue
        location = finding["location"]
        hits = native if id_ == rule_id else baseline
        hits.setdefault(location["path"], []).append(location["range"]["startLine"])
    native = {path: sorted(lines) for path, lines in native.items()}
    assert native == case["exact_native_hits"], (case, native)
    assert baseline == {LEGACY_FIXTURE: [3]}, baseline
    return dict(label=case["label"], fixture_commit=head, portability_hits=native, adjacent_hits=baseline)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--baseline", action="store_true", help="run the unconfigured baseline case only")
    args = parser.parse_args()
    matrix = json.loads((HOME_DIR / "matrix.json").read_bytes())
    cases = matrix["cases"][:1] if args.baseline else matrix["cases"]
    with tempfile.TemporaryDirectory(prefix="autoreview-ocaml-portability-") as tmp:
        output = Path(tmp)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        stage_fixtures(repo, args.upstream, matrix)
        results = [replay(args.cli, repo, output, base, case, matrix["proposed_rule_id"]) for case in cases]
    with args.cli.open("rb") as executable:
        cli_sha256 = file_digest(executable, "sha256").hexdigest()
    print(json.dumps(dict(semgrep_pin=matrix["semgrep_pin"], detector_commit=args.detector_commit,
                          cli_sha256=cli_sha256, cases=results), indent=2))


if __name__ == "__main__":
    main()
