"""Replay six pinned provider attribution definitions through the exact native CLI."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BASE = "6f28e110a166308bdb9f32f025ebf4a6de6a4ebe"
CONTROL_ROOT = Path(__file__).resolve().parent / "controls"
OAI = "openai-responses-safety-identifier-required"
ANT = "anthropic-messages-user-id-required"
OAI_BUDGET = "openai-chat-completion-output-budget-required"
ANT_BUDGET = "anthropic-messages-missing-max-tokens"
OPTIONS = "aiSdkAttribution"
CHECKS = ["openAiResponsesSafetyIdentifier", "anthropicMessagesUserId"]
GATED_RULES = {CHECKS[0]: OAI, CHECKS[1]: ANT}
IDS = (OAI, ANT, OAI_BUDGET, ANT_BUDGET)
SELECTION = ["production/**/*.py", "production/**/*.js", "production/**/*.ts"]


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(root, path, data):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def marker(data, label, rule):
    regex = re.compile(rf"^\s*(?:#|//)\s*{label}:\s*{re.escape(rule)}\s*$")
    return [line + 1 for line, text in enumerate(data.decode().splitlines(), 1) if regex.match(text)]


def mappings(repo, upstream):
    definitions = (
        ("openai-missing-safety-identifier", OAI, (6, 12), (6, 12)),
        ("anthropic-missing-metadata-user-id", ANT, (6, 13), (6, 13)),
        ("openai-missing-user-parameter", None, (7, 13), (6, 12)),
    )
    for family, candidate, javascript, python in definitions:
        for language, ext, (positive, clean) in (
            ("javascript", "js", javascript), ("python", "py", python)
        ):
            upstream_id = f"{family}-{language}"
            base = f"ai/ai-best-practices/{family}/{upstream_id}"
            definition, fixture = f"{base}.yaml", f"{base}.{ext}"
            raw = git(upstream, "show", f"{PIN}:{fixture}")
            yaml = git(upstream, "show", f"{PIN}:{definition}")
            assert f"id: {upstream_id}" in yaml.decode(), definition
            assert marker(raw, "ruleid", upstream_id) == [positive], fixture
            assert marker(raw, "ok", upstream_id) == [clean], fixture
            path = f"production/pinned/{upstream_id}.{ext}"
            write(repo, path, raw)
            yield dict(upstream_path=definition, upstream_id=upstream_id, proposed_native_id=candidate,
                       definition_sha256=sha256(yaml).hexdigest(), fixture_path=fixture,
                       fixture_sha256=sha256(raw).hexdigest(), replay_path=path,
                       upstream_positive=positive, upstream_clean=clean)


def controls(repo, include_typescript):
    selected_ids = {
        "attribution-openai": OAI,
        "attribution-anthropic": ANT,
        "baseline-openai-budget": OAI_BUDGET,
        "baseline-anthropic-budget": ANT_BUDGET,
    }
    roots = [CONTROL_ROOT]
    if include_typescript:
        roots.append(CONTROL_ROOT.with_name("typescript-controls"))
    for root in roots:
        for source in sorted(file for file in root.rglob("*") if file.is_file()):
            raw = source.read_bytes()
            path = source.relative_to(root).as_posix()
            write(repo, path, raw)
            marks = {}
            for line, text in enumerate(raw.decode().splitlines(), 1):
                for marker_id, native in selected_ids.items():
                    if text.endswith(marker_id):
                        marks.setdefault(native, []).append(line)
            yield dict(path=path, sha256=sha256(raw).hexdigest(), expectation_markers=marks)


def cases():
    yield "policy off", {}
    for check in CHECKS:
        yield check, {OPTIONS: [{"paths": SELECTION, "checks": [check]}]}
    yield "both policies", {OPTIONS: [{"paths": SELECTION, "checks": CHECKS}]}
    yield "nonmatching path", {OPTIONS: [{"paths": ["unrelated/**/*"], "checks": CHECKS}]}
    yield "both policies and existing budget probes", {
        OPTIONS: [{"paths": SELECTION, "checks": CHECKS}],
        "openAiChatCompletionBudget": True,
    }


def expected(snapshot, fixtures, controls, *, candidate):
    budget = snapshot.get("openAiChatCompletionBudget", False)
    selected = {
        GATED_RULES[check]
        for scope in snapshot.get(OPTIONS, [])
        if scope["paths"] == SELECTION
        for check in scope["checks"]
    } if candidate else set()
    hits = {}
    for fixture in fixtures:
        path = fixture["replay_path"]
        candidate_id = fixture["proposed_native_id"]
        if candidate_id in selected:
            hits.setdefault(path, {})[candidate_id] = [fixture["upstream_positive"]]
        if budget and candidate_id is None:
            hits.setdefault(path, {})[OAI_BUDGET] = [fixture["upstream_positive"], fixture["upstream_clean"]]
    for control in controls:
        for rule, lines in control["expectation_markers"].items():
            if rule == ANT_BUDGET or rule == OAI_BUDGET and budget or rule in selected:
                hits.setdefault(control["path"], {})[rule] = lines
    return hits


def replay(cli, repo, out, base, label, config, *, include_typescript):
    write(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": config}).encode())
    head = commit(repo, label)
    report_path = out / "report.json"
    report_path.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--aspects", "correctness,security", "--report-json", report_path],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS), XDG_CACHE_HOME=str(out / "cache")),
    )
    assert report_path.is_file(), run.stderr.decode()
    dict_ = json.loads(report_path.read_bytes())
    assert dict_["target"]["commits"]["head"] == head
    coverage = dict_.get("analysisCoverage", [])
    if include_typescript and coverage:
        assert run.returncode == 1 and all(
            issue["analyzer"] == "call-sequence"
            and issue["rule"] == "typescript-factory-promise-unobserved"
            and issue["reason"] == "typed_promise_source_unavailable"
            for issue in coverage
        ), (run.returncode, coverage, run.stderr.decode())
    else:
        assert run.returncode == 0 and not coverage, (
            run.returncode, coverage, run.stderr.decode(),
        )
    hits = {}
    for finding in dict_["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in IDS:
            continue
        location = finding["location"]
        hits.setdefault(location["path"], {}).setdefault(rule, []).append(location["range"]["startLine"])
    for by_rule in hits.values():
        for lines in by_rule.values():
            lines.sort()
    return dict(case=label, fixture_commit=head, policies=config, exact_native_hits=hits,
                analysis_coverage=coverage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--detector-commit")
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--include-typescript", action="store_true",
                        help="record the independent typed-promise coverage gap for bare TS fixtures")
    args = parser.parse_args()
    if bool(args.cli) != bool(args.detector_commit) or args.candidate and not args.cli:
        parser.error("specify both --cli and --detector-commit for a replay")
    with tempfile.TemporaryDirectory(prefix="autoreview-ai-attribution-") as tmp:
        out = Path(tmp)
        repo = out / "repo"
        repo.mkdir()
        if args.cli:
            git(repo, "init", "-q")
            base = commit(repo, "Empty base")
        fixtures = list(mappings(repo, args.upstream))
        authored = list(controls(repo, args.include_typescript))
        reports = []
        for label, config in cases():
            baseline = expected(config, fixtures, authored, candidate=False)
            candidate = expected(config, fixtures, authored, candidate=True)
            result = dict(case=label, policies=config)
            if args.cli:
                result = replay(args.cli, repo, out, base, label, config,
                                include_typescript=args.include_typescript)
                wanted = candidate if args.candidate else baseline
                assert result["exact_native_hits"] == wanted, (result, wanted)
            result["baseline_expectations"] = baseline
            result["candidate_expectations"] = candidate
            reports.append(result)
    cli_sha256 = None
    if args.cli:
        with args.cli.open("rb") as binary:
            cli_sha256 = file_digest(binary, "sha256").hexdigest()
    print(json.dumps(dict(semgrep_pin=PIN, compared_source_base=BASE, detector_commit=args.detector_commit,
                          cli_sha256=cli_sha256, mappings=fixtures, controls=authored, cases=reports,
                          included_typescript=args.include_typescript), indent=2))


if __name__ == "__main__":
    main()
