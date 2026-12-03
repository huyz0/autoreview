"""Replay exact Kubernetes SecurityContext fixtures and scoped policy controls."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
PREFIX = "yaml/kubernetes/security"
NON_ROOT = "kubernetes-run-as-non-root-policy"
ESCALATION = "kubernetes-allow-privilege-escalation"
PRIVILEGED = "kubernetes-privileged-container"
SECCOMP = "kubernetes-unconfined-seccomp"
STRICT = "kubernetes-require-no-privilege-escalation-policy"
OMISSION_RULES = {"allow-privilege-escalation", "allow-privilege-escalation-no-securitycontext"}
EXACT_RULES = (NON_ROOT, ESCALATION, PRIVILEGED, SECCOMP, STRICT)
BASELINE_MARKS = {
    "nonroot": NON_ROOT,
    "escalation": ESCALATION,
    "privileged": PRIVILEGED,
    "seccomp": SECCOMP,
}
UPSTREAM_MAPPINGS = {
    "run-as-non-root-container-level-missing-security-context": (NON_ROOT, True, [25]),
    "run-as-non-root-container-level": (NON_ROOT, True, [30]),
    "run-as-non-root-security-context-pod-level": (NON_ROOT, True, [42]),
    "run-as-non-root-unsafe-value": (NON_ROOT, True, [10, 22, 45]),
    "run-as-non-root": (NON_ROOT, True, [5]),
    "allow-privilege-escalation-no-securitycontext": (ESCALATION, True, [6]),
    "allow-privilege-escalation": (ESCALATION, True, [11]),
    "allow-privilege-escalation-true": (ESCALATION, True, [19, 23, 27]),
    "privileged-container": (PRIVILEGED, False, [5, 11]),
    "seccomp-confinement-disabled": (SECCOMP, False, [16]),
}
BASELINE_NON_ROOT_PINS = {
    "run-as-non-root-container-level-missing-security-context": [8, 10, 16, 23, 26, 48, 50, 56],
    "run-as-non-root-container-level": [8, 10, 16, 25, 27, 48, 50, 56],
    "run-as-non-root-security-context-pod-level": [8, 10, 16, 25, 27, 45, 47, 53],
    "run-as-non-root-unsafe-value": [10, 22, 45],
    "run-as-non-root": [7, 9, 15, 24, 26, 45, 47, 53],
}
CONTROL_DIR = Path(__file__).resolve().parent / "controls"
NON_ROOT_PATHS = ["prod/nonroot/**/*.yaml", "prod/controls/*.yaml"]
STRICT_PATHS = ["prod/container/allow-privilege-escalation*.yaml", "prod/controls/*.yaml"]


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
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


def marker_lines(data, rule, mark):
    regex = re.compile(rf"^\s*#\s*{mark}:\s*{re.escape(rule)}\s*$")
    return [line + 1 for line, text in enumerate(data.decode().splitlines(), 1) if regex.match(text)]


def stage(repo, upstream, candidate):
    mappings, controls = [], {}
    for rule, (native, has_fixed, positive) in UPSTREAM_MAPPINGS.items():
        definition = f"{PREFIX}/{rule}.yaml"
        yaml = git(upstream, "show", f"{PIN}:{definition}")
        assert re.search(rf"(?m)^- id: {re.escape(rule)}\s*$", yaml.decode()), definition
        records = []
        for fixed in (False, True) if has_fixed else (False,):
            name = f"{rule}{'.fixed' if fixed else ''}"
            source = f"{PREFIX}/{name}.test.yaml"
            raw = git(upstream, "show", f"{PIN}:{source}")
            positives = marker_lines(raw, rule, "ruleid")
            if not fixed:
                assert positives == positive, (source, positives, positive)
            family = "nonroot" if native == NON_ROOT else "container"
            path = f"prod/{family}/{name}.yaml"
            write(repo, path, raw)
            records.append(dict(path_at_pin=source, replay_path=path, fixed=fixed, sha256=sha256(raw).hexdigest(),
                                upstream_positive_anchors=positives,
                                upstream_clean_anchors=marker_lines(raw, rule, "ok")))
        active_native = STRICT if candidate and rule in OMISSION_RULES else native
        mappings.append(dict(upstream_path=definition, upstream_id=rule, existing_native_id=native,
                             replayed_native_id=active_native,
                             definition_sha256=sha256(yaml).hexdigest(), fixtures=records))

    files = sorted(CONTROL_DIR.glob("*.yaml"))
    if candidate:
        files.extend(sorted(CONTROL_DIR.with_name("candidate-controls").glob("*.yaml")))
    for file in files:
        source = file.read_bytes()
        path = f"prod/controls/{file.name}"
        write(repo, path, source)
        baseline = {}
        candidate_marks = []
        for line, text in enumerate(source.decode().splitlines(), 1):
            _, separator, value = text.partition("# baseline ")
            if separator:
                rule = BASELINE_MARKS[value.split()[0]]
                baseline.setdefault(rule, []).append(line)
            _, separator, value = text.partition("# candidate ")
            if separator:
                candidate_marks.append({"line": line, "reason": value})
        controls[path] = dict(sha256=sha256(source).hexdigest(), baseline=baseline,
                              candidate=candidate_marks)
    out_of_scope = (CONTROL_DIR / "nonroot.yaml").read_bytes()
    write(repo, "dev/nonroot.yaml", out_of_scope)
    controls["dev/nonroot.yaml"] = dict(sha256=sha256(out_of_scope).hexdigest(), baseline={}, candidate=[])
    if candidate:
        extra = "ape-scope.yaml"
        stored = (CONTROL_DIR.with_name("candidate-controls") / extra).read_bytes()
        write(repo, f"dev/{extra}", stored)
        controls[f"dev/{extra}"] = dict(
            sha256=sha256(stored).hexdigest(),
            baseline=controls[f"prod/controls/{extra}"]["baseline"],
            candidate=[],
        )
    return mappings, controls


def cases(candidate):
    yield "policy off", {}
    yield "non-root scoped", {"kubernetesRunAsNonRoot": NON_ROOT_PATHS}
    yield "nonmatching scope", {"kubernetesRunAsNonRoot": ["elsewhere/**/*.yaml"]}
    yield "proposed combined policy on", {
        "kubernetesRunAsNonRoot": NON_ROOT_PATHS,
        "kubernetesDisallowPrivilegeEscalation": STRICT_PATHS,
    }
    if candidate:
        yield "escalation only", {"kubernetesDisallowPrivilegeEscalation": STRICT_PATHS}


def replay(cli, repo, output, base, label, policies):
    write(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": policies}).encode())
    head = commit(repo, label)
    report = output / "report.json"
    report.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head, "--static-only",
         "--aspects", "security", "--report-json", report],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(EXACT_RULES),
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    assert result.returncode == 0 and not data.get("analysisCoverage"), (
        result.returncode, data.get("analysisCoverage"), result.stderr.decode(),
    )
    hits = {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in EXACT_RULES:
            location = finding["location"]
            path = location["path"]
            hits.setdefault(path, {}).setdefault(rule, []).append(location["range"]["startLine"])
    for by_rule in hits.values():
        for lines in by_rule.values():
            lines.sort()
    return dict(case=label, fixture_commit=head, policies=policies, exact_native_hits=hits)


def assert_baseline(case, controls):
    scoped = case["case"] in ("non-root scoped", "proposed combined policy on")
    hits = case["exact_native_hits"]
    for path, control in controls.items():
        expected = {key: value for key, value in control["baseline"].items() if scoped or key != NON_ROOT}
        assert hits.get(path, {}) == expected, (path, hits.get(path), expected)
    for upstream_id, wanted in BASELINE_NON_ROOT_PINS.items():
        path = f"prod/nonroot/{upstream_id}.yaml"
        assert hits.get(path, {}).get(NON_ROOT, []) == (wanted if scoped else []), (path, hits.get(path))
    # These raw pins have a real positive of a sibling rule and two missing declarations.
    assert hits["prod/container/allow-privilege-escalation-no-securitycontext.yaml"][ESCALATION] == [19]
    assert hits["prod/container/allow-privilege-escalation.yaml"][ESCALATION] == [19]
    assert hits["prod/container/allow-privilege-escalation-true.yaml"][ESCALATION] == [19, 23, 27]
    assert hits["prod/container/privileged-container.yaml"][PRIVILEGED] == [11]
    assert hits.get("prod/container/seccomp-confinement-disabled.yaml", {}) == {}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--candidate", action="store_true", help="compare an explicit candidate matrix")
    args = parser.parse_args()
    if args.candidate and not args.expected:
        parser.error("--candidate requires --expected")
    expected = {}
    if args.expected:
        expected = {case["case"]: case["exact_native_hits"]
                    for case in json.loads(args.expected.read_bytes())["cases"]}
    with tempfile.TemporaryDirectory(prefix="autoreview-kubernetes-security-context-") as tmp:
        output = Path(tmp)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        mappings, controls = stage(repo, args.upstream, args.candidate)
        results = []
        for label, policies in cases(args.candidate):
            case = replay(args.cli, repo, output, base, label, policies)
            if not args.candidate:
                assert_baseline(case, controls)
            if expected:
                assert case["exact_native_hits"] == expected[label], (case, expected[label])
            results.append(case)
    with args.cli.open("rb") as executable:
        digest = file_digest(executable, "sha256").hexdigest()
    print(json.dumps(dict(semgrep_pin=PIN, detector_commit=args.detector_commit, cli_sha256=digest,
                          native_rule_ids=EXACT_RULES, mappings=mappings, controls=controls, cases=results), indent=2))


if __name__ == "__main__":
    main()
