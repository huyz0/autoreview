"""Replay four C#/.NET API rule definitions and independent valid framework controls."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BASE = "4b50689162423b68d555f7e3f34fd904846c9097"
LOGGING = "csharp-logger-interpolated-message"
EPSILON = "csharp-double-epsilon-as-tolerance"
REGION = "correctness-regioninfo-interop"
TLS = "correctness-sslcertificatetrust-handshake-no-trust"
IDS = (LOGGING, EPSILON, REGION, TLS)
CONTROL_ROOT = Path(__file__).resolve().parent / "controls"
MAPPINGS = (
    ("csharp/lang/best-practice/structured-logging", "structured-logging", LOGGING,
     [18, 37, 53, 59], [15, 34, 50, 68], False, []),
    ("csharp/lang/correctness/double/double-epsilon-equality", "correctness-double-epsilon-equality", EPSILON,
     [22, 27, 32], [39, 45, 51, 58, 65], False, [22, 27]),
    ("csharp/lang/correctness/regioninfo/regioninfo-interop", REGION, REGION,
     [19], [21], False, []),
    ("csharp/lang/correctness/sslcertificatetrust/sslcertificatetrust-handshake-no-trust", TLS, TLS,
     [4, 9, 19, 24], [14, 29], True, []),
)
MARKS = {
    "logging": LOGGING,
    "epsilon": EPSILON,
    "region": REGION,
    "tls": TLS,
}


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(root, path, data):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def marker(data, kind, rule):
    rule_text = rf":\s*{re.escape(rule)}" if kind == "ruleid" else rf"(?::\s*{re.escape(rule)})?"
    regex = re.compile(rf"^\s*//\s*{kind}{rule_text}\s*$")
    return [line + 1 for line, text in enumerate(data.decode().splitlines(), 1) if regex.match(text)]


def adapt(pinned, rule):
    if rule == REGION:
        return b"using System.IO;\nusing System.IO.Pipes;\n" + pinned, [21]
    if rule == TLS:
        lines = pinned.decode().splitlines(keepends=True)
        # The original parameters do not declare the consumed trust objects.
        for index in (1, 6, 11):
            lines[index] = lines[index].replace("string arg1", "X509Certificate2Collection certCollection")
        for index in (16, 21, 26):
            lines[index] = lines[index].replace("string arg1", "X509Store certCollection")
        body = "".join(lines).replace("sendTrustInHandshake=true", "sendTrustInHandshake: true")
        imports = "using System.Net.Security;\nusing System.Security.Cryptography.X509Certificates;\n"
        return (imports + body).encode(), [6, 11, 21, 26]
    raise ValueError(rule)


def stage(repo, upstream, improvements):
    records = []
    expected = {}
    for prefix, rule, native_id, positive, clean, has_fixed, raw_hits in MAPPINGS:
        definition = git(upstream, "show", f"{PIN}:{prefix}.yaml")
        assert f"id: {rule}" in definition.decode(), prefix
        snapshots = []
        for fixed in (False, True) if has_fixed else (False,):
            source = f"{prefix}{'.fixed' if fixed else ''}.cs"
            data = git(upstream, "show", f"{PIN}:{source}")
            assert marker(data, "ruleid", rule) == positive, source
            assert marker(data, "ok", rule) == clean, source
            path = f"pinned/{Path(source).name}"
            write(repo, path, data)
            snapshots.append(dict(path_at_pin=source, replay_path=path, sha256=sha256(data).hexdigest(),
                                  upstream_positive=positive, upstream_clean=clean, fixed=fixed))
            if not fixed:
                hits = [37] if native_id == LOGGING and "logging" in improvements else raw_hits
                if hits:
                    expected[path] = {native_id: hits}
            if not fixed and rule in (REGION, TLS):
                adapted, hits = adapt(data, rule)
                path = f"adapted/{Path(source).name}"
                write(repo, path, adapted)
                expected[path] = {native_id: hits}
                snapshots.append(dict(path_at_pin=source, replay_path=path,
                                      sha256=sha256(adapted).hexdigest(),
                                      adapted=True, source_anchor_offset=2,
                                      expected_native_hits=hits))
        records.append(dict(upstream_path=f"{prefix}.yaml", upstream_id=rule, current_native_id=native_id,
                            definition_sha256=sha256(definition).hexdigest(), fixtures=snapshots))
    controls = []
    for file in sorted(CONTROL_ROOT.glob("*.cs")):
        path = f"controls/{file.name}"
        data = file.read_bytes()
        write(repo, path, data)
        baseline, candidate, semantic = {}, {}, []
        for line, text in enumerate(data.decode().splitlines(), 1):
            for role, cases in (("baseline", baseline), ("proposed", candidate)):
                for label, native_id in MARKS.items():
                    if text.endswith(f"// {role}-{label}"):
                        cases.setdefault(native_id, []).append(line)
            if text.endswith("// documented-runtime-region-output"):
                semantic.append(line)
        controls.append(dict(replay_path=path, sha256=sha256(data).hexdigest(),
                             baseline_expectations=baseline, proposed_additional_hits=candidate,
                             documented_semantic_difference_lines=semantic))
        wanted = {rule: sorted(set(lines)) for rule, lines in baseline.items()}
        for name in improvements:
            rule = MARKS[name]
            if rule in candidate:
                wanted[rule] = sorted(set(wanted.get(rule, []) + candidate[rule]))
        if wanted:
            expected[path] = wanted
    return records, controls, expected


def replay(cli, repo, output, base, head):
    report = output / "report.json"
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head, "--static-only",
         "--aspects", "correctness,maintainability", "--report-json", report],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS), XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    assert result.returncode == 0 and not data.get("analysisCoverage"), (
        result.returncode, data.get("analysisCoverage"), result.stderr.decode(),
    )
    hits = {}
    for finding in data["findings"]:
        rule_id = finding["source"].get("ruleId")
        if rule_id not in IDS:
            continue
        loc = finding["location"]
        path, line = loc["path"], loc["range"]["startLine"]
        hits.setdefault(path, {}).setdefault(rule_id, []).append(line)
    for by_rule in hits.values():
        for lines in by_rule.values():
            lines.sort()
    return hits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--detector-commit")
    parser.add_argument("--improvement", action="append", default=[], choices=["region", "logging"])
    args = parser.parse_args()
    if bool(args.cli) != bool(args.detector_commit):
        parser.error("specify both --cli and --detector-commit to verify a baseline")
    head = digest = hits = None
    with tempfile.TemporaryDirectory(prefix="autoreview-dotnet-api-correctness-") as tmp:
        output = Path(tmp)
        repo = output / "repo"
        repo.mkdir()
        if args.cli:
            git(repo, "init", "-q")
            base = commit(repo, "Empty base")
        records, controls, expected = stage(repo, args.upstream, args.improvement)
        if args.cli:
            head = commit(repo, "Pinned C# API cases, resolved fixture copies and independent controls")
            hits = replay(args.cli, repo, output, base, head)
            assert hits == expected, (hits, expected)
            with args.cli.open("rb") as executable:
                digest = file_digest(executable, "sha256").hexdigest()
    print(json.dumps(dict(semgrep_pin=PIN, compared_source_base=BASE, detector_commit=args.detector_commit,
                          cli_sha256=digest, fixture_commit=head, mappings=records,
                          controls=controls, improvements=args.improvement, expected_hits=expected,
                          exact_native_hits=hits), indent=2))


if __name__ == "__main__":
    main()
