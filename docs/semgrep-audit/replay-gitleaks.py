"""Compare pinned Semgrep credential definitions with opt-in local Gitleaks."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import yaml

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
NATIVE = "gitleaks-detected-credential"
FAMILY = "generic/secrets/gitleaks"
MARKER = re.compile(r"\b(ruleid|ok|todoruleid|todook):\s*(.+)$")


def git(repo, *args, raw=False):
    result = subprocess.check_output(
        ["git", "-C", str(repo), "-c", "user.name=Static fixture",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
    )
    return result if raw else result.decode().strip()


def read_pinned(upstream):
    names = git(upstream, "ls-tree", "-rz", "--name-only", PIN, "--", FAMILY, raw=True)
    names = names.rstrip(b"\0").decode().split("\0")
    definitions = {}
    fixtures = {}
    for name in names:
        contents = git(upstream, "show", f"{PIN}:{name}", raw=True)
        if name.endswith((".yaml", ".yml")):
            for document in yaml.load_all(contents, Loader=yaml.CSafeLoader):
                if isinstance(document, dict):
                    for rule in document.get("rules", []):
                        if isinstance(rule, dict) and "id" in rule and "languages" in rule:
                            definitions[(name, rule["id"])] = rule
        else:
            fixtures[name] = contents
    return definitions, fixtures


def run(cli, gitleaks, root, base, head, report):
    env = dict(os.environ, XDG_CACHE_HOME=str(root.parent / "cache"))
    env["PATH"] = str(gitleaks.parent) + os.pathsep + env["PATH"]
    cmd = [str(cli), "diff", "--base", base, "--head", head, "--expected-head", head,
           "--static-only", "--aspects", "security", "--subcategories", "build.secret-handling",
           "--no-finding-details", "--report-json", str(report)]
    response = subprocess.run(cmd, cwd=root, capture_output=True, env=env)
    if response.returncode not in (0, 1) or not report.is_file():
        diagnostic = response.stderr.decode(errors="replace").splitlines()
        summaries = [line for line in diagnostic if line.startswith(("Error:", "Usage:", "error:"))]
        qualified = " / ".join(summaries[:3])
        raise RuntimeError(f"AutoReview fixture replay failed with exit {response.returncode}: {qualified}")
    result = json.loads(report.read_bytes())
    coverage = result.get("analysisCoverage", [])
    if any(issue.get("analyzer") == "gitleaks" for issue in coverage):
        raise RuntimeError("AutoReview Gitleaks coverage was incomplete")
    if response.returncode and b"review incomplete" not in response.stderr:
        raise RuntimeError("AutoReview failed for a reason other than reported coverage")
    return result


def local_signatures(binary, root):
    temp = root.parent
    config = temp / "gitleaks.toml"
    config.write_text("[extend]\nuseDefault = true\n")
    lookup = temp / "report.tmpl"
    lookup.write_text('[{{range $i, $f := .}}{{if $i}},{{end}}{{toJson (dict "file" $f.File "rule" $f.RuleID "line" $f.StartLine "end" $f.EndLine)}}{{end}}]')
    report = temp / "signatures.json"
    ignore = temp / "empty.ignore"
    ignore.touch()
    result = subprocess.run(
        [str(binary), "dir", "--no-banner", "--redact=100", "--ignore-gitleaks-allow",
         "--exit-code", "7", "--report-format", "template", "--report-template", str(lookup),
         "--report-path", str(report), "--gitleaks-ignore-path", str(ignore), "--config", str(config), "."],
        cwd=root / "samples", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={},
    )
    if result.returncode not in [0, 7] or not report.is_file():
        raise RuntimeError(f"Local Gitleaks fixture replay failed with exit {result.returncode}")
    signatures = defaultdict(set)
    for finding in json.loads(report.read_bytes()):
        path = finding["file"].removeprefix("./")
        for line in range(finding["line"], finding["end"] + 1):
            signatures[(f"samples/{path}", line)].add(finding["rule"])
    return signatures


def regexes(rule):
    values = []
    if isinstance(rule, dict):
        for key, value in rule.items():
            if key in ("pattern-regex", "pattern-not-regex") and isinstance(value, str):
                values.append((key, value))
            elif isinstance(value, (dict, list)):
                values.extend(regexes(value))
    elif isinstance(rule, list):
        for item in rule:
            values.extend(regexes(item))
    return values


def markers_for(fixtures, known):
    markers = defaultdict(lambda: defaultdict(list))
    for name, content in fixtures.items():
        for i, line in enumerate(content.decode(errors="replace").splitlines(), 2):
            marker = MARKER.search(line)
            if marker:
                kind, ids = marker.groups()
                for ident in re.findall(r"[a-zA-Z0-9_.-]+", ids):
                    if ident in known:
                        markers[ident][kind].append((name, i))
    return markers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("gitleaks", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    binary = args.gitleaks.resolve(strict=True)
    table = tomllib.loads(binary.with_name("default.toml").read_text())
    local_rules = {rule["id"]: rule for rule in table["rules"]}
    definitions, fixtures = read_pinned(args.upstream)
    markers = markers_for(fixtures, {ident for _, ident in definitions})
    if not args.output.is_dir():
        raise ValueError("The output directory must already exist")
    with tempfile.TemporaryDirectory(prefix="autoreview-gitleaks-audit-") as temporary:
        root = Path(temporary) / "repo"
        samples = root / "samples"
        samples.mkdir(parents=True)
        git(root, "init", "-qb", "main")
        git(root, "commit", "-qm", "Fixture base", "--allow-empty")
        base = git(root, "rev-parse", "HEAD")
        for name, contents in fixtures.items():
            target = samples / name.removeprefix(FAMILY + "/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(contents)
        (samples / "clean-service-settings.env").write_text(
            "SERVICE_API_KEY=${SERVICE_API_KEY}\nSERVICE_ENDPOINT=https://example.invalid/\n"
        )
        (root / ".autoreview").mkdir()
        (root / ".autoreview/config.yaml").write_text("artifactChecks:\n  gitleaks: true\n")
        git(root, "add", "--all")
        git(root, "commit", "-qm", "Pinned credential fixtures and environment reference control")
        head = git(root, "rev-parse", "HEAD")
        report = run(cli, binary, root, base, head, root.parent / "autoreview.json")
        signatures = local_signatures(binary, root)
        native = defaultdict(set)
        for finding in report["findings"]:
            if finding["source"].get("ruleId") != NATIVE:
                continue
            loc = finding["location"]
            start = loc["range"]["startLine"]
            end = loc["range"].get("endLine", start)
            detector = (finding.get("meta") or {}).get("detectorId")
            assert (
                detector and re.fullmatch(r"[a-zA-Z0-9_-]+", detector)
                and loc["snippet"] == f"Gitleaks detector: {detector}"
            ) or loc["snippet"] == "Source excerpt omitted because it overlaps credential data", "unexpected unredacted excerpt"
            for line in range(start, end + 1):
                native[(loc["path"], line)].add(detector)
        assert not any(path.endswith("clean-service-settings.env") for path, _ in native)

    def outcomes(values):
        return [{
            "path": source, "line": line,
            "report": (target := ("samples/" + source.removeprefix(FAMILY + "/"), line)) in native,
            "signatures": sorted(
                signatures.get(target, set()) if None in native.get(target, set())
                else signatures.get(target, set()).intersection(native.get(target, set()))
            ),
        } for source, line in values]

    rows = []
    cases = []
    for (path, ident), rule in sorted(definitions.items()):
        upstream_markers = markers.get(ident, {})
        positives = outcomes(upstream_markers.get("ruleid", ()))
        controls = outcomes(upstream_markers.get("ok", ()))
        local = local_rules.get(ident)
        pattern = regexes(rule)
        equal = bool(local) and pattern == [("pattern-regex", local.get("regex"))]
        hits = sum(case["report"] and ident in case["signatures"] for case in positives)
        extras = sum(case["report"] and ident in case["signatures"] for case in controls)
        other = sorted({
            detector for case in positives if case["report"] for detector in case["signatures"]
            if detector != ident
        })
        if hits:
            verdict = "covered" if hits == len(positives) and not extras and equal else "partial"
        elif local and not positives:
            verdict = "partial"
        else:
            verdict = "gap"
        native_mapping = NATIVE if (local or hits or other) else ""
        if local:
            difference = (
                f"Opt-in Gitleaks v8.30.1 signature {ident}. "
                + ("The single positive regex is identical. " if equal else "The current default matcher differs from the pinned formula. ")
                + "The scanner applies its current dispatch and allowlists. Review scans changed snapshot files."
            )
        elif other:
            difference = "No same-ID default Gitleaks definition. Other signatures on the pinned positive: " + ", ".join(other) + "."
        else:
            difference = "No same-ID default Gitleaks definition and no matching native finding on pinned labelled positives."
        if extras:
            difference += " The current signature also hits a pinned clean marker."
        if other and local:
            difference += " Additional signatures on positives: " + ", ".join(other) + "."
        markers_text = []
        for label, values in (("positive", positives), ("clean", controls)):
            markers_text.append(f"{label} " + (
                ", ".join(f"{Path(case['path']).name}:{case['line']}" for case in values)
                if values else "markers unavailable"
            ))
        evidence = (
            f"Exact opt-in static replay {head[:12]}; " + "; ".join(markers_text)
            + f". Same signature with AutoReview confirmation {hits}/{len(positives)}; clean hits {extras}/{len(controls)}. Environment-reference control stayed silent."
        )
        rows.append((path, ident, native_mapping, verdict, evidence, difference))
        cases.append({
            "path": path, "id": ident, "verdict": verdict, "regex_equal": equal,
            "default_signature_present": bool(local), "positives": positives, "controls": controls,
        })
    with (args.output / "decisions.tsv").open("w", newline="") as file:
        writer = csv.writer(file, delimiter="\t", lineterminator="\n")
        writer.writerow(["upstream_path", "upstream_rule_id", "native_rule_ids", "verdict",
                         "fixture_evidence", "remaining_semantic_difference"])
        writer.writerows(rows)
    receipt = {
        "pin": PIN, "fixture_commit": head, "baseline": "794162c2910c83228aa867e1f1a7e5e1282801b4",
        "cli_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(),
        "gitleaks_version": subprocess.check_output([binary, "version"], text=True).strip(),
        "coverage": [
            {key: issue[key] for key in ("analyzer", "reason", "path", "line") if key in issue}
            for issue in report.get("analysisCoverage", [])
        ], "native_line_hits": len(native), "cases": cases,
    }
    (args.output / "receipt.json").write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n")
    print(f"{len(fixtures)} fixture files, {len(definitions)} definitions, {len(native)} native line hits")
    print(dict(Counter(row[3] for row in rows)))


if __name__ == "__main__":
    main()
