"""Replay five pinned Laravel session settings against the exact HttpOnly rule."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from controls import CONTROLS, LARAVEL

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "php/laravel/security"
HTTP_ONLY = "php-laravel-session-cookie-disables-http-only"
INCOMPATIBLE = "php-laravel-session-cookie-incompatible-same-site"
SECURE = "php-laravel-session-cookie-secure-policy"
DOMAIN = "php-laravel-session-cookie-host-only-policy"
SAME_SITE = "php-laravel-session-cookie-same-site-policy"
LIFETIME = "php-laravel-session-cookie-lifetime-policy"
RULES = HTTP_ONLY, INCOMPATIBLE, SECURE, DOMAIN, SAME_SITE, LIFETIME
OPTIONS = {
    "http-only": "http_only",
    "secure-set": "secure",
    "same-site": "same_site",
    "null-domain": "domain",
    "long-timeout": "lifetime",
}
EXPECTED = {
    "raw": {},
    "normalized": {
        "normalized/laravel-cookie-http-only/1/config/session.php": [180],
        "normalized/laravel-cookie-long-timeout/1/config/session.php": [180],
        "normalized/laravel-cookie-null-domain/1/config/session.php": [180],
        "normalized/laravel-cookie-null-domain/2/config/session.php": [180],
        "normalized/laravel-cookie-same-site/1/config/session.php": [180],
    },
    "controls": {
        "controls/http-only-false/config/session.php": [8],
        "controls/later-literal-false/config/session.php": [12],
    },
}


def digest(value):
    return hashlib.sha256(value).hexdigest()


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, path, value):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(value)


def write_json(repo, path, value):
    write(repo, path, json.dumps(value, indent=2).encode() + b"\n")


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def anchors(text, rule, kind):
    expression = re.compile(r"//\s*" + kind + r":\s*" + re.escape(rule) + r"\s*$")
    return [index + 1 for index, line in enumerate(text.splitlines(), 1) if expression.search(line)]


def split_returns(text):
    lines = text.splitlines(keepends=True)
    starts = [index for index, value in enumerate(lines) if value.startswith("return [")]
    ends = [index + 1 for index, value in enumerate(lines) if value.startswith("];")]
    assert len(starts) == len(ends) and starts
    for first, end in zip(starts, ends):
        assert first < end
        yield first + 1, end, "<?php\n" + "".join(lines[first:end])


def pinned(repo, upstream, normalized):
    evidence = {}
    for suffix, key in OPTIONS.items():
        rule = f"laravel-cookie-{suffix}"
        definition = f"{SOURCE}/{rule}.yaml"
        fixture = f"{SOURCE}/{rule}.session.php"
        raw = git(upstream, "show", f"{PIN}:{fixture}")
        yaml = git(upstream, "show", f"{PIN}:{definition}")
        assert f"id: {rule}".encode() in yaml
        text = raw.decode()
        raw_path = f"raw/{rule}.session.php"
        record = {
            "upstream_definition": definition,
            "upstream_fixture": fixture,
            "upstream_rule_id": rule,
            "native_rule_id": HTTP_ONLY if key == "http_only" else None,
            "computed_option": key,
            "definition_sha256": digest(yaml),
            "raw_sha256": digest(raw),
            "raw_path": raw_path,
            "upstream_positive_anchors": anchors(text, rule, "ruleid"),
            "upstream_clean_anchors": anchors(text, rule, "ok"),
        }
        if normalized:
            record["normalized_configurations"] = []
            for number, (first, last, render) in enumerate(split_returns(text), 1):
                prefix = f"normalized/{rule}/{number}"
                path = f"{prefix}/config/session.php"
                source = render.encode()
                write_json(repo, f"{prefix}/composer.json", LARAVEL)
                write(repo, path, source)
                record["normalized_configurations"].append({
                    "path": path,
                    "sha256": digest(source),
                    "raw_first_line": first,
                    "raw_last_line": last,
                    "prefix_lines": 1,
                    "option_lines": [
                        line_no for line_no, line in enumerate(render.splitlines(), 1)
                        if re.search(r"^\s*['\"]" + re.escape(key) + r"['\"]\s*=>", line)
                    ],
                })
        else:
            write(repo, raw_path, raw)
        evidence[rule] = record
    return evidence


def controls(repo):
    evidence = {}
    for name, case in CONTROLS.items():
        folder = f"controls/{name}"
        path = f"{folder}/{case['path']}"
        source = case["php"].encode()
        write(repo, path, source)
        write_json(repo, f"{folder}/composer.json", case["manifest"])
        policy = case["policy"]
        if policy is not None:
            write_json(repo, f"{folder}/fixture-deployment-context.json", policy)
        evidence[name] = {"path": path, "sha256": digest(source), "deployment_context": policy}
    return evidence


def selected_policy(repo, suite):
    if suite == "controls":
        items = []
        for name, case in CONTROLS.items():
            policy = case["policy"] or {}
            scope = {"paths": [f"controls/{name}/{case['path']}"]}
            if policy.get("require_secure"):
                scope["requireSecure"] = True
            if policy.get("host_only"):
                scope["hostOnly"] = True
            if policy.get("required_same_site") == "lax":
                scope["requireSameSiteLaxOrStrict"] = True
            if policy.get("max_persistent_cookie_minutes"):
                scope["maxPersistentCookieMinutes"] = policy["max_persistent_cookie_minutes"]
            if len(scope) > 1:
                items.append(scope)
    else:
        items = [
            {"paths": ["normalized/laravel-cookie-secure-set/*/config/session.php"], "requireSecure": True},
            {"paths": ["normalized/laravel-cookie-null-domain/*/config/session.php"], "hostOnly": True},
            {"paths": ["normalized/laravel-cookie-same-site/*/config/session.php"], "requireSameSiteLaxOrStrict": True},
            {"paths": ["normalized/laravel-cookie-long-timeout/*/config/session.php"], "maxPersistentCookieMinutes": 30},
        ]
        items.append({"paths": ["controls/**"], "requireSecure": True, "hostOnly": True})
    write_json(repo, ".autoreview/config.yaml", {"artifactChecks": {"laravelSessionCookies": items}})


def review(cli, repo, output, base, label):
    head = commit(repo, label)
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "security,correctness", "--static-only", "--report-json", report],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULES),
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report.is_file(), run.stderr.decode(errors="replace")
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"]["head"] == head
    coverage = result.get("analysisCoverage", [])
    assert not coverage and run.returncode == 0, (coverage, run.returncode, run.stderr.decode())
    hits = {}
    for finding in result["findings"]:
        native = finding["source"].get("ruleId")
        assert native in RULES, finding
        site = finding["location"]
        hits.setdefault(native, {}).setdefault(site["path"], []).append(site["range"]["startLine"])
    return {"case": label, "fixture_commit": head, "analysis_coverage": coverage,
            "exact_native_hits": {
                rule: {path: sorted(lines) for path, lines in matches.items()}
                for rule, matches in hits.items()
            }}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--candidate-literal-keys", action="store_true",
                        help="expect provable literal spread and concatenation coverage")
    parser.add_argument("--candidate-policy", action="store_true",
                        help="expect cookie contract findings with policy enabled and disabled")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-laravel-session-") as temp:
        output = Path(temp)
        runs = []
        upstream = {}
        authored = {}
        expectations = EXPECTED
        if args.candidate_literal_keys or args.candidate_policy:
            expectations = {
                **EXPECTED,
                "controls": {
                    **EXPECTED["controls"],
                    "controls/later-known-spread/config/session.php": [8],
                    "controls/later-known-unsafe-spread/config/session.php": [12],
                    "controls/later-computed-key/config/session.php": [12],
                },
            }
        for label, expected in expectations.items():
            repo = output / label
            repo.mkdir()
            git(repo, "init", "-q")
            base = commit(repo, "Empty fixture base")
            if label == "controls":
                authored = controls(repo)
            else:
                upstream = pinned(repo, args.upstream, normalized=label == "normalized")
            mapped = {HTTP_ONLY: expected} if expected else {}
            if args.candidate_policy and label == "controls":
                mapped[INCOMPATIBLE] = {
                    "controls/cross-site-insecure/config/session.php": [9],
                    "controls/same-site-invalid/config/session.php": [9],
                }
            run = review(args.cli, repo, output, base, label)
            assert run["exact_native_hits"] == mapped, (run, mapped)
            runs.append(run)
            if args.candidate_policy and label != "raw":
                selected_policy(repo, label)
                policy_expected = {
                    "controls": {
                        SECURE: {
                            "controls/production-secure-false/config/session.php": [7],
                            "controls/cross-site-insecure/config/session.php": [7],
                        },
                        DOMAIN: {"controls/unexpected-shared-domain/config/session.php": [6]},
                        SAME_SITE: {"controls/same-site-omitted/config/session.php": [2]},
                        LIFETIME: {"controls/lifetime-excess/config/session.php": [10]},
                    },
                    "normalized": {
                        SECURE: {"normalized/laravel-cookie-secure-set/2/config/session.php": [167]},
                        DOMAIN: {"normalized/laravel-cookie-null-domain/2/config/session.php": [154]},
                        SAME_SITE: {
                            "normalized/laravel-cookie-same-site/1/config/session.php": [195],
                            "normalized/laravel-cookie-same-site/2/config/session.php": [2],
                        },
                        LIFETIME: {"normalized/laravel-cookie-long-timeout/1/config/session.php": [32]},
                    },
                }[label]
                run = review(args.cli, repo, output, base, f"{label}-policy")
                expected_with_policy = {**mapped, **policy_expected}
                assert run["exact_native_hits"] == expected_with_policy, (run, expected_with_policy)
                runs.append(run)
    receipt = json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": digest(args.cli.read_bytes()),
        "native_rule_ids": RULES,
        "pinned_fixtures": upstream,
        "controls": authored,
        "candidate_literal_keys": args.candidate_literal_keys or args.candidate_policy,
        "candidate_policy": args.candidate_policy,
        "cases": runs,
    }, indent=2) + "\n"
    if args.receipt:
        args.receipt.write_text(receipt)
    else:
        print(receipt, end="")


if __name__ == "__main__":
    main()
