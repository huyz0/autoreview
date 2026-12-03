"""Replay the first handoff against a test-built AutoReview CLI."""
import argparse
import collections
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
MCP = "mcp-config-literal-credential"
WP = "wp-csrf-audit"
NPM = "npm-project-minimum-release-age-policy"
UV = "uv-project-dependency-cooldown-policy"
RULES = frozenset((MCP, WP, NPM, UV))
MCP_FIXTURE = "ai/ai-best-practices/mcp-hardcoded-config-secret/mcp-hardcoded-config-secret.json"
WP_FIXTURE = "php/wordpress-plugins/security/audit/wp-csrf-audit.php"
NPM_FIXTURE = "package_managers/npm/npm-missing-minimum-release-age.test.npmrc"
UV_FIXTURE = "package_managers/uv/uv-missing-dependency-cooldown.test.toml"


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", str(root), "-c", "user.name=Audit Fixture",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        text=True,
    ).rstrip("\n")


def fixtures(root, upstream):
    expected = {rule: collections.Counter() for rule in RULES}

    def put(path, source):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")

    def pinned(path):
        return git(upstream, "show", f"{PIN}:{path}") + "\n"

    mcp_path = "mcp.json"
    mcp_source = pinned(MCP_FIXTURE)
    put(mcp_path, mcp_source)
    token_pattern = r'"((?:sk-(?:ant-|proj-)?|hf_|AIza)[a-zA-Z0-9_-]{20,})"'
    secrets = re.findall(token_pattern, mcp_source)
    assert len(secrets) == 2
    expected[MCP].update({(mcp_path, 8): 1, (mcp_path, 16): 1})
    put("clean/.mcp.json", '{"mcpServers":{"fixture":{"headers":{"Authorization":"Bearer ${API_TOKEN}"}}}}\n')

    wordpress_path = "wp-content/plugins/example/admin.php"
    put(wordpress_path, pinned(WP_FIXTURE))
    put("src/not-a-wordpress-plugin.php", pinned(WP_FIXTURE))
    put("wp-content/plugins/example/checked.php", """<?php
if (false === check_ajax_referer('settings', 'nonce', false)) {
    wp_send_json_error('Invalid nonce', 403);
}
""")
    expected[WP][(wordpress_path, 4)] = 1

    npm_blocks = [
        block.lstrip("\n") for block in re.split("^---\n", pinned(NPM_FIXTURE), flags=re.M)
        if block.strip()
    ]
    assert len(npm_blocks) == 17
    for index, block in enumerate(npm_blocks, 1):
        directory = f"npm/case-{index:02d}"
        config = f"{directory}/.npmrc"
        put(config, block)
        put(f"{directory}/package.json", json.dumps(
            {"name": f"audit-fixture-{index}", "version": "1.0.0",
             "private": True, "packageManager": "npm@11.10.0"}
        ) + "\n")
        if "# ruleid:" in block:
            setting_line = next(
                (i for i, line in enumerate(block.splitlines(), 1)
                 if line.strip().startswith("min-release-age")),
                1,
            )
            expected[NPM][(config, setting_line)] = 1
    assert len(expected[NPM]) == 12

    uv_blocks = re.split(r"\n\s*\n", pinned(UV_FIXTURE).strip())
    assert len(uv_blocks) == 18
    for index, block in enumerate(uv_blocks, 1):
        config = f"uv/case-{index:02d}/pyproject.toml"
        put(config, block + "\n")
        calendars = any(unit in block for unit in ('"1 month"', '"1 year"'))
        if "# ruleid:" in block or calendars:
            line = next(
                i for i, line in enumerate(block.splitlines(), 1)
                if line.startswith("exclude-newer") or (
                    line == "[tool.uv]" and "exclude-newer =" not in block
                )
            )
            expected[UV][(config, line)] = 1
    assert len(expected[UV]) == 12
    put("uv/standalone/uv.toml", 'exclude-newer = "PT168H"\n')
    put("uv/standalone/pyproject.toml", '[tool.uv]\nexclude-newer = "1 day"\n')
    put("uv/disabled/uv.toml", "exclude-newer = false\n")
    expected[UV][("uv/disabled/uv.toml", 1)] = 1
    return expected, secrets, mcp_source


def run_review(cli, root, base, head, report, *flags):
    result = subprocess.run(
        [str(cli), "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", str(report), *flags],
        cwd=root, capture_output=True, text=True,
        env=dict(os.environ, XDG_CACHE_HOME=str(root.parent / "cache")),
    )
    if result.returncode or not report.is_file():
        raise RuntimeError(f"static review failed with status {result.returncode}")
    report_text = report.read_text(encoding="utf-8")
    return json.loads(report_text)["findings"], report_text + result.stdout + result.stderr


def observed(findings, rule):
    return collections.Counter(
        (finding["location"]["path"], finding["location"]["range"]["startLine"])
        for finding in findings if finding["source"].get("ruleId") == rule
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    upstream = args.upstream.resolve(strict=True)
    selected = frozenset(os.environ.get("AUTOREVIEW_FIXTURE_RULE_IDS", ",".join(RULES)).split(","))
    if not selected or not selected <= RULES:
        parser.error("AUTOREVIEW_FIXTURE_RULE_IDS must contain exact handoff rule IDs")

    catalog = json.loads(subprocess.check_output([cli, "rules", "list", "--json"]))
    assert selected <= {rule["id"] for rule in catalog}
    with tempfile.TemporaryDirectory(prefix="autoreview-audit-handoff-") as temporary:
        root = Path(temporary) / "repo"
        root.mkdir()
        git(root, "init", "-q", "-b", "main")
        git(root, "commit", "-q", "--allow-empty", "-m", "Fixture base")
        base = git(root, "rev-parse", "HEAD")
        expected, secrets, mcp_source = fixtures(root, upstream)
        git(root, "add", "--all")
        git(root, "commit", "-qm", "Pinned positives and clean controls")
        head = git(root, "rev-parse", "HEAD")
        findings, output = run_review(cli, root, base, head, root.parent / "report.json")
        for secret in secrets:
            assert secret not in output, "literal MCP credential appeared in review output"
        for rule in sorted(selected):
            actual = observed(findings, rule)
            assert actual == expected[rule], (rule, actual - expected[rule], expected[rule] - actual)
            print(f"{rule}: {actual.total()} findings, exact paths and lines")
        if NPM in selected:
            for finding in findings:
                if finding["source"].get("ruleId") == NPM:
                    manifest = finding["location"]["path"].replace("/.npmrc", "/package.json")
                    assert finding["relatedLocations"][0]["path"] == manifest
        if MCP in selected:
            assert all(
                "overlaps credential data" in finding["location"]["snippet"]
                for finding in findings if finding["source"].get("ruleId") == MCP
            )
            old = secrets[0]
            replacement = old[:-1] + ("Q" if old[-1] != "Q" else "R")
            (root / "mcp.json").write_text(mcp_source.replace(old, replacement), encoding="utf-8")
            git(root, "add", "mcp.json")
            git(root, "commit", "-qm", "Replace one pinned MCP fixture credential")
            findings, output = run_review(
                cli, root, head, git(root, "rev-parse", "HEAD"),
                root.parent / "novelty.json", "--new-findings",
            )
            assert observed(findings, MCP) == {("mcp.json", 8): 1}
            assert replacement not in output and all(secret not in output for secret in secrets)
            print(f"{MCP}: redacted evidence and edited-line novelty passed")
        print(f"Upstream fixture pin {PIN}")


if __name__ == "__main__":
    main()
