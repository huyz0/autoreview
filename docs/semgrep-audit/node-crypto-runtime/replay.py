"""Replay pinned Node crypto contracts using only a verified archived CLI."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "9e4a4035a373d37ab64154f3b1f93b6469e7da3a"
ARCHIVE_HASH = "dac33c0cbe0833952b64644870c12e702da538ae16b991f9f64a60bfdbbb852d"
LEGACY = "node-legacy-cipher-with-derived-iv"
NATIVE_IDS = {LEGACY, "node-aes-ecb-encryption", "node-hmac-hardcoded-key"}
PINS = ("aead-no-final", "create-de-cipher-no-iv", "gcm-no-tag-length")

SOURCES = {
    "controls/completion.mjs": """import { Buffer } from "node:buffer";
import { createDecipheriv as create } from "node:crypto";

const MODE = "aes-128-gcm";
const OPTIONS = { authTagLength: 16 };

export function returnsUpdate(key, iv, tag, encrypted) {
    const decoder = create(MODE, key, iv, OPTIONS);
    decoder.setAuthTag(tag);
    const plaintext = decoder.update(encrypted);
    return plaintext;
}

export function checkedBeforeReturn(key, iv, tag, encrypted) {
    const decoder = create(MODE, key, iv, OPTIONS);
    const session = decoder;
    session.setAuthTag(tag);
    const first = session.update(encrypted);
    return Buffer.concat([first, decoder.final()]);
}

export function conditionalCompletion(key, iv, tag, encrypted, finish) {
    const decoder = create(MODE, key, iv, OPTIONS);
    decoder.setAuthTag(tag);
    const first = decoder.update(encrypted);
    if (finish) {
        decoder.final();
    }
    return first;
}

export function nestedCompletion(key, iv, tag, encrypted) {
    const decoder = create(MODE, key, iv, OPTIONS);
    decoder.setAuthTag(tag);
    const finish = () => decoder.final();
    return [decoder.update(encrypted), finish];
}

export function callbackOwnsCompletion(key, iv, tag, source, asyncSink) {
    const decoder = create(MODE, key, iv, OPTIONS);
    decoder.setAuthTag(tag);
    return asyncSink(source, decoder);
}

export function optionalFailure(key, iv, tag, encrypted) {
    const decoder = create(MODE, key, iv, OPTIONS);
    decoder.setAuthTag(tag);
    const first = decoder.update(encrypted);
    try {
        return Buffer.concat([first, decoder.final()]);
    } catch (error) {
        return null;
    }
}

export function nonAead(key, iv, encrypted) {
    const decoder = create("aes-128-cbc", key, iv);
    return decoder.update(encrypted);
}

export function shadowed(create, key, iv, tag, encrypted) {
    const decoder = create(MODE, key, iv, OPTIONS);
    decoder.setAuthTag(tag);
    return decoder.update(encrypted);
}

export function retainsOnlyLocally(key, iv, tag, encrypted) {
    const decoder = create(MODE, key, iv, OPTIONS);
    decoder.setAuthTag(tag);
    decoder.update(encrypted);
    return undefined;
}
""",
    "controls/tag_width.ts": """import { Buffer } from "node:buffer";
import * as crypto from "node:crypto";

const MODE = "aes-128-gcm";

export function optionOmitted(key: Buffer, iv: Buffer, tag: Buffer, input: Buffer) {
    const decoder = crypto.createDecipheriv(MODE, key, iv);
    decoder.setAuthTag(tag);
    return Buffer.concat([decoder.update(input), decoder.final()]);
}

export function unrelatedOption(key: Buffer, iv: Buffer, tag: Buffer, input: Buffer) {
    const decoder = crypto.createDecipheriv(MODE, key, iv, { highWaterMark: 4096 });
    decoder.setAuthTag(tag);
    return Buffer.concat([decoder.update(input), decoder.final()]);
}

export function explicitProtocol(key: Buffer, iv: Buffer, tag: Buffer, input: Buffer) {
    const decoder = crypto.createDecipheriv(MODE, key, iv, { authTagLength: 16 });
    decoder.setAuthTag(tag);
    return Buffer.concat([decoder.update(input), decoder.final()]);
}

export function checkedTagBytes(key: Buffer, iv: Buffer, tag: Buffer, input: Buffer) {
    if (tag.byteLength !== 16) return null;
    const decoder = crypto.createDecipheriv(MODE, key, iv);
    decoder.setAuthTag(tag);
    return Buffer.concat([decoder.update(input), decoder.final()]);
}

export function adaptedProtocol(key: Buffer, iv: Buffer, tag: Buffer, input: Buffer) {
    const decoder = crypto.createDecipheriv(MODE, key, iv, { authTagLength: 12 });
    decoder.setAuthTag(tag);
    return Buffer.concat([decoder.update(input), decoder.final()]);
}

export function externallySelected(opts: object, key: Buffer, iv: Buffer, tag: Buffer, input: Buffer) {
    const decoder = crypto.createDecipheriv(MODE, key, iv, { ...opts });
    decoder.setAuthTag(tag);
    return Buffer.concat([decoder.update(input), decoder.final()]);
}

export function differentMode(key: Buffer, iv: Buffer, tag: Buffer, input: Buffer) {
    const decoder = crypto.createDecipheriv("chacha20-poly1305", key, iv);
    decoder.setAuthTag(tag);
    return Buffer.concat([decoder.update(input), decoder.final()]);
}
""",
    "controls/legacy.cjs": """const { createDecipher: oldDecoder } = require("node:crypto");
module.exports = function readOldRecord(password) {
    return oldDecoder("aes-128-cbc", password);
};
""",
    "controls/shadowed.mjs": """export function localWrapper(crypto, key, iv, tag, input) {
    const decoder = crypto.createDecipheriv("aes-128-gcm", key, iv);
    decoder.setAuthTag(tag);
    return decoder.update(input);
}
""",
}

EXPECTED = {
    LEGACY: {"controls/legacy.cjs": [3], "pins/create-de-cipher-no-iv.js": [7, 18, 27]},
}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True, timeout=12,
    ).stdout


def put(repo, relative, content):
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode() if isinstance(content, str) else content)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def pinned(repo, upstream):
    findings = {}
    for rule in PINS:
        stem = f"javascript/node-crypto/security/{rule}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.js")
        assert re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE) == [rule.encode()]
        path = f"pins/{rule}.js"
        put(repo, path, source)
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{rule}\s*", value):
                markers[match[1]].append(line + 1)
        findings[rule] = {"definition": f"{stem}.yaml", "source": f"{stem}.js", "path": path,
                          "definition_sha256": sha256(definition).hexdigest(),
                          "source_sha256": sha256(source).hexdigest(), "markers": markers}
    return findings


def review(cli, repo, receipt, base, head):
    env = dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(NATIVE_IDS)),
               XDG_CACHE_HOME=str(receipt.parent / "cache"))
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=repo, env=env, capture_output=True, timeout=65,
    )
    assert receipt.is_file(), run.stderr.decode()
    report = json.loads(receipt.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    coverage = report.get("analysisCoverage", [])
    assert run.returncode == 0 and not coverage, (coverage, run.stderr.decode())
    findings = {}
    for result in report["findings"]:
        rule = result["source"].get("ruleId")
        if rule not in NATIVE_IDS:
            continue
        location = result["location"]
        findings.setdefault(rule, {}).setdefault(location["path"], []).append(
            location["range"]["startLine"])
    for paths in findings.values():
        for lines in paths.values():
            lines.sort()
    assert findings == EXPECTED, findings
    return findings, coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as archive:
        digest = file_digest(archive, "sha256").hexdigest()
    assert digest == ARCHIVE_HASH, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-node-crypto-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        put(repo, "README.md", "Static fixture matrix for Node.js crypto API contracts\n")
        base = commit(repo, "Empty fixture baseline")
        pins = pinned(repo, args.upstream)
        for path, source in SOURCES.items():
            put(repo, path, source)
        head = commit(repo, "Add pinned source and static runtime controls")
        exact, coverage = review(args.cli, repo, stage / "report.json", base, head)
    print(json.dumps({"archive_commit": ARCHIVE, "archive_sha256": digest, "semgrep_pin": PIN,
                      "base": base, "head": head, "pins": pins,
                      "controls_sha256": {path: sha256(text.encode()).hexdigest() for path, text in SOURCES.items()},
                      "exact_findings": exact, "analysis_coverage": coverage}, indent=2))


if __name__ == "__main__":
    main()
