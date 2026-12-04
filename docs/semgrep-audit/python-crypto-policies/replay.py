"""Replay pinned and policy-off Python crypto controls with the same built CLI."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

shared = runpy.run_path(str(Path(__file__).resolve().parents[1] / "express-session-cookie-policy/replay.py"))
git, put, commit, safe_environment = (shared[name] for name in ("git", "put", "commit", "safe_environment"))

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
AUTH = "python-standalone-ciphertext-requires-authentication"
TLS = "python-tls-cipher-suite-outside-policy"
RULES = {AUTH, TLS}
PINS = {
    "cryptography": ("python/cryptography/security/mode-without-authentication", "crypto-mode-without-authentication"),
    "pycryptodome": ("python/pycryptodome/security/mode-without-authentication", "crypto-mode-without-authentication"),
    "ssl": ("python/lang/security/audit/insecure-transport/ssl/no-set-ciphers", "no-set-ciphers"),
}
TLS_ALLOWED = "ECDHE-ECDSA-AES128-GCM-SHA256"
CONTROL = "controls/selected.py"

CONTROL_SOURCE = """from ssl import create_default_context as context_for_client
from Crypto.Cipher import AES as BlockCipher
from cryptography.hazmat.primitives.ciphers import Cipher as Factory, algorithms, modes

def classic(key, iv, value):
    engine = BlockCipher.new(key=key, mode=BlockCipher.MODE_CBC, iv=iv)
    return engine.encrypt(value)  # finding: auth

def tag_return(key, iv, value, mac):
    engine = BlockCipher.new(key, BlockCipher.MODE_CBC, iv)
    protected = engine.encrypt(value)
    return protected, mac(protected)

def wrapped_return(key, iv, value, package):
    engine = BlockCipher.new(key, BlockCipher.MODE_CBC, iv)
    return package(engine.encrypt(value))

def unbound(context, value):
    return context.encrypt(value)

def gcm_use(key, iv, value):
    engine = Factory(algorithms.AES(key), modes.GCM(iv)).encryptor()
    return engine.update(value) + engine.finalize()

def classic_context(key, iv, value):
    mode = modes.CTR(iv)
    engine = Factory(algorithm=algorithms.AES(key), mode=mode).encryptor()
    return engine.update(value) + engine.finalize()  # finding: auth

def mismatched(key, iv, value, other):
    engine = Factory(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return engine.update(value) + other.finalize()

connection = context_for_client()
connection.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")

restricted = context_for_client()
restricted.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")  # finding: tls

unknown = context_for_client()
unknown.set_ciphers("DEFAULT:!aNULL")

def from_runtime(context, value):
    context.set_ciphers(value)
"""

POLICY = {"artifactChecks": {
    "pythonAuthenticatedEncryptionPaths": ["pins/*.py", CONTROL],
    "pythonTlsCipherSuites": [
        {"paths": ["pins/sample-ssl.py", CONTROL],
         "allowedSuites": [TLS_ALLOWED, "ECDHE-RSA-AES128-GCM-SHA256"]},
        {"paths": [CONTROL], "allowedSuites": [TLS_ALLOWED]},
    ],
}}


def stage_pin(repo, upstream, env):
    receipts = {}
    for label, (stem, rule) in PINS.items():
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{stem}.py")
        assert re.search(rb"^\s*(?:- )?id: " + rule.encode() + rb"\s*$", definition, re.MULTILINE)
        contents = fixture.decode()
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(contents.splitlines(), 1):
            annotation = re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", value)
            if annotation:
                markers[annotation[1]].append(line + 1)
        put(repo, f"pins/sample-{label}.py", fixture)
        receipts[label] = {"upstream_rule_id": rule, "definition_sha256": sha256(definition).hexdigest(),
                           "source_sha256": sha256(fixture).hexdigest(), "annotation_targets": markers}
        if label == "cryptography":
            lines = contents.splitlines(keepends=True)
            assert lines[13].lstrip().startswith("ct = encryptor.update(")
            lines.insert(14, "  return ct\n")
            adapted = "".join(lines).rstrip() + "\n  return ct, hmac\n"
        elif label == "pycryptodome":
            lines = contents.splitlines(keepends=True)
            assert lines[13].lstrip().startswith("ciphertext = cipher.encrypt(")
            lines.insert(14, "  return ciphertext\n")
            adapted = "".join(lines).rstrip() + "\n  return encrypted_bytes, mac_bytes\n"
        else:
            continue
        put(repo, f"pins/sample-{label}-return.py", adapted)
        receipts[label]["adapted_sha256"] = sha256(adapted.encode()).hexdigest()
    return receipts


def observe(cli, repo, report, env, base, head, expected):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES)),
               XDG_CACHE_HOME=str(report.parent / "cache"))
    scan = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file(), scan.stderr.decode()
    data = json.loads(report.read_bytes())
    assert scan.returncode == 0 and not data.get("analysisCoverage"), (
        data.get("analysisCoverage"), scan.stderr.decode())
    assert data["target"]["commits"] == {"base": base, "head": head}
    exact, related = {}, {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULES:
            primary = finding["location"]
            path, line = primary["path"], primary["range"]["startLine"]
            exact.setdefault(rule, {}).setdefault(path, []).append(line)
            evidence = [item["range"]["startLine"] for item in finding.get("relatedLocations", [])]
            assert evidence, (rule, path, line)
            related.setdefault(rule, {}).setdefault(path, {})[str(line)] = evidence
    for paths in exact.values():
        for lines in paths.values():
            lines.sort()
    assert exact == expected, (exact, expected)
    return {"base": base, "head": head, "exact_findings": exact, "related_lines": related}


def control_lines(tag):
    return [i for i, line in enumerate(CONTROL_SOURCE.splitlines(), 1) if line.endswith(f"# finding: {tag}")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-python-crypto-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static Python crypto policy fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins = stage_pin(repo, args.upstream, env)
        put(repo, CONTROL, CONTROL_SOURCE)
        put(repo, "controls/excluded.py", CONTROL_SOURCE)
        off = commit(repo, env, "Stage pinned sources and independent controls")
        off_report = observe(args.cli, repo, stage / "off.json", env, base, off, {})
        put(repo, ".autoreview/config.yaml", json.dumps(POLICY) + "\n")
        on = commit(repo, env, "Select application crypto policies")
        expected = {
            AUTH: {CONTROL: control_lines("auth"), "pins/sample-cryptography-return.py": [15],
                   "pins/sample-pycryptodome-return.py": [15]},
            TLS: {CONTROL: control_lines("tls"), "pins/sample-ssl.py": [8]},
        }
        on_report = observe(args.cli, repo, stage / "on.json", env, base, on, expected)
    print(json.dumps({"semgrep_pin": PIN, "cli_sha256": digest, "pins": pins,
                      "control_sha256": sha256(CONTROL_SOURCE.encode()).hexdigest(),
                      "policy_off": off_report, "policy_on": on_report}, indent=2))


if __name__ == "__main__":
    main()
