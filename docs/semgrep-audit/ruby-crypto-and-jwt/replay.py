"""Replay the pinned Ruby JWT and signing digest mappings with static AutoReview."""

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
JWT = "ruby-jwt-signs-credential-claims"
DIGEST = "ruby-openssl-signs-with-weak-digest"
SENTINEL = "synthetic-ruby-claim-do-not-render"
RULES = {JWT, DIGEST}
PINS = {
    "ruby-jwt-exposed-data": "ruby/jwt/security/audit/jwt-exposed-data",
    "ruby-jwt-exposed-credentials": "ruby/jwt/security/jwt-exposed-credentials",
    "weak-hashes-sha1": "ruby/lang/security/weak-hashes-sha1",
    "weak-hashes-md5": "ruby/lang/security/weak-hashes-md5",
}
CONTROLS = {
    "controls/jwt.rb": """require "jwt"

def signed(key, secret)
  claims = { sub: "person", nested: { password: secret } }
  JWT.encode(claims, key, "HS256") # finding: jwt
end

def inline(key)
  JWT.encode({ "access_token" => "synthetic-ruby-claim-do-not-render" }, key, "RS256") # finding: jwt
end

def claims_ok(key, payload, overrides)
  JWT.encode(payload, key, "HS256")
  JWT.encode({ sub: "person", nbf: 30 }, key, "HS256")
  JWT.encode({ password: nil, client_secret: false, api_key: "[redacted]" }, key, "HS256")
  JWT.encode({ password: " " }, key, "HS256")
  JWT.encode({ password: "", refresh_token: "***" }, key, "HS256")
  JWT.encode({ password: "value", "password" => nil }, key, "HS256")
  JWT.encode({ password: "value", **overrides }, key, "HS256")
  JWT.decode({ password: "value" }, key, true, { algorithm: "HS256" })
  JWT.encode({ password: "value" }, nil, "none")
end

def closed_options(key, data)
  claims = { password: data }
  remove_sensitive_data(claims)
  JWT.encode(claims, key, "HS256")
end
""",
    "controls/other_jwt.rb": """require "jwt"
module JWT
  def self.encode(payload, key, algorithm)
    payload
  end
end

def local(key, credential)
  JWT.encode({ password: credential }, key, "HS256")
end
""",
    "controls/signing.rb": """require "openssl"
require "digest"

def direct(key, contents)
  OpenSSL::PKey::RSA.new(key).sign("SHA1", contents) # finding: digest
end

def retained_key(key_data, contents)
  key = OpenSSL::PKey::RSA.new(key_data)
  digest = OpenSSL::Digest::MD5.new
  key.sign(digest, contents) # finding: digest
end

def certificates(pem, key)
  OpenSSL::X509::Certificate.new(pem).sign(key, OpenSSL::Digest.new("SHA1")) # finding: digest
end

def signing_ok(key, message, other, configurable)
  OpenSSL::PKey::RSA.new(key).sign("SHA256", message)
  OpenSSL::PKey::RSA.new(key).sign(configurable, message)
  OpenSSL::PKey::RSA.new(key).verify("SHA1", message, message)
  OpenSSL::HMAC.hexdigest("SHA1", key, message)
  OpenSSL::Digest::MD5.hexdigest(message)
  Digest::SHA1.hexdigest(message)
  other.sign("SHA1", message)
end

def owned_by_wrapper(key_data, contents)
  key = OpenSSL::PKey::RSA.new(key_data)
  configure(key)
  key.sign("SHA1", contents)
end
""",
    "controls/other_crypto.rb": """require "openssl"
module OpenSSL
end

def fake(key, contents)
  OpenSSL::PKey::RSA.new(key).sign("SHA1", contents)
end
""",
}


def stage_pins(repo, upstream, env):
    pins = {}
    for rule, stem in PINS.items():
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{stem}.rb")
        assert re.search(rb"^\s*(?:- )?id: " + rule.encode() + rb"\s*$", definition, re.MULTILINE)
        labels = {"ruleid": [], "ok": []}
        for line, source in enumerate(fixture.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", source)
            if match:
                labels[match[1]].append(line + 1)
        put(repo, f"pins/{rule}.rb", fixture)
        pins[rule] = {"upstream_definition": f"{stem}.yaml", "upstream_fixture": f"{stem}.rb",
                      "definition_sha256": sha256(definition).hexdigest(),
                      "fixture_sha256": sha256(fixture).hexdigest(), "annotation_targets": labels}
    return pins


def replay(cli, repo, report, env, base, head):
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
    assert SENTINEL not in json.dumps(data["findings"]), "Credential fixture value in finding"
    found = {}
    receipts = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULES:
            primary = finding["location"]
            path, line = primary["path"], primary["range"]["startLine"]
            found.setdefault(rule, {}).setdefault(path, []).append(line)
            related = [item["range"]["startLine"] for item in finding.get("relatedLocations", [])]
            assert related, (rule, path, line)
            receipts.append({"rule": rule, "path": path, "line": line, "related_lines": related})
    for paths in found.values():
        for lines in paths.values():
            lines.sort()
    expected = {JWT: {"pins/ruby-jwt-exposed-credentials.rb": [6]}, DIGEST: {}}
    for path, source in CONTROLS.items():
        for kind, rule in (("jwt", JWT), ("digest", DIGEST)):
            hits = [i for i, line in enumerate(source.splitlines(), 1)
                    if line.endswith(f"# finding: {kind}")]
            if hits:
                expected[rule][path] = hits
    assert found == expected, (found, expected)
    assert {"rule": JWT, "path": "pins/ruby-jwt-exposed-credentials.rb", "line": 6,
            "related_lines": [5]} in receipts
    return sorted(receipts, key=lambda finding: (finding["rule"], finding["path"], finding["line"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-ruby-signing-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static Ruby signing fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins = stage_pins(repo, args.upstream, env)
        for path, source in CONTROLS.items():
            put(repo, path, source)
        head = commit(repo, env, "Stage pinned Ruby fixtures and controls")
        findings = replay(args.cli, repo, stage / "report.json", env, base, head)
    print(json.dumps({"semgrep_pin": PIN, "cli_sha256": digest, "base": base, "head": head,
                      "pins": pins, "controls_sha256": {
                          p: sha256(s.encode()).hexdigest() for p, s in CONTROLS.items()},
                      "findings": findings}, indent=2))


if __name__ == "__main__":
    main()
