"""Statically replay pinned Node application policy fixtures and scoped controls."""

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
DIRECTORY = "express-unapproved-directory-listing"
REVOCATION = "express-jwt-revocation-required"
ARGON2 = "node-argon2id-required"
TLS = "sequelize-postgres-explicit-tls-required"
GCM = "node-gcm-explicit-tag-length-required"
RULES = {DIRECTORY, REVOCATION, ARGON2, TLS, GCM}
SENTINEL = "synthetic-fixture-value-never-report"
CJS = "selected/app.cjs"
ESM = "selected/router.mjs"
CREDENTIALS = "selected/credentials.mjs"
DATABASE = "selected/database.cjs"
GCM_FILE = "selected/crypto.mjs"

CJS_SOURCE = """const express = require("express");
const serveIndex = require("serve-index");
const jwt = require("express-jwt");
const app = express();
const directory = "legacy";

app.use("/listing", serveIndex(directory)); // finding: directory
app.use("/listing", serveIndex("public"));
app.use("/other", serveIndex("public")); // finding: directory
app.use(serveIndex("public")); // finding: directory
app.use("/other", serveIndex(process.env.LISTING_ROOT));

const auth = jwt({ secret: "synthetic-fixture-value-never-report" });
app.use("/accounts", auth); // finding: revocation
app.use("/accounts", jwt({ secret: process.env.TOKEN_KEY, isRevoked: null })); // finding: revocation
app.get("/accounts", jwt({ secret: process.env.TOKEN_KEY, isRevoked: async () => false }));
app.use("/public", jwt({ secret: process.env.TOKEN_KEY }));

const options = { secret: process.env.TOKEN_KEY };
options.isRevoked = lookupRevocation;
app.get("/accounts", jwt(options));
app.use("/accounts", jwt({ secret: process.env.TOKEN_KEY, ...extra }));
app.use("/accounts", jwt({ secret: process.env.TOKEN_KEY, [callbackName]: lookupRevocation }));
app.use("/accounts", jwt({ secret: process.env.TOKEN_KEY, isRevoked() { return false; } }));
app.use("/accounts", jwt(Object.assign({ secret: process.env.TOKEN_KEY }, extra)));

function localApp(app) {
  app.use("/listing", serveIndex("private"));
  app.use("/accounts", jwt({ secret: process.env.TOKEN_KEY }));
}
function localFactories(serveIndex, jwt) {
  app.use("/listing", serveIndex("private"));
  app.use("/accounts", jwt({ secret: process.env.TOKEN_KEY }));
}
function localObject(Object) {
  app.use("/accounts", jwt(Object.assign({}, { secret: process.env.TOKEN_KEY })));
}
"""

ESM_SOURCE = """import express, { Router } from "express";
import listing from "serve-index";
import { expressjwt as authenticate } from "express-jwt";
const app = express();
const router = Router();
const supportListing = listing("support");
router.use("/help", supportListing);
router.use("/listing", supportListing); // finding: directory
const options = { secret: process.env.TOKEN_KEY };
router.post("/accounts", authenticate(options)); // finding: revocation
app.use("/accounts", authenticate({
  secret: process.env.TOKEN_KEY, isRevoked: lookupRevocation
}));
"""

ARGON2_SOURCE = """import { hash as hashPassword, argon2d, argon2id } from "argon2";
import * as argon from "argon2";
const options = { type: argon2d };

async function credentials(password) {
  await hashPassword(password, options); // finding: argon2
  await argon.hash(password, { type: argon.argon2i }); // finding: argon2
  await hashPassword(password, { type: argon2id });
  await hashPassword(password);
  await hashPassword(password, { type: argon2d, ...overrides });
  await hashPassword(password, { type: argon2d, type: argon2id });
  const mutable = { type: argon2d };
  mutable.type = argon2id;
  await hashPassword(password, mutable);
  const escaped = { type: argon2d };
  applyPolicy(escaped);
  await hashPassword(password, escaped);
}

function shadowed(hashPassword, argon2d) {
  hashPassword("synthetic-fixture-value-never-report", { type: argon2d });
}

const later = { type: argon2d };
const useLater = (password) => hashPassword(password, later);
later.type = argon2id;
"""

DATABASE_SOURCE = """const { Sequelize } = require("sequelize");
const host = "db.example.invalid";
new Sequelize({ dialect: "postgres", host: "db.example.invalid" }); // finding: tls
new Sequelize("db", "service", process.env.DB_TOKEN, { // finding: tls
  dialect: "postgres", host: "db.example.invalid", dialectOptions: { ssl: false }
});
new Sequelize({ dialect: "postgres", host: "db.example.invalid", dialectOptions: { ssl: true } });
new Sequelize({ dialect: "postgres", host: "db.example.invalid", dialectOptions: { ssl: {} } });
new Sequelize({ dialect: "postgres", host: "localhost" });
new Sequelize({ dialect: "postgres", host: "127.2.0.1" });
new Sequelize({ dialect: "postgres", host: "::ffff:127.0.0.1" });
new Sequelize({ dialect: "postgres", host: "/var/run/postgresql" });
new Sequelize({ dialect: "postgres", host });
new Sequelize({ dialect: "mysql", host: "db.example.invalid" });
new Sequelize({ dialect: "postgres", host: "db.example.invalid", replication: replicaConfig });
new Sequelize({ dialect: "postgres", host: "db.example.invalid", dialectOptions: { ...transport } });
new Sequelize({ dialect: "postgres", host: "db.example.invalid", dialectOptions: { ssl: requireTls } });
new Sequelize("postgres://db.example.invalid/db?sslmode=require", {
  dialect: "postgres", host: "db.example.invalid"
});
function local(Sequelize) {
  new Sequelize({ dialect: "postgres", host: "db.example.invalid" });
}
"""

GCM_SOURCE = """import { createDecipheriv as decipher } from "node:crypto";
const algorithm = "aes-192-gcm";

export function selected(input, key) {
  const cipher = decipher(algorithm, key, input.iv); // finding: gcm
  cipher.setAuthTag(input.auth);
  return cipher.final();
}

export function configured(input, key) {
  const cipher = decipher(algorithm, key, input.iv, { authTagLength: 16 });
  cipher.setAuthTag(input.auth);
  return cipher.final();
}

export function optionUnknown(input, key, options) {
  const cipher = decipher(algorithm, key, input.iv, options);
  cipher.setAuthTag(input.auth);
  return cipher.final();
}

export function otherMode(input, key) {
  const cipher = decipher("chacha20-poly1305", key, input.iv);
  cipher.setAuthTag(input.auth);
  return cipher.final();
}

export function unrelatedTag(input, key, other) {
  const cipher = decipher(algorithm, key, input.iv);
  other.setAuthTag(input.auth);
  return cipher.final();
}

export function replaced(input, key, other) {
  let cipher = decipher(algorithm, key, input.iv);
  cipher = other;
  cipher.setAuthTag(input.auth);
  return cipher.final();
}

export function shadowed(input, key, decipher) {
  const cipher = decipher(algorithm, key, input.iv);
  cipher.setAuthTag(input.auth);
  return cipher.final();
}
"""

# Each upstream profile is a separate CLI config so module.exports owns it.
PG_CONFIGS = {
    "remote-default": (1, 9, True),
    "local-default": (1, 9, False),
    "remote-mariadb": (11, 19, True),
    "remote-mysql": (21, 29, True),
    "remote-ssl-options": (31, 44, True),
    "remote-ssl-true": (46, 57, True),
    "remote-ssl-false": (59, 70, True),
}


def stage_postgres_profiles(repo, source):
    versions = {"dependencies": {"sequelize": "6.37.8", "sequelize-cli": "6.6.3"}}
    profiles = {}
    lines = source.splitlines(keepends=True)
    for label, (start, end, remote) in PG_CONFIGS.items():
        path = f"postgres/{label}/config/config.js"
        profile = "".join(lines[start-1:end])
        assert profile.startswith("module.exports =")
        if remote:
            assert profile.count('"127.0.0.1"') == 1
            profile = profile.replace('"127.0.0.1"', '"db.example.invalid"')
        put(repo, f"postgres/{label}/package.json", json.dumps(versions) + "\n")
        put(repo, path, profile)
        profiles[path] = sha256(profile.encode()).hexdigest()
    return profiles


POLICY = {"artifactChecks": {
    "nodeGcmExplicitTagLengthPaths": [GCM_FILE, "pins/gcm-*.js"],
    "sequelizeExplicitPostgresTlsPaths": [DATABASE, "pins/sequelize-enforce-tls.js",
                                          "postgres/*/config/config.js"],
    "argon2idRequiredPaths": [CREDENTIALS, "pins/unsafe-argon2-config.js"],
    "expressMiddlewarePolicies": [
    {"paths": ["selected/*.cjs", "selected/*.mjs", "pins/*.js"],
     "approvedDirectoryListings": [{"mount": "/listing", "directory": "public"}],
     "jwtRevocationMounts": ["/accounts", "/ok-protected"]},
    {"paths": [ESM], "approvedDirectoryListings": [{"mount": "/help", "directory": "support"}]},
]}}


def stage_pins(repo, upstream, env):
    pins = {}
    express = "javascript/express/security/audit"
    for folder, key in ((express, "express-check-directory-listing"),
                        (express, "express-jwt-not-revoked"),
                        ("javascript/argon2/security", "unsafe-argon2-config"),
                        ("javascript/sequelize/security/audit", "sequelize-enforce-tls"),
                        ("javascript/node-crypto/security", "gcm-no-tag-length")):
        definition = git(upstream, env, "show", f"{PIN}:{folder}/{key}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{folder}/{key}.js")
        assert re.search(rb"^\s*(?:- )?id: " + key.encode() + rb"\s*$", definition, re.MULTILINE), key
        contents = fixture.decode()
        positive, clean = [], []
        for line, value in enumerate(contents.splitlines(), 1):
            if re.fullmatch(rf"\s*//\s*ruleid:\s*{key}\s*", value):
                positive.append(line + 1)
            if re.fullmatch(rf"\s*//\s*ok(?::\s*{key})?\s*", value):
                clean.append(line + 1)
        put(repo, f"pins/{key}.js", fixture)
        pins[key] = {"definition_sha256": sha256(definition).hexdigest(),
                     "source_sha256": sha256(fixture).hexdigest(),
                     "positive_lines": positive, "clean_annotation_targets": clean}
        if key == "express-jwt-not-revoked":
            lines = contents.splitlines(keepends=True)
            for offset, name in ((24, "configSecret"), (25, "opts"), (27, "opts")):
                assert name in lines[offset], (offset, name)
                lines[offset] = lines[offset].replace(name, name + "WithRevocation")
            adapted = 'const app = require("express")();\n' + "".join(lines)
            put(repo, "pins/jwt-bound-app.js", adapted)
            pins[key]["adapted_sha256"] = sha256(adapted.encode()).hexdigest()
        if key == "gcm-no-tag-length":
            unbound = '    algo = "aes-128-gcm"'
            assert contents.count(unbound) == 1
            adapted = contents.replace(unbound, '    const algo = "aes-128-gcm"')
            put(repo, "pins/gcm-bound-algorithm.js", adapted)
            pins[key]["adapted_sha256"] = sha256(adapted.encode()).hexdigest()
        if key == "sequelize-enforce-tls":
            pins[key]["adapted_profiles_sha256"] = stage_postgres_profiles(repo, contents)
    return pins


def control_lines(source, annotation):
    return [i for i, line in enumerate(source.splitlines(), 1)
            if line.endswith(f"// finding: {annotation}")]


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
    assert data["target"]["commits"] == {"base": base, "head": head}
    assert scan.returncode == 0 and not data.get("analysisCoverage"), (
        data.get("analysisCoverage"), scan.stderr.decode())
    assert SENTINEL not in json.dumps(data["findings"]), "Fixture value in findings"
    exact = {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULES:
            location = finding["location"]
            exact.setdefault(rule, {}).setdefault(location["path"], []).append(
                location["range"]["startLine"])
    for paths in exact.values():
        for lines in paths.values():
            lines.sort()
    assert exact == expected, (exact, expected)
    return {"base": base, "head": head, "exact_findings": exact}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-node-policy-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static Node application policy fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins = stage_pins(repo, args.upstream, env)
        put(repo, CJS, CJS_SOURCE)
        put(repo, ESM, ESM_SOURCE)
        put(repo, CREDENTIALS, ARGON2_SOURCE)
        put(repo, "other/credentials.mjs", ARGON2_SOURCE)
        put(repo, DATABASE, DATABASE_SOURCE)
        put(repo, "other/database.cjs", DATABASE_SOURCE)
        put(repo, GCM_FILE, GCM_SOURCE)
        put(repo, "other/crypto.mjs", GCM_SOURCE)
        put(repo, "other/app.cjs", CJS_SOURCE)
        off = commit(repo, env, "Stage pinned fixtures and independent controls")
        off_scan = observe(args.cli, repo, stage / "off.json", env, base, off, {})
        put(repo, ".autoreview/config.yaml", json.dumps(POLICY) + "\n")
        on = commit(repo, env, "Select repository middleware policies")
        expected = {
            GCM: {
                GCM_FILE: control_lines(GCM_SOURCE, "gcm"),
                "pins/gcm-no-tag-length.js": [25],
                "pins/gcm-bound-algorithm.js": [10, 25],
            },
            TLS: {
                DATABASE: control_lines(DATABASE_SOURCE, "tls"),
                "postgres/remote-default/config/config.js": [3],
                "postgres/remote-ssl-false/config/config.js": [3],
            },
            ARGON2: {
                CREDENTIALS: control_lines(ARGON2_SOURCE, "argon2"),
                "pins/unsafe-argon2-config.js": [32, 47],
            },
            DIRECTORY: {
                CJS: control_lines(CJS_SOURCE, "directory"), ESM: control_lines(ESM_SOURCE, "directory"),
                "pins/express-check-directory-listing.js": [19],
            },
            REVOCATION: {
                CJS: control_lines(CJS_SOURCE, "revocation"), ESM: control_lines(ESM_SOURCE, "revocation"),
                "pins/jwt-bound-app.js": [6, 14],
            },
        }
        on_scan = observe(args.cli, repo, stage / "on.json", env, base, on, expected)
    print(json.dumps({"semgrep_pin": PIN, "cli_sha256": digest, "pins": pins,
                      "controls_sha256": {
                          path: sha256(source.encode()).hexdigest()
                          for path, source in ((CJS, CJS_SOURCE), (ESM, ESM_SOURCE),
                                               (CREDENTIALS, ARGON2_SOURCE), (DATABASE, DATABASE_SOURCE),
                                               (GCM_FILE, GCM_SOURCE))
                      }, "policy_off": off_scan, "policy_on": on_scan}, indent=2))


if __name__ == "__main__":
    main()
