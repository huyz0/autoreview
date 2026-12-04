"""Compare Express session cookie policy fixtures using static AutoReview only."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "0de360f4d1dfd4944232a13b7468ef44e3efd4df"
ARCHIVE_HASH = "2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60"
STEM = "javascript/express/security/audit/express-cookie-settings"
PINS = [f"express-cookie-session-{item}" for item in ("default-name", "no-path", "no-expires")]
NAME = "express-session-cookie-name-policy"
PATH = "express-session-cookie-path-policy"
AGE = "express-session-cookie-max-age-policy"
SECURE = "express-session-cookie-without-secure"
HTTP_ONLY = "express-session-cookie-without-http-only"
RULES = {NAME, PATH, AGE, SECURE, HTTP_ONLY}
SENTINEL = "synthetic-fixture-secret-never-report"
CJS = "selected/express-session.cjs"
ESM = "selected/cookie-session.mjs"
FLAGS = "selected/flags.cjs"

SOURCES = {
    CJS: """const express = require("express");
const session = require("express-session");
const app = express();
const secret = process.env.SESSION_SIGNING_KEY;

app.use(session({ // marker: omitted
  secret, resave: false, saveUninitialized: false,
  cookie: { secure: true, httpOnly: true }
}));

app.use(session({ secret: "synthetic-fixture-secret-never-report", // marker: explicit
  resave: false, saveUninitialized: false,
  name: "legacy.sid", // marker: bad-name
  cookie: {
    path: "/legacy", // marker: bad-path
    maxAge: 1200000, // marker: bad-age
    secure: true, httpOnly: true
  }
}));

app.use(session({ // marker: good
  secret, resave: false, saveUninitialized: false, name: "accounts.sid",
  cookie: { path: "/account", maxAge: 900000, secure: true, httpOnly: true }
}));

app.use(session({ // marker: alternate
  secret, resave: false, saveUninitialized: false, name: "accounts.sid",
  cookie: { path: "/account", expires: new Date(Date.now() + 1000) }
}));

function delegated(app, options) {
  app.use(session(options));
}

function layered(app, extra) {
  app.use(session({ secret, resave: false, saveUninitialized: false, ...extra }));
}

function dynamicCookie(app, cookie) {
  app.use(session({ secret, resave: false, saveUninitialized: false, name: "accounts.sid", cookie }));
}

function escaped(app, consumer) {
  const opts = { secret, resave: false, saveUninitialized: false };
  consumer(opts);
  app.use(session(opts));
}

function lookalike(app, session) {
  app.use(session({ secret, resave: false, saveUninitialized: false, cookie: {} }));
}

app.use(session({
  secret, resave: false, saveUninitialized: false, key: "accounts.sid",
  cookie: { path: "/account", maxAge: 900000, secure: true, httpOnly: true }
}));
""",
    ESM: """import express from "express";
import cookieSession from "cookie-session";

const app = express();
const keys = [process.env.COOKIE_SIGNING_KEY];

app.use(cookieSession({ // marker: omitted
  keys, secure: true, httpOnly: true
}));

function registerLegacy(target) {
  const options = {
    keys,
    name: "legacy.sid", // marker: bad-name
    path: "/legacy", // marker: bad-path
    maxAge: 900001, // marker: bad-age
    secure: true, httpOnly: true
  };
  target.use(cookieSession(options)); // marker: explicit
}

app.use(cookieSession({ // marker: good
  keys, name: "accounts.sid", path: "/account", maxAge: 300000,
  secure: true, httpOnly: true
}));

app.use(cookieSession({ // marker: default-with-shadow-settings
  keys, cookie: { path: "/account", maxAge: 900000 },
  secure: true, httpOnly: true
}));

function unresolved(target, extra) {
  target.use(cookieSession({ keys, ...extra }));
}
""",
    FLAGS: """const express = require("express");
const serverSession = require("express-session");
const cookieSession = require("cookie-session");
const app = express();
const secret = process.env.SESSION_SIGNING_KEY;
const keys = [process.env.COOKIE_SIGNING_KEY];

app.use(serverSession({
  secret, resave: false, saveUninitialized: false, name: "accounts.sid",
  cookie: {
    path: "/account", maxAge: 900000,
    secure: false, // marker: server-secure
    httpOnly: false // marker: server-http-only
  }
}));

app.use(cookieSession({
  keys, name: "accounts.sid", path: "/account", maxAge: 900000,
  secure: false, // marker: cookie-secure
  httpOnly: false // marker: cookie-http-only
}));
""",
    "defaults/express.cjs": """const express = require("express");
const session = require("express-session");
const app = express();
const secret = process.env.SESSION_SIGNING_KEY;
app.use(session({ secret, resave: false, saveUninitialized: false }));
""",
    "defaults/client.mjs": """import express from "express";
import cookieSession from "cookie-session";
const app = express();
app.use(cookieSession({ keys: [process.env.COOKIE_SIGNING_KEY] }));
""",
    "excluded/app.cjs": """const express = require("express");
const session = require("express-session");
const app = express();
app.use(session({
  secret: process.env.SESSION_SIGNING_KEY, resave: false, saveUninitialized: false,
  cookie: { secure: true, httpOnly: true }
}));
""",
    "selected/local.mjs": """import session from "../support/session.mjs";

export function useLocal(app) {
  app.use(session({ cookie: {} }));
}
""",
    "support/session.mjs": """export default function session(options) {
  return function localMiddleware(req, res, next) {
    next();
  };
}
""",
}

POLICY = {"artifactChecks": {"expressSessionCookies": [
    {"paths": ["selected/*.cjs", "selected/*.mjs"], "expectedName": "accounts.sid",
     "expectedPath": "/account", "maxAgeMilliseconds": 900000},
    {"paths": ["defaults/express.cjs"], "expectedName": "connect.sid", "expectedPath": "/"},
    {"paths": ["defaults/client.mjs"], "expectedName": "session", "expectedPath": "/"},
]}}


def line(path, marker):
    hits = [i for i, value in enumerate(SOURCES[path].splitlines(), 1)
            if value.rstrip().endswith(f"// marker: {marker}")]
    assert len(hits) == 1, (path, marker)
    return hits[0]


def expected_flags():
    return {
        SECURE: {FLAGS: [line(FLAGS, tag) for tag in ("server-secure", "cookie-secure")]},
        HTTP_ONLY: {FLAGS: [line(FLAGS, tag) for tag in ("server-http-only", "cookie-http-only")]},
    }


def expected_policy():
    expected = {}
    for rule, marker in ((NAME, "bad-name"), (PATH, "bad-path"), (AGE, "bad-age")):
        expected[rule] = {
            CJS: [line(CJS, "omitted"), line(CJS, marker)],
            ESM: [line(ESM, "omitted"), line(ESM, marker), line(ESM, "default-with-shadow-settings")],
        }
    return expected


def safe_environment():
    env = dict(os.environ)
    start = int(env.get("GIT_CONFIG_COUNT", "0"))
    for index, (key, value) in enumerate((("maintenance.auto", "false"), ("gc.auto", "0")), start):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    env["GIT_CONFIG_COUNT"] = str(start + 2)
    return env


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, source):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(repo, env, message):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", message)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage_pin(repo, upstream, env):
    definition = git(upstream, env, "show", f"{PIN}:{STEM}.yaml")
    source = git(upstream, env, "show", f"{PIN}:{STEM}.js")
    ids = {name.decode() for name in re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE)}
    assert set(PINS) <= ids
    put(repo, "pins/express-cookie-settings.js", source)
    markers = {name: [] for name in ids}
    for index, value in enumerate(source.decode().splitlines(), 1):
        if match := re.fullmatch(r"\s*//\s*ruleid:\s*([\w-]+)\s*", value):
            markers[match[1]].append(index + 1)
    return {"definition": f"{STEM}.yaml", "source": f"{STEM}.js",
            "definition_sha256": sha256(definition).hexdigest(),
            "source_sha256": sha256(source).hexdigest(), "markers": dict(sorted(markers.items()))}


def observe(cli, repo, report, env, base, head, candidate_policy):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES)),
               XDG_CACHE_HOME=str(report.parent / "cache"))
    result = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}
    coverage = data.get("analysisCoverage", [])
    assert result.returncode == 0 and not coverage, (coverage, result.stderr.decode())
    exact = {}
    related = {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in RULES:
            continue
        loc = finding["location"]
        notes = finding.get("relatedLocations") or []
        assert not any(SENTINEL in where.get("snippet", "") for where in [loc, *notes]), (
            "Synthetic secret appears in a location", rule, loc["path"], loc["range"]["startLine"])
        path = loc["path"]
        start = loc["range"]["startLine"]
        exact.setdefault(rule, {}).setdefault(path, []).append(start)
        locators = sorted([item["path"], item["range"]["startLine"]] for item in notes)
        related.setdefault(rule, {}).setdefault(path, {})[str(start)] = locators
    for paths in exact.values():
        for lines in paths.values():
            lines.sort()
    expected = expected_flags()
    if candidate_policy:
        expected.update(expected_policy())
    assert exact == expected, exact
    if candidate_policy:
        for rule, marker in ((NAME, "bad-name"), (PATH, "bad-path"), (AGE, "bad-age")):
            for path in (CJS, ESM):
                assert [path, line(path, "explicit")] in related[rule][path][str(line(path, marker))], (
                    rule, path, related[rule][path])
    return {"base": base, "head": head, "exact_findings": exact,
            "related_locations": related, "analysis_coverage": coverage}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--candidate", action="store_true", help="Require all three integrated policy checks")
    args = parser.parse_args()
    with args.cli.open("rb") as archive:
        digest = file_digest(archive, "sha256").hexdigest()
    if not args.candidate:
        assert digest == ARCHIVE_HASH, digest
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-express-cookie-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static Express session-cookie policy fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        upstream = stage_pin(repo, args.upstream, env)
        for file, source in SOURCES.items():
            put(repo, file, source)
        off = commit(repo, env, "Stage pinned source and runtime controls")
        scans = {"policy_off": observe(args.cli, repo, stage / "off.json", env, base, off, False)}
        put(repo, ".autoreview/config.yaml", json.dumps(POLICY) + "\n")
        on = commit(repo, env, "Select repository cookie policy scopes")
        scans["policy_on"] = observe(args.cli, repo, stage / "on.json", env, base, on, args.candidate)
    print(json.dumps({"archive_commit": ARCHIVE, "cli_sha256": digest, "candidate": args.candidate,
                      "semgrep_pin": PIN, "upstream": upstream,
                      "source_sha256": {p: sha256(s.encode()).hexdigest() for p, s in SOURCES.items()},
                      "candidate_policy_locators": expected_policy(), "scans": scans}, indent=2))


if __name__ == "__main__":
    main()
