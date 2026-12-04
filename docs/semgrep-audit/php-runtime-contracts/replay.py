"""Replay stock PHP FTP, mcrypt, and Laravel debug contracts as source only."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
FIXTURE_BASE = "9a2bbe02371b66298088e15eb9361cbb6f7344ad"
ARCHIVE = "aa5562c4d3af099f89951b751400adec3de25458"
ARCHIVE_SHA256 = "430e5410101baf398d95f1a687b26afe70866d105f02886192418d7de0be4cc9"
FTP = "php-cleartext-ftp-connection"
MCRYPT = "php-legacy-mcrypt"
EXACT = {FTP, MCRYPT}
PINS = {
    "ftp-use": "php/lang/security/ftp-use",
    "mcrypt-use": "php/lang/security/mcrypt-use",
    "laravel-active-debug-code": "php/laravel/security/laravel-active-debug-code",
}
NATIVE_FILES = {
    FTP: "crates/core/rules-builtin/php/security/php-cleartext-ftp-connection.yml",
    MCRYPT: "crates/core/rules-builtin/php/security/php-legacy-mcrypt.yml",
}
CONTROLS = {
    "controls/ftp_global.php": r"""<?php
function openPlainConnection(string $host) {
    return ftp_connect($host, 2121);
}

function openExplicitFtps(string $host, string $user, string $password) {
    $connection = \ftp_ssl_connect($host);
    if ($connection !== false && \ftp_login($connection, $user, $password)) {
        return $connection;
    }
    return false;
}

function useExistingConnection($connection, string $user, string $password): bool {
    return \ftp_login($connection, $user, $password);
}

function stockButNotCalled(): Closure {
    return \ftp_connect(...);
}

function spreadArguments(array $arguments) {
    return \ftp_connect(...$arguments);
}
""",
    "controls/ftp_namespaces.php": r"""<?php
namespace Fixtures\Transfer;

use function ftp_connect as openLegacy;
use function Fixtures\Adapters\ftp_connect as openAdapter;

function openQualified(string $host) {
    return \FTP_CONNECT(hostname: $host, port: 2121);
}

function openStockAlias(string $host) {
    return openLegacy($host);
}

function openApplicationAdapter(string $host) {
    return openAdapter($host);
}

function unknownGlobalFallback(string $host) {
    return ftp_connect($host);
}

function openLocalAdapter(object $transfer, string $host) {
    return $transfer->ftp_connect($host);
}
""",
    "controls/ftp_shadow.php": r"""<?php
namespace Fixtures\Transfer;

function ftp_connect(string $host): string {
    return $host;
}

function useLocalHelper(string $host) {
    return ftp_connect($host);
}

function useExplicitGlobalDespiteLocalHelper(string $host) {
    return \ftp_connect($host);
}
""",
    "controls/mcrypt_calls.php": r"""<?php
namespace Fixtures\Crypto;

use function mcrypt_create_iv as legacyIv;
use function Fixtures\Adapters\mcrypt_create_iv as adapterIv;

function explicitLegacyIv(int $size) {
    return \MCRYPT_CREATE_IV($size);
}

function explicitLegacyDecrypt($handle, string $encrypted) {
    return \mdecrypt_generic($handle, $encrypted);
}

function stockAlias(int $size) {
    return legacyIv($size);
}

function applicationAlias(int $size) {
    return adapterIv($size);
}

function unknownGlobalFallback(int $size) {
    return mcrypt_create_iv($size);
}

function stockButNotCalled(): \Closure {
    return \mcrypt_create_iv(...);
}

function unknownDynamicCall(callable $factory, int $size) {
    return $factory($size);
}

function customPrefixedFunction() {
    return \Fixtures\Adapters\mcrypt_archive_label();
}

function modernRandomBytes(int $size): string {
    return \random_bytes($size);
}
""",
    "laravel/composer.json": r"""{
  "name": "fixture/runtime-contracts",
  "require": {"php": "^8.2", "laravel/framework": "12.0.0"}
}
""",
    "laravel/bootstrap/app.php": r"""<?php
return \Illuminate\Foundation\Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')->create();
""",
    "laravel/config/app.php": """<?php
return ['debug' => (bool) env('APP_DEBUG', false)];
""",
    "laravel/routes/web.php": r"""<?php

use Illuminate\Support\Facades\Config as AppConfig;
use Illuminate\Support\Facades\Route;

Route::get('/report', static function () {
    if (\app()->environment('production')) {
        \config(['app.debug' => true]);
    }
    return 'report ready';
});

Route::get('/overview', static function () {
    if (\app()->environment('production')) {
        AppConfig::set('app.debug', 'false');
    }
    return 'overview ready';
});

Route::get('/status', static function () {
    if (\app()->environment('production')) {
        \config(['app.debug' => false]);
        AppConfig::set('app.debug', '0');
    }
    return 'status ready';
});

Route::get('/preview', static function () {
    if (\app()->environment('local', 'testing')) {
        \config(['app.debug' => true]);
    }
    return 'preview ready';
});

Route::get('/render', static function () {
    putenv('APP_DEBUG=true');
    $_ENV['APP_DEBUG'] = 'true';
    return 'render ready';
});

Route::get('/check', static function () {
    $debug = \config('app.debug', true);
    AppConfig::get('app.debug', true);
    return $debug ? 'debug' : 'normal';
});
""",
    "standalone/config_helper.php": """<?php
function config(array $values): array {
    return $values;
}

function widget_options(): array {
    return config(['app.debug' => true]);
}
""",
}


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, source):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source)


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage(repo, env, upstream):
    files = {path: text.encode() for path, text in CONTROLS.items()}
    pins = {}
    for rule, stem in PINS.items():
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, env, "show", f"{PIN}:{stem}.php")
        assert re.search(rb"^\s*- id: " + rule.encode() + rb"\s*$", definition, re.M)
        path = f"pins/{rule}.php"
        files[path] = source
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{rule}\s*", value):
                markers[match[1]].append(line + 1)
        pins[rule] = {"definition": f"{stem}.yaml", "source": f"{stem}.php",
                      "fixture": path, "definition_sha256": sha256(definition).hexdigest(),
                      "markers": markers}
    for path, data in files.items():
        put(repo, path, data)
    return pins, {path: sha256(files[path]).hexdigest() for path in sorted(files)}


def check_native_source(repo, env):
    hashes = {}
    for rule, path in NATIVE_FILES.items():
        archived = git(repo, env, "show", f"{ARCHIVE}:{path}")
        assert archived == git(repo, env, "show", f"{FIXTURE_BASE}:{path}"), rule
        hashes[rule] = {"path": path, "sha256": sha256(archived).hexdigest()}
    return hashes


def check_catalog(cli, repo, env):
    catalog = json.loads(subprocess.check_output([cli, "rules", "list", "--json"],
                                                cwd=repo, env=env, timeout=15))
    ids = {row["id"] for row in catalog}
    assert EXACT <= ids
    return sorted(rule for rule in ids
                  if rule.startswith("php-") and any(term in rule for term in ("ftp", "mcrypt", "debug")))


def observe(cli, repo, report, env, base, head):
    process = subprocess.run(
        [cli, "diff", "--static-only", "--changed-lines", "--base", base, "--head", head,
         "--expected-head", head, "--report-json", report],
        cwd=repo, env=dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(EXACT)),
                           XDG_CACHE_HOME=str(report.parent / "cache")),
        capture_output=True, timeout=40,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    hits = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in EXACT:
            continue
        primary = finding["location"]
        related = sorted([loc["path"], loc["range"]["startLine"]]
                         for loc in finding.get("relatedLocations") or [])
        hits.append([rule, primary["path"], primary["range"]["startLine"], related])
    return sorted(hits), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("upstream", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("--expected", type=Path)
    args = parser.parse_args()
    with args.cli.open("rb") as file:
        checksum = file_digest(file, "sha256").hexdigest()
    assert checksum == ARCHIVE_SHA256, checksum
    env = dict(os.environ, GIT_CONFIG_COUNT="2",
               GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
               GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    native_source = check_native_source(Path(__file__).resolve().parents[3], env)
    with tempfile.TemporaryDirectory(prefix="autoreview-php-runtime-contracts-") as folder:
        stage_dir = Path(folder)
        repo = stage_dir / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", b"Static PHP runtime contract fixtures\n")
        base = commit(repo, env, "Prepare PHP runtime contract baseline")
        upstream, hashes = stage(repo, env, args.upstream)
        head = commit(repo, env, "Stage pinned and authored PHP runtime contracts")
        catalog = check_catalog(args.cli, repo, env)
        hits, coverage = observe(args.cli, repo, stage_dir / "report.json", env, base, head)
    receipt = {"archive_commit": ARCHIVE, "archive_sha256": checksum, "fixture_base": FIXTURE_BASE,
               "semgrep_pin": PIN, "pins": upstream, "source_sha256": hashes, "native_source": native_source,
               "catalog_related_native_ids": catalog, "exact_findings": hits,
               "analysis_coverage": coverage}
    if args.expected:
        expected = json.loads(args.expected.read_bytes())
        assert receipt == expected, {"expected": expected, "actual": receipt}
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
