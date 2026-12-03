"""Replay six pinned Python standard-library compatibility partials and targeted probes."""

import argparse
import ast
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from textwrap import dedent


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "python-standard-library-api-requires-version"
BASELINE = "6bc70099460a0a042c605e1f37d79d78e0d192b8"
CLI_HASH = "3eba7b584f163a1d6b072fd6c9adbebd2475f54a164e135f9ba013d53fdc2dcf"
BASELINE_BINARY_SOURCE = "44f2723e06904cfeb8826a6746db2ddadae29c2a"
UPSTREAM = "python/lang/compatibility"
EXPECTED_UNRELATED_SKIPS = {
    ("probes/popen_encoding_dynamic_unpack.py", "python-flask-request-to-subprocess-shell", "dictionary_splat"),
    ("probes/popen_errors_bound_unpack.py", "python-flask-request-to-subprocess-shell", "dictionary_splat"),
    ("probes/text_wrapper_builtin_text_open.py", "python-flask-request-to-open-path", "try_statement"),
}
REMAINING_GUARD_HITS = {
    "resource_reader_importerror_fallback",
    "text_wrapper_version_early_return",
}
FAMILIES = {
    "popen_errors": (6, "Popen1", 11),
    "popen_encoding": (6, "Popen2", 9),
    "ssl": (6, "ssl", 5),
    "source_hash": (7, "importlib", 10),
    "resource_reader": (7, "importlib3", 7),
    "text_wrapper": (7, "textiowrapper", 16),
}


@dataclass(frozen=True)
class Probe:
    family: str
    name: str
    source: str
    baseline: bool
    recommendation: str

    @property
    def path(self):
        return f"probes/{self.name}.py"

    @property
    def line(self):
        result = [i for i, text in enumerate(self.source.splitlines(), 1) if text.endswith("# anchor")]
        assert len(result) == 1, self.name
        return result[0]


def case(family, name, source, baseline=False, recommendation="quiet"):
    return Probe(family, name, dedent(source).lstrip("\n"), baseline, recommendation)


PROBES = (
    case("popen_errors", "popen_errors_direct", '''
        import subprocess as sp
        import sys

        process = sp.Popen([sys.executable, "-V"], errors=None)  # anchor
    ''', True, "match"),
    case("popen_encoding", "popen_encoding_from_alias", '''
        from subprocess import Popen as Process
        import sys

        process = Process([sys.executable, "-V"], encoding="utf-8")  # anchor
    ''', True, "match"),
    case("popen_encoding", "popen_encoding_literal_unpack", '''
        import subprocess
        import sys

        process = subprocess.Popen([sys.executable, "-V"], **{"encoding": "utf-8"})  # anchor
    ''', False, "match"),
    case("popen_errors", "popen_errors_bound_unpack", '''
        import subprocess
        import sys

        def version():
            opts = {"errors": "replace"}
            return subprocess.Popen([sys.executable, "-V"], **opts)  # anchor
    ''', False, "match"),
    case("popen_encoding", "popen_encoding_dynamic_unpack", '''
        import subprocess
        import sys

        def version(options):
            return subprocess.Popen([sys.executable, "-V"], **options)  # anchor
    '''),
    case("popen_errors", "popen_errors_shadowed_receiver", '''
        import subprocess
        import sys

        def version(subprocess):
            return subprocess.Popen([sys.executable, "-V"], errors=None)  # anchor
    '''),
    case("popen_encoding", "popen_encoding_older_api", '''
        import subprocess
        import sys

        process = subprocess.Popen([sys.executable, "-V"], universal_newlines=True)  # anchor
    '''),
    case("popen_encoding", "popen_encoding_version_guard", '''
        import subprocess
        import sys

        def version():
            if sys.version_info >= (3, 6):
                return subprocess.Popen([sys.executable, "-V"], encoding="utf-8")  # anchor
            return None
    '''),
    case("ssl", "ssl_context_direct", '''
        import ssl as tls

        context = tls.SSLContext(tls.PROTOCOL_TLS)
        ciphers = context.get_ciphers()  # anchor
    ''', True, "match"),
    case("ssl", "ssl_default_context_factory", '''
        import ssl as tls

        context = tls.create_default_context()
        ciphers = context.get_ciphers()  # anchor
    ''', False, "match"),
    case("ssl", "ssl_default_context_factory_alias", '''
        from ssl import create_default_context as new_context

        def enabled_ciphers():
            context = new_context()
            return context.get_ciphers()  # anchor
    ''', False, "match"),
    case("ssl", "ssl_receiver_feature_guard", '''
        import ssl

        def enabled_ciphers():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS)
            if hasattr(context, "get_ciphers"):
                return context.get_ciphers()  # anchor
            return []
    ''', True, "quiet"),
    case("ssl", "ssl_wrong_receiver_feature_guard", '''
        import ssl

        def enabled_ciphers(another):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS)
            if hasattr(another, "get_ciphers"):
                return context.get_ciphers()  # anchor
            return []
    ''', True, "match"),
    case("ssl", "ssl_shadowed_factory", '''
        import ssl

        def enabled_ciphers(ssl):
            context = ssl.create_default_context()
            return context.get_ciphers()  # anchor
    '''),
    case("source_hash", "source_hash_bound_api", '''
        from importlib import util as loader_util

        key = loader_util.source_hash(b"VERSION = 1")  # anchor
    ''', True, "match"),
    case("source_hash", "source_hash_direct_value_import", '''
        from importlib.util import source_hash as bytecode_hash  # anchor

        AVAILABLE_HASH = bytecode_hash
    ''', False, "match"),
    case("source_hash", "source_hash_version_guard", '''
        import sys
        from importlib import util

        if sys.version_info >= (3, 7):
            key = util.source_hash(b"VERSION = 1")  # anchor
    '''),
    case("source_hash", "source_hash_reversed_version_guard", '''
        import sys
        from importlib import util

        if (3, 7) <= sys.version_info:
            key = util.source_hash(b"VERSION = 1")  # anchor
    ''', True, "quiet"),
    case("source_hash", "source_hash_sliced_version_guard", '''
        import sys
        from importlib import util

        if sys.version_info[:2] >= (3, 7):
            key = util.source_hash(b"VERSION = 1")  # anchor
    ''', True, "quiet"),
    case("source_hash", "source_hash_version_guard_disjunction", '''
        import sys
        from importlib import util

        def key_if_requested(enabled):
            if sys.version_info >= (3, 7) or enabled:
                return util.source_hash(b"VERSION = 1")  # anchor
            return None
    ''', True, "match"),
    case("source_hash", "source_hash_version_guard_conjunction", '''
        import sys
        from importlib import util

        def key_if_requested(enabled):
            if sys.version_info >= (3, 7) and enabled:
                return util.source_hash(b"VERSION = 1")  # anchor
            return None
    ''', True, "quiet"),
    case("source_hash", "source_hash_version_guard_too_low", '''
        import sys
        from importlib import util

        if sys.version_info > (3, 6):
            key = util.source_hash(b"VERSION = 1")  # anchor
    ''', True, "match"),
    case("source_hash", "source_hash_shadowed_module", '''
        from importlib import util

        def key_from_util(util):
            return util.source_hash(b"VERSION = 1")  # anchor
    '''),
    case("resource_reader", "resource_reader_direct_import", '''
        from importlib.abc import ResourceReader as Reader  # anchor

        class PackageReader(Reader):
            pass
    ''', True, "match"),
    case("resource_reader", "resource_reader_bound_member", '''
        import importlib.abc as loaders

        class PackageReader(loaders.ResourceReader):  # anchor
            pass
    ''', False, "match"),
    case("resource_reader", "resource_reader_importerror_fallback", '''
        try:
            from importlib.abc import ResourceReader as Reader  # anchor
        except ImportError:
            Reader = None

        def reader_api():
            return Reader
    ''', True, "quiet"),
    case("resource_reader", "resource_reader_version_else", '''
        import sys

        if sys.version_info < (3, 7):
            Reader = None
        else:
            from importlib.abc import ResourceReader as Reader  # anchor
    ''', True, "quiet"),
    case("resource_reader", "resource_reader_version_true", '''
        import sys

        if sys.version_info >= (3, 7):
            from importlib.abc import ResourceReader as Reader  # anchor
        else:
            Reader = None
    '''),
    case("resource_reader", "local_only/resource_reader_project_import", '''
        from .importlib.abc import ResourceReader as Reader  # anchor
    '''),
    case("text_wrapper", "text_wrapper_constructor", '''
        import io

        handle = io.TextIOWrapper(io.BytesIO())
        handle.reconfigure(encoding="utf-8")  # anchor
    ''', True, "match"),
    case("text_wrapper", "text_wrapper_builtin_text_open", '''
        def update_output(path):
            handle = open(path, "w")
            try:
                handle.reconfigure(encoding="utf-8")  # anchor
                handle.write("ready")
            finally:
                handle.close()
    ''', False, "match"),
    case("text_wrapper", "text_wrapper_io_with_text_open", '''
        import io

        def update_output(path):
            with io.open(path, mode="w") as handle:
                handle.reconfigure(encoding="utf-8")  # anchor
                handle.write("ready")
    ''', False, "match"),
    case("text_wrapper", "text_wrapper_binary_open", '''
        def update_output(path):
            with open(path, "wb") as handle:
                handle.reconfigure(encoding="utf-8")  # anchor
    '''),
    case("text_wrapper", "text_wrapper_unknown_open_mode", '''
        def update_output(path, mode):
            with open(path, mode) as handle:
                handle.reconfigure(encoding="utf-8")  # anchor
    '''),
    case("text_wrapper", "text_wrapper_mutable_standard_stream", '''
        import sys

        def configure_console():
            sys.stdout.reconfigure(encoding="utf-8")  # anchor
    ''', False, "requires_standard_stream_contract"),
    case("text_wrapper", "text_wrapper_version_early_return", '''
        import io
        import sys

        def update_output():
            if sys.version_info < (3, 7):
                return None
            handle = io.TextIOWrapper(io.BytesIO())
            handle.reconfigure(encoding="utf-8")  # anchor
            return handle
    ''', True, "quiet"),
    case("text_wrapper", "text_wrapper_shadowed_open", '''
        def update_output(open, path):
            handle = open(path, "w")
            handle.reconfigure(encoding="utf-8")  # anchor
    '''),
)


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True,
    ).stdout


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage(repo, upstream):
    blobs = {}
    for minor in (6, 7):
        fixture = f"{UPSTREAM}/python3{minor}.py"
        definition = f"{UPSTREAM}/python3{minor}.yaml"
        data = git(upstream, "show", f"{PIN}:{fixture}")
        spec = git(upstream, "show", f"{PIN}:{definition}")
        markers = {}
        lines = data.decode().splitlines()
        for family, (version, suffix, anchor) in FAMILIES.items():
            if minor != version:
                continue
            full_id = f"python3{minor}-compatibility-{suffix}"
            assert re.search(rf"^\s*- id: {re.escape(full_id)}\s*$", spec.decode(), re.MULTILINE)
            assert re.fullmatch(rf"\s*# ruleid:\s*{re.escape(full_id)}", lines[anchor - 2])
            markers[family] = {"id": full_id, "line": anchor, "source": lines[anchor - 1].strip()}
        record = {
            "upstream_definition": definition,
            "definition_sha256": hashlib.sha256(spec).hexdigest(),
            "fixture": fixture,
            "fixture_sha256": hashlib.sha256(data).hexdigest(),
            "markers": markers,
        }
        try:
            ast.parse(data, filename=fixture)
        except SyntaxError as error:
            record["parse_error"] = {"line": error.lineno, "message": error.msg}
        else:
            path = f"raw_python3{minor}.py"
            (repo / path).write_bytes(data)
            record["replay_path"] = path
        blobs[minor] = record
    for probe in PROBES:
        ast.parse(probe.source, filename=probe.path)
        path = repo / probe.path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(probe.source)
    shadow = repo / "probes/local_only/importlib/abc.py"
    shadow.parent.mkdir(parents=True)
    shadow.write_text("class ResourceReader:\n    pass\n")
    return blobs


def replay(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo,
        capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    hits = []
    for finding in data["findings"]:
        if finding["source"].get("ruleId") == RULE:
            loc = finding["location"]
            hits.append((loc["path"], loc["range"]["startLine"], finding["message"]))
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    return sorted(hits), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--detector-commit", default=BASELINE_BINARY_SOURCE)
    parser.add_argument("--record", action="store_true", help="emit observations before exact baseline validation")
    parser.add_argument("--candidate", action="store_true", help="assert improved origin and guard behavior")
    args = parser.parse_args()
    with args.cli.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if not args.record and args.detector_commit == BASELINE_BINARY_SOURCE:
        assert digest == CLI_HASH, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-python-stdlib-partials-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        raw = stage(repo, args.upstream)
        config = repo / ".autoreview/config.yaml"
        config.parent.mkdir()
        runs = []
        for version in (None, 5, 6, 7):
            config.write_text("{}\n" if version is None else
                              f"artifactChecks:\n  pythonMinimumVersion: '3.{version}'\n")
            head = commit(repo, f"Audit standard library for Python minimum {version}")
            expected = sorted(
                (probe.path, probe.line) for probe in PROBES
                if version is not None and version < FAMILIES[probe.family][0]
                and (probe.recommendation == "match" or probe.name in REMAINING_GUARD_HITS
                     if args.candidate else probe.baseline)
            )
            hits, coverage = replay(args.cli, repo, output, base, head)
            runs.append({
                "python_minimum_version": f"3.{version}" if version is not None else None,
                "fixture_commit": head,
                "exact_native_hits": hits,
                "expected_locations": expected,
                "coverage": coverage,
            })
            if not args.record:
                actual = [(path, line) for path, line, _ in hits]
                assert expected == actual, (version, sorted(set(expected) - set(actual)), sorted(set(actual) - set(expected)))
                actual_skips = {
                    (skip["path"], skip["rule"], skip["detail"].split()[4])
                    for skip in coverage
                    if skip["analyzer"] == "dataflow" and skip["reason"] == "unsupported_python_flow"
                }
                assert actual_skips == EXPECTED_UNRELATED_SKIPS and len(coverage) == len(actual_skips), coverage
    print(json.dumps({
        "semgrep_pin": PIN,
        "published_checkpoint": BASELINE,
        "detector_commit": args.detector_commit,
        "cli_sha256": digest,
        "native_rule_id": RULE,
        "candidate": args.candidate,
        "raw_pinned_fixtures": raw,
        "probes": [{"family": p.family, "path": p.path, "line": p.line,
                    "baseline_expected": p.baseline, "recommended_disposition": p.recommendation}
                   for p in PROBES],
        "runs": runs,
    }, indent=2))


if __name__ == "__main__":
    main()
