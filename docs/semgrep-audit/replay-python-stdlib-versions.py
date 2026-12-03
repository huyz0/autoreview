"""Replay 20 pinned Python compatibility definitions on valid bound APIs.

Usage: python3 replay-python-stdlib-versions.py CLI UPSTREAM DETECTOR_COMMIT
"""

import ast
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "python-standard-library-api-requires-version"
UPSTREAM = "python/lang/compatibility"


@dataclass(frozen=True)
class Case:
    version: int
    upstream_id: str
    upstream_line: int | None
    name: str
    source: str

    @property
    def path(self):
        return f"cases/{self.name}.py"

    @property
    def line(self):
        matches = [
            number for number, line in enumerate(self.source.splitlines(), 1)
            if line.endswith("  # expect")
        ]
        assert len(matches) == 1, self.path
        return matches[0]


def case(version, upstream_id, upstream_line, name, source):
    return Case(version, f"python3{version}-compatibility-{upstream_id}", upstream_line, name, source)


CASES = (
    case(6, "ssl", 5, "ssl_context", """import ssl as s2

context = s2.SSLContext(s2.PROTOCOL_TLS)
context.get_ciphers()  # expect
"""),
    case(6, "Popen2", 9, "popen_encoding", """import subprocess as s1
import sys

with s1.Popen([sys.executable, "-V"], encoding="utf-8") as child:  # expect
    child.wait()
"""),
    case(6, "Popen1", 11, "popen_errors", """import subprocess as s1
import sys

with s1.Popen([sys.executable, "-V"], errors=None) as child:  # expect
    child.wait()
"""),
    case(7, "importlib2", 4, "resources_import", """import importlib.resources  # expect
"""),
    case(7, "importlib3", 7, "resource_reader", """from importlib.abc import ResourceReader  # expect
"""),
    case(7, "importlib", 10, "source_hash", """from importlib import util

util.source_hash(b"answer = 42")  # expect
"""),
    case(7, "httpconn", 13, "http_blocksize", """from http.client import HTTPConnection

HTTPConnection("localhost", blocksize=4096)  # expect
"""),
    case(7, "httpsconn", None, "https_blocksize", """from http.client import HTTPSConnection

HTTPSConnection("localhost", blocksize=4096)  # expect
"""),
    case(7, "textiowrapper", 16, "io_reconfigure", """import io

wrapper = io.TextIOWrapper(io.BytesIO())
wrapper.reconfigure(encoding="utf-8")  # expect
"""),
    case(7, "ipv6network1", 19, "ipv6_subnet", """import ipaddress

subnet = ipaddress.IPv6Network("2001:db8::/48")
subnet.subnet_of(ipaddress.IPv6Network("2001:db8::/32"))  # expect
"""),
    case(7, "ipv6network2", 22, "ipv6_supernet", """import ipaddress

network = ipaddress.IPv6Network("2001:db8::/32")
network.supernet_of(ipaddress.IPv6Network("2001:db8::/48"))  # expect
"""),
    case(7, "ipv4network1", 25, "ipv4_subnet", """import ipaddress

subnet = ipaddress.IPv4Network("192.0.2.0/28")
subnet.subnet_of(ipaddress.IPv4Network("192.0.2.0/24"))  # expect
"""),
    case(7, "ipv4network2", 28, "ipv4_supernet", """import ipaddress

network = ipaddress.IPv4Network("192.0.2.0/24")
network.supernet_of(ipaddress.IPv4Network("192.0.2.0/28"))  # expect
"""),
    case(7, "locale1", 31, "locale_monetary", """import locale

locale.format_string("%.2f", 12.5, monetary=True)  # expect
"""),
    case(7, "math1", 34, "math_remainder", """import math

math.remainder(24, 3)  # expect
"""),
    case(7, "multiprocess1", 37, "process_close", """import multiprocessing


def start_and_reap():
    worker = multiprocessing.Process(target=print, args=("ready",))
    worker.start()
    worker.join()
    worker.close()  # expect
"""),
    case(7, "multiprocess2", 40, "process_kill", """import multiprocessing
import time


def stop_worker():
    worker = multiprocessing.Process(target=time.sleep, args=(1,))
    worker.start()
    worker.kill()  # expect
    worker.join()
"""),
    case(7, "os1", 43, "preadv", """import os


def read_first_record(fd):
    buffer = bytearray(16)
    return os.preadv(fd, [buffer], 0)  # expect
"""),
    case(7, "pdb", 46, "pdb_header", """import pdb


def pause_at_checkpoint():
    pdb.set_trace(header="Checkpoint")  # expect
"""),
    case(7, "os2-ok2", 60, "pwritev", """import os


def write_first_record(fd, data):
    return os.pwritev(fd, [data], 0)  # expect
"""),
)

# This alternate import is an additional native spelling of the same definition.
ALTERNATE_IMPORT = """from importlib import resources  # expect
"""

CLEAN = {
    "feature_guard.py": """import os


def write_record(fd, data):
    if hasattr(os, "pwritev"):
        return os.pwritev(fd, [data], 0)
    return os.pwrite(fd, data, 0)
""",
    "version_guard.py": """import math
import sys


def example():
    if sys.version_info >= (3, 7):
        return math.remainder(24, 3)
    return 0
""",
    "older_api.py": """from http.client import HTTPConnection, HTTPSConnection
import locale
import math
import subprocess
import sys


def connections():
    return HTTPConnection("localhost"), HTTPSConnection("localhost")


def plain_numeric_formats():
    return locale.format_string("%.2f", 12.5), math.floor(24.3)


def child_version():
    with subprocess.Popen([sys.executable, "-V"]) as child:
        return child.wait()
""",
    "shadowed_owner.py": """from http.client import HTTPConnection
import math


def custom_connection(HTTPConnection):
    return HTTPConnection("localhost", blocksize=4096)


def custom_math(math):
    return math.remainder(24, 3)
""",
}


def git(root, *args):
    return subprocess.check_output(
        [
            "git", "-C", root, "-c", "user.name=Fixture replay",
            "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
            *args,
        ],
        stderr=subprocess.PIPE,
    )


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def inventory_raw(repo, upstream):
    records = []
    for version in (6, 7):
        source_path = f"{UPSTREAM}/python3{version}.py"
        source = git(upstream, "show", f"{PIN}:{source_path}")
        lint = {}
        try:
            ast.parse(source, filename=source_path)
        except SyntaxError as error:
            lint = {"first_syntax_error": error.msg, "line": error.lineno}
        else:
            local_path = f"raw_python3{version}.py"
            (repo / local_path).write_bytes(source)
            lint = {"reported_snapshot_path": local_path}
        records.append({
            "pinned_path": source_path,
            "sha256": hashlib.sha256(source).hexdigest(),
            "parse": lint,
        })
    return records


def write_adaptations(repo):
    assert len(CASES) == len({item.upstream_id for item in CASES}) == 20
    (repo / "cases").mkdir()
    for item in CASES:
        (repo / item.path).write_text(item.source)
    (repo / "cases/resources_from_import.py").write_text(ALTERNATE_IMPORT)
    for path, source in CLEAN.items():
        (repo / path).write_text(source)


def replay(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    result = subprocess.run(
        [
            cli, "diff", "--base", base, "--head", head, "--expected-head", head,
            "--static-only", "--report-json", report,
        ],
        cwd=repo,
        capture_output=True,
        env=dict(
            os.environ,
            AUTOREVIEW_FIXTURE_RULE_IDS=RULE,
            XDG_CACHE_HOME=str(output / "cache"),
        ),
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert result.returncode == 0 or (result.returncode == 1 and coverage), result.stderr.decode()
    hits = []
    for finding in data["findings"]:
        if finding["source"].get("ruleId") == RULE:
            location = finding["location"]
            hits.append([location["path"], location["range"]["startLine"]])
    return sorted(hits), coverage


def main():
    cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
    with tempfile.TemporaryDirectory(prefix="autoreview-python-stdlib-versions-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        raw = inventory_raw(repo, upstream)
        write_adaptations(repo)
        config_path = repo / ".autoreview" / "config.yaml"
        config_path.parent.mkdir()

        results = []
        for minimum in (None, 5, 6, 7, 10):
            expected = []
            if minimum is None:
                config = "{}\n"
            else:
                config = f"artifactChecks:\n  pythonMinimumVersion: '3.{minimum}'\n"
                expected.extend([item.path, item.line] for item in CASES if minimum < item.version)
                if minimum < 7:
                    expected.append(["cases/resources_from_import.py", 1])
            config_path.write_text(config)
            head = commit(repo, f"Minimum Python version {minimum}")
            observed, coverage = replay(cli, repo, output, base, head)
            assert observed == sorted(expected), (minimum, observed, sorted(expected))
            results.append({
                "minimum_python_version": f"3.{minimum}" if minimum is not None else None,
                "fixture_commit": head,
                "exact_native_hits": observed,
                "other_analysis_coverage": coverage,
            })
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": sys.argv[3],
            "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
            "native_rule_id": RULE,
            "raw_pinned_fixtures": raw,
            "upstream_mappings": [
                {
                    "upstream_definition": f"{UPSTREAM}/python3{item.version}.yaml",
                    "upstream_id": item.upstream_id,
                    "upstream_positive_line": item.upstream_line,
                    "adapted_snapshot_path": item.path,
                    "adapted_positive_line": item.line,
                }
                for item in CASES
            ],
            "fixture_semantics": [
                ("Raw 3.6 is replayed as a clean ownership control: it calls a "
                "nonexistent module-level ssl.get_ciphers and uses a subprocess "
                "spelling different from the imported alias."),
                ("Raw 3.7 has invalid positional arguments after keyword arguments, "
                "so it is inventoried and hashed without being analyzed as valid Python."),
                ("The HTTPSConnection example is synthetic because the pinned definition "
                "has no corresponding fixture positive."),
                ("CPython exposes the hash function as importlib.util.source_hash and "
                "introduces os.pwritev in Python 3.7."),
                "Feature and version guards, older API forms, and shadowed owners remain quiet.",
            ],
            "results": results,
        }, indent=2))


if __name__ == "__main__":
    main()
