"""Statically replay pinned AES key and Dask encryption fixtures.

Usage: python3 replay-python-constructor-policies.py CLI UPSTREAM DETECTOR_COMMIT
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
AES_RULE = "python-aes-empty-key"
DASK_RULE = "python-dask-security-encryption-disabled"
AES_FIXTURE = "python/cryptography/security/empty-aes-key.py"
DASK_FIXTURE = "python/distributed/security.py"
DASK_FIXED_FIXTURE = "python/distributed/security.fixed.py"
POLICY_KEY = "daskSecurityEncryption"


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


def write(repo, path, source):
    destination = repo / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(source)


def write_pinned_fixtures(repo, upstream):
    aes = git(upstream, "show", f"{PIN}:{AES_FIXTURE}")
    assert aes.count(b"from Crypto.Ciphers import AES") == 1
    adapted = aes.replace(b"from Crypto.Ciphers import AES", b"from Crypto.Cipher import AES")
    assert len(aes) == len(adapted) + 1
    write(repo, "aes_pinned.py", aes)
    write(repo, "aes_import_corrected.py", adapted)
    write(repo, "dask_pinned.py", git(upstream, "show", f"{PIN}:{DASK_FIXTURE}"))
    write(repo, "dask_fixed.py", git(upstream, "show", f"{PIN}:{DASK_FIXED_FIXTURE}"))


def write_controls(repo):
    write(repo, "aes_controls.py", b"""from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def generated_key():
    return AES.new(get_random_bytes(16), AES.MODE_GCM)


def provide_key(key):
    return AES.new(key, AES.MODE_GCM)


def shadowed_sdk(AES):
    return AES.new(b"", 0)
""")
    write(repo, "aes_local_package/Crypto/__init__.py", b"")
    write(repo, "aes_local_package/test_aes.py", b"""from Crypto.Cipher import AES

cipher = AES.new(b"", 0)
""")
    write(repo, "dask_controls.py", b"""import dask
from distributed.security import Security


def required_encryption():
    return Security(require_encryption=True)


def take_encryption_from_dask_config():
    with dask.config.set({"distributed.comm.require-encryption": True}):
        return Security()


def load_from_config(enabled):
    return Security(require_encryption=enabled)


def shadowed_sdk(Security):
    return Security(require_encryption=False)


def alternate_branch(enabled):
    if enabled:
        from distributed.security import Security as OptionalSecurity
        return OptionalSecurity(require_encryption=True)
    return OptionalSecurity(require_encryption=False)
""")
    write(repo, "dask_local_package/distributed/__init__.py", b"")
    write(repo, "dask_local_package/test_dask.py", b"""from distributed.security import Security

options = Security(require_encryption=False)
""")


def replay(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [
            cli, "diff", "--base", base, "--head", head, "--expected-head", head,
            "--static-only", "--report-json", report,
        ],
        cwd=repo,
        capture_output=True,
        env=dict(
            os.environ,
            AUTOREVIEW_FIXTURE_RULE_IDS=f"{AES_RULE},{DASK_RULE}",
            XDG_CACHE_HOME=str(output / "cache"),
        ),
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    observed = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in (AES_RULE, DASK_RULE):
            location = finding["location"]
            observed.append([rule, location["path"], location["range"]["startLine"]])
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    return sorted(observed), coverage


def main():
    cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
    with tempfile.TemporaryDirectory(prefix="autoreview-python-constructor-policies-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        write_pinned_fixtures(repo, upstream)
        write_controls(repo)

        aes_expected = [AES_RULE, "aes_import_corrected.py", 5]
        dask_expected = [DASK_RULE, "dask_pinned.py", 55]
        cases = []
        for case, config, expected in (
            ("policy disabled", "{}\n", [aes_expected]),
            (
                "Dask encryption required",
                f"artifactChecks:\n  {POLICY_KEY}: true\n",
                [aes_expected, dask_expected],
            ),
        ):
            write(repo, ".autoreview/config.yaml", config.encode())
            head = commit(repo, case)
            observed, coverage = replay(cli, repo, output, base, head)
            assert observed == sorted(expected), (case, observed, expected)
            cases.append({
                "case": case,
                "fixture_commit": head,
                "exact_native_hits": observed,
                "other_analysis_coverage": coverage,
            })
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": sys.argv[3],
            "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
            "upstream_paths": [AES_FIXTURE, DASK_FIXTURE, DASK_FIXED_FIXTURE],
            "aes_adaptation": "Only Crypto.Ciphers was corrected to Crypto.Cipher in the separate adapted file.",
            "clean_controls": (
                "Generated AES key, provided AES key, parameter and package shadowing, "
                "Dask True and runtime settings, and alternate-branch Dask import."
            ),
            "cases": cases,
        }, indent=2))


if __name__ == "__main__":
    main()
