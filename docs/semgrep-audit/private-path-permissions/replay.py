"""Static-only exact replay of the private POSIX permissions policy."""

import argparse
import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile


RULE = "python-private-path-permissions"
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DEFINITION = "python/lang/security/audit/insecure-file-permissions"
PINNED = "pinned/insecure-file-permissions.py"
MANAGE = "scripts/manage.py"
BOUNDARY = "scripts/boundary.py"
SHADOWED = "shadowed/tool.py"

CONTROL = '''import os
from os import chmod as apply_mode
from pathlib import Path, PosixPath
from stat import S_IRUSR, S_IWUSR, S_IRGRP

DEST = "/srv/private//./summary.bin"
GROUP_READ = 0x1a4

def update_modes():
    apply_mode(
        path=DEST,
        mode=GROUP_READ,
    )  # import binding, normalized pathname and stable mode
    Path("/srv/private/access.txt").chmod(mode=0o606)
    os.chmod(PosixPath("/srv/private/acl.txt"), 0o660)
    location = Path("/srv/private/settings.toml")
    location.chmod(0o640)

def explicit_contracts():
    os.chmod("/srv/private/key.txt", 0o600)
    Path("/srv/private").chmod(0o700)
    os.chmod("/srv/public/status.txt", 0o644)
    os.chmod("/srv/shared/report.txt", 0o660)
    os.chmod("/srv/private-exports/report.txt", 0o644)

def unresolved(path, mode, fd, options):
    os.chmod(path, 0o644)
    os.chmod("/srv/private/dynamic-mode.txt", mode)
    os.chmod("/srv/private/mode-expression.txt", S_IRUSR | S_IWUSR | S_IRGRP)
    os.chmod("/srv/private/start/../report.txt", 0o644)
    os.chmod("/srv/private/forced-dir/", 0o644)
    os.chmod("//srv/private/double-root.txt", 0o644)
    os.chmod("private/relative.txt", 0o644)
    os.chmod(fd, 0o644)
    os.fchmod(fd, 0o644)
    os.lchmod("/srv/private/symlink.txt", 0o644)
    os.chmod("/srv/private/file.txt", 0o644, dir_fd=fd)
    Path("/srv/private/symlink.txt").chmod(0o644, follow_symlinks=False)
    os.open("/srv/private/new.txt", os.O_CREAT | os.O_WRONLY, 0o644)

def windows_only():
    if os.name == "nt":
        os.chmod("/srv/private/windows.txt", 0o644)
    if "posix" == os.name:
        pass
    else:
        os.chmod("/srv/private/non-posix.txt", 0o644)

def application_shadows(os, Path, apply_mode):
    os.chmod("/srv/private/shadowed-module.txt", 0o644)
    Path("/srv/private/shadowed-class.txt").chmod(0o644)
    apply_mode("/srv/private/shadowed-function.txt", 0o644)
'''
BEFORE = '''import os
from pathlib import Path

DESTINATION = "/srv/public/receipt.txt"
MODE = 0o600

def select_destination():
    os.chmod(DESTINATION, 0o644)

def choose_mode():
    Path("/srv/private/statement.txt").chmod(MODE)
'''
AFTER = BEFORE.replace("/srv/public/receipt.txt", "/srv/private/receipt.txt").replace("0o600", "0o640")
POLICY = {"artifactChecks": {"pythonPrivatePathPermissions": [
    {"paths": [MANAGE, BOUNDARY, SHADOWED], "destinations": ["/srv/private/**"]},
]}}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True, timeout=10,
    ).stdout


def write(repo, name, content):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = content.encode() if isinstance(content, str) else content
    if path.suffix == ".py":
        ast.parse(raw, filename=name)
    path.write_bytes(raw)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def observe(cli, repo, dest, base, head, changed=False):
    env = dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(dest.parent / "cache"))
    command = [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
               "--static-only", "--report-json", dest]
    if changed:
        command.append("--changed-lines")
    result = subprocess.run(command, cwd=repo, env=env, capture_output=True, timeout=40)
    assert dest.is_file(), result.stderr.decode()
    report = json.loads(dest.read_bytes())
    assert report["target"]["commits"] == {"head": head, "base": base}
    assert result.returncode == 0, (report.get("analysisCoverage"), result.stderr.decode())
    return [{
        "path": item["location"]["path"],
        "line": item["location"]["range"]["startLine"],
        "related": sorted((place["path"], place["range"]["startLine"])
                          for place in item.get("relatedLocations") or []),
    } for item in report["findings"] if item["source"].get("ruleId") == RULE]


def verify(rows, locations, related):
    assert sorted((row["path"], row["line"]) for row in rows) == sorted(locations), rows
    for row in rows:
        required = related.get(row["line"], set())
        assert required <= {line for path, line in row["related"] if path == row["path"]}, row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--detector-commit")
    parser.add_argument("--baseline", action="store_true", help="Verify policy-off with an older CLI")
    args = parser.parse_args()
    definition = git(args.upstream, "show", f"{PIN}:{DEFINITION}.yaml")
    pinned = git(args.upstream, "show", f"{PIN}:{DEFINITION}.py")
    assert b"id: insecure-file-permissions" in definition

    with tempfile.TemporaryDirectory(prefix="autoreview-private-permissions-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        write(repo, "README.md", "Static diagnostics fixtures\n")
        base = commit(repo, "Empty fixture baseline")
        write(repo, MANAGE, CONTROL)
        write(repo, PINNED, pinned)
        write(repo, "tests/unselected.py", "import os\nos.chmod('/srv/private/test.txt', 0o644)\n")
        write(repo, SHADOWED, "from pathlib import Path\nPath('/srv/private/app.txt').chmod(0o644)\n")
        write(repo, "shadowed/pathlib.py", "class Path:\n    def __init__(self, value): pass\n    def chmod(self, mode): pass\n")
        off = commit(repo, "Stage pinned and policy controls")
        runs = {"policy_off": observe(args.cli, repo, stage / "off.json", base, off)}
        verify(runs["policy_off"], [], {})
        if not args.baseline:
            write(repo, ".autoreview/config.yaml", json.dumps(POLICY) + "\n")
            on = commit(repo, "Opt in private mode policy for selected paths")
            runs["policy_on"] = observe(args.cli, repo, stage / "on.json", base, on)
            verify(runs["policy_on"], [(MANAGE, line) for line in (10, 14, 15, 17)],
                   {10: {2, 6, 7, 11, 12}, 14: {3}, 15: {1, 3}, 17: {3, 16}})
            runs["config_only"] = observe(args.cli, repo, stage / "config.json", off, on)
            verify(runs["config_only"], [], {})

            write(repo, BOUNDARY, BEFORE)
            before = commit(repo, "Existing operations with public path or owner-only mode")
            write(repo, BOUNDARY, AFTER)
            after = commit(repo, "Change the path and mode origins")
            runs["changed_lines"] = observe(args.cli, repo, stage / "changed.json", before, after, True)
            verify(runs["changed_lines"], [(BOUNDARY, 8), (BOUNDARY, 11)], {8: {4}, 11: {5}})
        print(json.dumps({"detector_commit": args.detector_commit,
                          "cli_sha256": sha256(args.cli.read_bytes()).hexdigest(),
                          "rule": RULE, "pin": PIN,
                          "definition_sha256": sha256(definition).hexdigest(),
                          "source_sha256": sha256(pinned).hexdigest(),
                          "runs": runs}, indent=2))


if __name__ == "__main__":
    main()
