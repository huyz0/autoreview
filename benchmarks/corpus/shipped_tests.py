#!/usr/bin/env python3
"""Collect bug fixes that shipped a test, and prove that the test shows the bug.

A case is a small fix commit F with parent P. `good` is P with F's source
files, `bad` is P, both without the comment lines that F changes, as these
often explain the bug. Reviewing the change from good to bad (a bug comes in) and
the one from bad to good (the bug goes) shows whether a review can tell them
apart. F's test shows the bug without a label by hand: it fails on bad and
passes on good. The tests in both trees are P's, so the reviewer never sees it.

  mine      writes the candidates of --repos to --out, one JSON line each
  validate  installs the dependencies of each candidate, runs its tests three
            times on both trees and writes the result to --out
  funnel    prints how many commits each step left, by reason

Every commit that is looked at gets a line, with a `reason` if it was left
out, so the funnel is complete. Both steps go on where they stopped.

What this can't tell is whether the commit is a bug fix and nothing else. So a
person reads each valid case before it is used.

The tests are code of strangers. They run under bubblewrap, without network
and without this shell's environment, and see little but the toolchains.
Installing has a network. Each repository has its own caches.
"""

import argparse
from collections import Counter
import functools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ElementTree

import yaml

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "mining"))
from assisted import append_record, git  # noqa: E402
from fixes import SOURCE, TEST, VENDORED  # noqa: E402

# Only the subject counts: bodies close issues, and name fixes of the past.
FIX = re.compile(r"\b(fix(e[sd])?|bugfix|hotfix|bug)\b", re.I)
OTHER_WORK = re.compile(
    r"^(revert|merge|bump|release|docs?|chore|ci|build|tests?|style|refactor|feat)\b"
    r"|\b(typos?|lint(er|ing)?|flaky|changelog|docs?|documentation|comments?|ci|tests?|build|typing|warnings?)\b", re.I)
# One installation has to serve both trees.
MANIFEST = re.compile(
    r"(^|/)(go\.(mod|sum|work)|pyproject\.toml|setup\.(py|cfg)|requirements[^/]*\.txt|uv\.lock|poetry\.lock|pdm\.lock"
    r"|tox\.ini|conftest\.py)$")
RUST_MANIFEST = re.compile(r"(^|/)(Cargo\.(toml|lock)|build\.rs|rust-toolchain(\.toml)?|\.cargo/config(\.toml)?)$")
JS_MANIFEST = re.compile(
    r"(^|/)(package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|bun\.lockb?|pnpm-(lock|workspace)\.yaml|\.npmrc|\.pnpmfile\.c?js"
    r"|\.yarnrc(\.yml)?|\.yarn/.*|\.nvmrc|[tj]sconfig[^/]*\.json|\.babelrc[^/]*|\.swcrc|(vite|vitest|jest|babel)\.(config|workspace|preset|setup)\.[^/]*)$")
# A comment that names the issue or the bug tells the reviewer the answer.
TELLTALE = re.compile(r"(#|//|/\*).*(\b(bug|fix(e[sd])?|issue|regression)\b|#\d+)", re.I)
JS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
# As the lists of repositories call it.
JS = "TypeScript/JavaScript"
# A suffix, or several.
LANGUAGES = {"Go": ".go", "Python": ".py", "Rust": ".rs", JS: JS_SUFFIXES}
MANIFESTS = {"Go": MANIFEST, "Python": MANIFEST, "Rust": RUST_MANIFEST, JS: JS_MANIFEST}
# In JavaScript, a line of a `/* … */` starts with a star.
JS_TELLTALE = re.compile(r"[-+]\s*\*.*(\b(bug|fix(e[sd])?|issue|regression)\b|#\d+)", re.I)
# Snapshots, tests of types, and demos: they show what the test shows, but none of them is run.
JS_BESIDE = re.compile(r"\.snap$|\.(test|spec)-d\.[cm]?tsx?$|\.stories\.[^/]*$|(^|/)(demos?|playgrounds?|stories)/")
# A whole line, and none that means something to the compiler.
COMMENTS = {
    ".go": re.compile(r"\s*//(?!go:|\s*\+build|line |export )"),
    ".py": re.compile(r"\s*#(?!!|.*coding[:=])"),
    ".rs": re.compile(r"\s*//"),
    **dict.fromkeys(JS_SUFFIXES, re.compile(r"\s*//(?!/\s*<|\s*(@|#|eslint|biome|prettier|oxlint|tslint|istanbul|c8|v8))")),
}
# In Rust, tests can be in the file with the code. `test` can also be one of several conditions.
CFG_TEST = r"#\[cfg\([^\]]*(?<!not\()\btest\b[^\]]*\)\]"
TEST_ATTRIBUTE = re.compile(r"\s*#\[\s*(\w+::)*(test|rstest|case|test_case|quickcheck|proptest|tokio_test|wasm_bindgen_test)\b")
RUNS = 3


def run(command, cwd, env=None, given=None, timeout=None):
    """The output of a program that has to succeed, as bytes like `given`."""
    done = subprocess.run(command, cwd=cwd, env=env, input=given, check=True, capture_output=True, timeout=timeout)
    return done.stdout


# Of git, or files and output of a project that are not as expected. They end
# one case. Others, such as a full disk, end the run.
FAILURES = (subprocess.SubprocessError, ValueError, TypeError, AttributeError, LookupError, RecursionError,
            ElementTree.ParseError)


def message(error):
    text = getattr(error, "stderr", None) or str(error)
    return text.decode(errors="replace") if isinstance(text, bytes) else text


def left_out(record, reason, detail=""):
    return {**record, "reason": reason, **({"detail": detail[-1500:]} if detail else {})}


def changed_files(repo, parent, commit):
    """[(status, path, changed lines)], a rename as a deletion and an addition."""
    status = git(repo, "diff", "--no-renames", "--name-status", parent, commit).splitlines()
    lines = {}
    for row in git(repo, "diff", "--no-renames", "--numstat", parent, commit).splitlines():
        added, deleted, path = row.split("\t", 2)
        lines[path] = 0 if added == "-" else int(added) + int(deleted)
    return [(kind, path, lines.get(path, 0)) for kind, path in (row.split("\t", 1) for row in status)]


def candidate(repo, record, parent, args):
    """`record` with its files, or with the reason why it can't be a case."""
    commit, subject = record["commit"], record["subject"]
    if not FIX.search(subject) or OTHER_WORK.search(subject):
        return left_out(record, "the subject is not about a bug fix")
    files = changed_files(repo, parent, commit)
    suffix = LANGUAGES[record["language"]]
    if any(MANIFESTS[record["language"]].search(path) for _, path, _ in files):
        return left_out(record, "changes a manifest")
    is_test = {path: is_rust_test(repo, parent if kind == "D" else commit, path) if suffix == path[-3:] == ".rs"
               else bool(TEST.search(path) or suffix == JS_SUFFIXES and JS_BESIDE.search(path))
               for kind, path, _ in files}
    tests = [(kind, path) for kind, path, _ in files if is_test[path]]
    source = [(kind, path, lines) for kind, path, lines in files
              if SOURCE.search(path) and not is_test[path] and not VENDORED.search(path)]
    if not any(kind != "D" and is_test_file(path, suffix) for kind, path in tests):
        return left_out(record, "ships no test")
    if not source or any(not path.endswith(suffix) for _, path, _ in source):
        return left_out(record, "changes no source file, or one of another language")
    if any(kind != "M" for kind, _, _ in source):
        return left_out(record, "adds or deletes a source file")
    if len(source) > args.max_files or sum(lines for _, _, lines in source) > args.max_lines:
        return left_out(record, "is too large")
    paths = [path for _, path, _ in source]
    # The reviewer would see it.
    has_inline_test = {".rs": changes_inline_test, JS_SUFFIXES: has_vitest_inside}.get(suffix, lambda *_: False)
    if any(has_inline_test(repo, parent, commit, path) for path in paths):
        return left_out(record, "changes a test in a source file")
    diff = git(repo, "diff", "--unified=0", parent, commit, "--", *paths)
    if any(TELLTALE.search(line) or suffix == JS_SUFFIXES and JS_TELLTALE.match(line) for line in diff.split("\n") if re.match(r"[-+](?![-+])", line)):
        return left_out(record, "a changed comment tells about the bug")
    return {**record, "source": paths, "tests": tests}


def files_of(repo, case):
    """The record of a case of shipped-tests.yaml, as `validate` wrote it."""
    parent = git(repo, "rev-parse", f"{case['commit']}^1")
    subject = git(repo, "log", "-1", "--format=%s", case["commit"])
    # The case has passed the limits, which may have been others.
    record = candidate(repo, {**case, "subject": subject}, parent, argparse.Namespace(max_files=sys.maxsize, max_lines=sys.maxsize))
    if "reason" in record:
        raise ValueError(f"not a case any more: {record['reason']}")
    return {**record, "parent": parent, "shows": [case["shows"]]}


def is_rust_test(repo, commit, path):
    """Whether a Rust file is only built for tests. Below `src`, `test` can also be
    the name of a command, so there the module has to be declared as a test."""
    parts = Path(path).parts
    root = max((number for number, part in enumerate(parts) if part == "src"), default=None)
    if root is None or TEST.search("/".join(parts[:root]) + "/"):
        # A benchmark can have the input that shows the bug.
        return bool(TEST.search(path) or re.search(r"(^|/)benches/", path))
    if re.search(r"^#!\[cfg\(test\)\]", show(repo, commit, path), re.M):
        return True
    top = Path(*parts[:root + 1])
    module = Path(path).with_suffix("")
    if module.name == "mod":
        module = module.parent
    while module != top:
        # `a/b` is declared in `a.rs`, in `a/mod.rs` or in the root of the crate.
        above = [top / "lib.rs", top / "main.rs"] if module.parent == top else [module.parent.with_suffix(".rs"), module.parent / "mod.rs"]
        declaration = re.compile(rf"^\s*(?!#\[cfg\(any\(){CFG_TEST}\s*(#\[[^\]]*\]\s*)*(pub(\([^)]*\))?\s+)?mod\s+{re.escape(module.name)}\s*;", re.M)
        for file in map(str, above):
            if git(repo, "ls-tree", commit, "--", file) and declaration.search(show(repo, commit, file)):
                return True
        module = module.parent
    return False


def changed_lines(repo, parent, commit, side, path):
    """The numbers of the lines of `path` in `side`, one of the two commits, that differ."""
    changed = set()
    hunks = git(repo, "diff", "--no-ext-diff", "--unified=0", parent, commit, "--", path)
    for hunk in re.findall(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", hunks, re.M):
        first, count = hunk[2:] if side == commit else hunk[:2]
        changed.update(range(int(first), int(first) + int(count or 1)))
    return changed


def changes_inline_test(repo, parent, commit, path):
    """Whether a changed line of a Rust file is in an item for tests only, or in a test."""
    for side in (parent, commit):
        changed = changed_lines(repo, parent, commit, side, path)
        indent = end = string = None
        for number, line in enumerate(split_lines(show(repo, side, path)), 1):
            if end is None and (re.match(rf"\s*{CFG_TEST}", line) or TEST_ATTRIBUTE.match(line)):
                indent = re.match(r"\s*", line)[0]
                # As rustfmt writes it: to a line with the same indent that ends the item.
                end = re.compile(rf"{indent}(\}}|[^\s#/].*(;|,|\}})\s*$)")
            elif end and re.match(rf"{indent}[^\s#/].*\{{\s*$", line):
                # A module of tests is the last item of its file, as a rule.
                end = re.compile("(?!)" if re.match(r"(pub\S* )?mod ", line) else rf"{indent}\}}")
            if end and number in changed:
                return True
            opened = re.search(r"\br(#+)\"(?!.*\"\1)", line)
            if string:
                string = None if string in line else string
            elif opened:
                string = f'"{opened[1]}'
            elif end and end.match(line):
                end = None
    return False


def has_vitest_inside(repo, parent, commit, path):
    """Whether Vitest finds tests in this source file."""
    return any("import.meta.vitest" in show(repo, side, path) for side in (parent, commit))


def is_test_file(path, suffix):
    name = Path(path).name
    if suffix == JS_SUFFIXES:
        return bool(re.search(r"(\.(test|spec)|(^|/)(__tests__|tests?)/([^/]+/)*[^/]+)\.[cm]?[jt]sx?$", path)) and not name.endswith(".d.ts")
    if suffix == ".rs":
        return name.endswith(suffix) and not re.search(r"(^|/)(docs?|examples?|fixtures?|testdata|bench(es|marks?))/", path)
    return name.endswith("_test.go") if suffix == ".go" else bool(re.match(r"(test_.*|.*_test)\.py$", name))


def test_files(record):
    """The files of the fix that have tests to run, and not only data for them."""
    return [path for kind, path in record["tests"] if kind != "D" and is_test_file(path, LANGUAGES[record["language"]])]


def clone(workdir, slug, depth, commit=None):
    """The clone, with `commit` and its parent also if they are older than its history."""
    repo = workdir / "clones" / slug.replace("/", "__")
    if not repo.exists():
        # An answer for a clone that broke off would be taken for the history.
        part = repo.with_suffix(".part")
        shutil.rmtree(part, ignore_errors=True)
        part.parent.mkdir(parents=True, exist_ok=True)
        run(["git", "clone", "--quiet", "--no-checkout", "--single-branch", f"--depth={depth}", f"https://github.com/{slug}.git",
             str(part.resolve())], "/", env={**os.environ, "GIT_LFS_SKIP_SMUDGE": "1"}, timeout=600)
        part.rename(repo)
    # The oldest commit of a shallow clone is listed without its parent.
    if commit and not re.search(rf"^{commit} ", git(repo, "rev-list", "--all", "--parents"), re.M):
        run(["git", "fetch", "--quiet", "--depth=2", "origin", f"{commit}:refs/corpus/{commit}"], repo, timeout=600)
    return repo


def commits(repo, since):
    """[(commit, date, parent, subject)] of the default branch, but for those whose parent isn't in the clone."""
    there = set(git(repo, "rev-list", "--all").splitlines())
    # A subject can be empty, and git() strips the output: hence the dot at the
    # end. It can also hold what splitlines() splits at.
    log = git(repo, "log", "--first-parent", f"--since={since}", "--format=%H%x09%cs%x09%P%x09%s.")
    rows = (row.split("\t", 3) for row in log.split("\n") if row)
    return [(commit, date, parents.split(" ")[0], subject[:-1]) for commit, date, parents, subject in rows if parents.split(" ")[0] in there]


def mine(args):
    done = {row["repo"] for row in read(args.out)}
    entries = [entry for path in args.repos for entry in yaml.safe_load(path.read_text(encoding="utf-8"))["repositories"]
               if entry["language"] in args.languages and entry["repo"] not in done]
    for entry in entries[: args.limit]:
        base = {"repo": entry["repo"], "language": entry["language"], "split": entry["split"]}
        try:
            repo = clone(args.workdir, entry["repo"], args.depth)
            history = commits(repo, args.since)
        except FAILURES as error:
            append_record(args.out, left_out(base, "can't be cloned or read", message(error)))
            continue
        rows, kept = [], 0
        for commit, date, parent, subject in history:
            record = {**base, "commit": commit, "date": date, "subject": subject}
            try:
                record = candidate(repo, record, parent, args)
            except FAILURES as error:
                record = left_out(record, "can't be read", message(error))
            if "reason" not in record:
                kept += 1
            rows.append(record)
            if kept == args.per_repo:
                break
        # All at once, so that a repository is either done or not.
        for record in rows or [left_out(base, "has no commits")]:
            append_record(args.out, record)
        print(f"{entry['repo']}: {kept} of {len(rows)} commits", flush=True)
        if not kept:
            shutil.rmtree(repo)


def tree(repo, start, overlay, paths):
    """The tree `start` with `paths` as they are in the commit `overlay`."""
    entries = run(["git", "ls-tree", "-r", overlay, "--", *paths], repo).decode()
    found = {line.split("\t", 1)[1] for line in entries.splitlines()}
    return with_entries(repo, start, entries, [path for path in paths if path not in found])


def show(repo, commit, path):
    return run(["git", "show", f"{commit}:{path}"], repo).decode("utf-8")


def split_lines(text):
    """The lines as git counts them. splitlines() also splits at a form feed."""
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def without_changed_comments(repo, parent, commit, side, path):
    """The text of `path` in `side`, one of the two commits."""
    changed, comment = changed_lines(repo, parent, commit, side, path), COMMENTS[Path(path).suffix]
    lines = split_lines(show(repo, side, path))
    blocks = changed_blocks(lines, changed) if path.endswith(JS_SUFFIXES) else set()
    return "".join(line for number, line in enumerate(lines, 1)
                   if number not in blocks and (number not in changed or not comment.match(line)))


def changed_blocks(lines, changed):
    """The numbers of the lines of each `/* … */` that has lines of its own, all of them changed."""
    found, start = set(), None
    for number, line in enumerate(lines, 1):
        if start is None and re.match(r"\s*/\*", line):
            start = number
        if start is not None and "*/" in line:
            block = range(start, number + 1)
            means = re.search(r"@(ts-|jsx|vitest-|jest-|license|preserve)|eslint|[#@]__", "".join(lines[start - 1:number]))
            if line.rstrip().endswith("*/") and line.count("*/") == 1 and changed.issuperset(block) and not means:
                found.update(block)
            start = None
    return found


def sides(repo, record, start):
    """The trees `good` and `bad` with the other files of the tree `start`."""
    parent, commit = git(repo, "rev-parse", f"{record['commit']}^1"), record["commit"]
    found = []
    for side in (commit, parent):
        entries = ""
        for path in record["source"]:
            text = without_changed_comments(repo, parent, commit, side, path)
            blob = run(["git", "hash-object", "-w", "--stdin"], repo, given=text.encode("utf-8")).decode().strip()
            mode = git(repo, "ls-tree", side, "--", path).split()[0]
            entries += f"{mode} blob {blob}\t{path}\n"
        found.append(with_entries(repo, start, entries))
    return found


def with_entries(repo, start, entries, gone=()):
    """The tree `start` with these entries of `git ls-tree` and without `gone`."""
    with tempfile.TemporaryDirectory() as scratch:
        env = {**os.environ, "GIT_INDEX_FILE": f"{scratch}/index"}
        run(["git", "read-tree", start], repo, env)
        run(["git", "update-index", "--index-info"], repo, env, given=entries.encode("utf-8"))
        if gone:
            run(["git", "update-index", "--force-remove", "--", *gone], repo, env)
        return run(["git", "write-tree"], repo, env).decode().strip()


def checkout(repo, wanted, directory):
    """Makes the tracked files of `directory` those of the tree `wanted`."""
    directory.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_INDEX_FILE": str(directory.parent / "index"), "GIT_LFS_SKIP_SMUDGE": "1"}
    run(["git", "--git-dir", str(repo.resolve() / ".git"), "--work-tree", str(directory), "read-tree", "-u", "--reset", wanted],
        directory, env)


class Sandbox:
    """Runs commands of a project, with only `directory` and `caches` to write."""

    def __init__(self, directory, caches):
        self.directory, self.caches = directory.resolve(), caches.resolve()
        self.caches.mkdir(parents=True, exist_ok=True)

    def run(self, command, network=False, timeout=180):
        """(exit code or None after a timeout, output)."""
        arguments = [*self.bwrap(network), "sh", "-c", command]
        return run_for(arguments, timeout)

    def bwrap(self, network):
        """The program and arguments that a command follows."""
        home = Path.home()
        # Of the system only this, and no directory that may have files of the user.
        system = [Path("/etc") / name for name in ("alternatives", "ca-certificates", "group", "hosts", "ld.so.cache", "localtime",
                                                   "mime.types", "nsswitch.conf", "passwd", "resolv.conf", "services", "ssl")]
        toolchains = [Path(sys.base_prefix)] + ([Path(go_root())] if shutil.which("go") else []) + rust_toolchain()
        if any(home.is_relative_to(path) for path in toolchains):
            raise SystemExit(f"a toolchain has all of the home directory: {toolchains}")
        shown = [(path, path) for path in toolchains if not path.is_relative_to("/usr")]
        shown += [(path, path) for path in system if path.exists()]
        uv = shutil.which("uv")
        if uv:
            shown.append((Path(uv).resolve(), Path("/tools/uv")))
        node, node_links = node_tools()
        shown += node
        path = ":".join(["/tools", *(f"{path}/bin" for path in toolchains), f"{self.caches}/bin", "/usr/local/bin", "/usr/bin", "/bin"])
        env = {"PATH": path, "HOME": str(home), "LANG": "C.UTF-8", "CI": "true", "GOFLAGS": "-buildvcs=false",
               "GOTOOLCHAIN": "local", "GOPATH": f"{self.caches}/go", "GOCACHE": f"{self.caches}/go-build",
               "UV_CACHE_DIR": f"{self.caches}/uv", "UV_LINK_MODE": "copy", "PYTHONDONTWRITEBYTECODE": "1",
               "UV_PYTHON_DOWNLOADS": "never", "CARGO_HOME": f"{self.caches}/cargo", "CARGO_TARGET_DIR": f"{self.directory}/target",
               "COREPACK_HOME": f"{self.caches}/corepack", "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0", "npm_config_cache": f"{self.caches}/npm",
               "npm_config_store_dir": f"{self.caches}/pnpm", "YARN_CACHE_FOLDER": f"{self.caches}/yarn", "YARN_ENABLE_GLOBAL_CACHE": "false",
               "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_TERM_COLOR": "never", "CARGO_TERM_QUIET": "false",
               # There is no .git to read it from.
               "SETUPTOOLS_SCM_PRETEND_VERSION": "99.0.0", "PDM_BUILD_SCM_VERSION": "99.0.0"}
        certificates = [name for name in ("SSL_CERT_FILE", "HTTPS_PROXY", "NO_PROXY", "UV_NATIVE_TLS", "CARGO_HTTP_CAINFO", "NODE_EXTRA_CA_CERTS")
                        if name in os.environ]
        if network:
            env.update({name: os.environ[name] for name in certificates})
            files = {env.get(name) for name in ("SSL_CERT_FILE", "CARGO_HTTP_CAINFO", "NODE_EXTRA_CA_CERTS")}
            shown += [(Path(path), Path(path)) for path in files if path and Path(path).is_file()]
        # Without --cap-drop, root could make what is read-only writable again.
        arguments = ["bwrap", "--die-with-parent", "--unshare-pid", "--unshare-ipc", "--new-session", "--cap-drop", "ALL",
                     "--ro-bind", "/usr", "/usr", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
                     "--dir", "/run", "--dir", "/var/tmp", "--dir", str(home)]
        for name in ("bin", "sbin", "lib", "lib64"):
            link = Path("/") / name
            if link.is_symlink():
                arguments += ["--symlink", os.readlink(link), str(link)]
            elif link.exists():
                arguments += ["--ro-bind", str(link), str(link)]
        # The kernel's settings, which root can change without any capability.
        shown += [(path, path) for path in map(Path, ("/proc/sys", "/proc/sysrq-trigger", "/proc/irq", "/proc/bus", "/proc/fs"))
                  if path.exists()]
        for source, target in shown:
            arguments += ["--ro-bind", str(source), str(target)]
        for target, link in node_links:
            arguments += ["--symlink", target, link]
        for path in (self.caches, self.directory):
            arguments += ["--bind", str(path), str(path)]
        # Git outside of the sandbox starts programs that this names.
        if (self.directory / ".git").exists():
            arguments += ["--ro-bind", str(self.directory / ".git"), str(self.directory / ".git")]
        arguments += ["--chdir", str(self.directory), "--clearenv"]
        for name, value in env.items():
            arguments += ["--setenv", name, value]
        if not network:
            arguments.append("--unshare-net")
        return arguments


def go_root():
    return run(["go", "env", "GOROOT"], "/").decode().strip()


def rust_toolchain():
    """Its directory in a list, or none if there is no Rust or it is the system's. Not
    rustup, which a project can ask for another toolchain and which may have none."""
    code, output = run_for(["rustc", "--print", "sysroot"], 60) if shutil.which("rustc") else (1, "")
    return [Path(output.strip())] if code == 0 and output.strip() != "/usr" else []


def node_program():
    """The file of Node, or None."""
    if not shutil.which("node"):
        return None
    # Without the options that can make Node print more than this.
    env = dict(os.environ)
    env.pop("NODE_OPTIONS", None)
    done = subprocess.run(["node", "-p", "process.execPath"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=env)
    node = Path(done.stdout.strip())
    return node if done.returncode == 0 and node.is_file() else None


@functools.cache
def node_tools():
    """Node, npm and Corepack, as (source, target) to show and (target, link) to make. Not the
    directory that they are in, which can be one like `~/.local` with files of the user."""
    node = node_program()
    # The sandbox shows all of /usr.
    if not node or node.is_relative_to("/usr/bin"):
        return [], []
    packages = node.parent.parent / "lib/node_modules"
    programs = {"npm": "npm/bin/npm-cli.js", "npx": "npm/bin/npx-cli.js", "corepack": "corepack/dist/corepack.js"}
    shown = [(packages / name, Path("/tools/node_modules") / name) for name in ("npm", "corepack") if (packages / name).is_dir()]
    links = [(f"node_modules/{file}", f"/tools/{name}") for name, file in programs.items() if (packages / file).is_file()]
    return [(node, Path("/tools/node")), *shown], links


def run_for(command, timeout):
    try:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as expired:
        return None, (expired.stdout or b"").decode(errors="replace")
    return done.returncode, done.stdout


def module_of(directory, path, manifest="go.mod"):
    """The directory of the nearest `manifest` above `path`, relative to `directory`."""
    return next((parent for parent in Path(path).parents if (directory / parent / manifest).is_file()), None)


def install_go(sandbox, tests):
    modules = {module_of(sandbox.directory, path) for path in tests}
    if None in modules:
        return "a test is outside of all modules"
    for module in sorted(modules):
        code, output = sandbox.run(f"cd './{module}' && go mod download", network=True, timeout=600)
        if code != 0:
            return output or "timed out"
    return None


def run_go(sandbox, tests):
    """({test: passed}, output, whether it ended in time). Only tests that ran,
    so none of a package that doesn't build."""
    results, text, ended = {}, "", True
    for module, package in sorted({(module_of(sandbox.directory, path), Path(path).parent) for path in tests}):
        relative = package.relative_to(module)
        code, output = sandbox.run(f"cd './{module}' && go test -count=1 -json './{relative}'")
        ended = ended and code is not None
        for line in output.split("\n"):
            try:
                event = json.loads(line)
            except ValueError:
                event = None
            if not isinstance(event, dict):
                text += line + "\n"
                continue
            text += event.get("Output", "")
            if event.get("Test") and event["Action"] in ("pass", "fail"):
                results[f"{package}::{event['Test']}"] = event["Action"] == "pass"
    return results, text, ended


def install_python(sandbox, _tests):
    """The project, with what its usual lists name for tests."""
    names = {"test", "tests", "testing", "dev", "develop", "development"}
    try:
        import tomllib
        manifest = tomllib.loads((sandbox.directory / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = {}
    extras = sorted(names & set(manifest.get("project", {}).get("optional-dependencies", {})))
    groups = sorted(names & set(manifest.get("dependency-groups", {})))
    lists = sorted(path.relative_to(sandbox.directory) for pattern in ("*requirements*.txt", "requirements/*.txt")
                   for path in sandbox.directory.glob(pattern) if re.search(r"test|dev", path.name))
    # The Python that the sandbox shows. The project can ask for one that isn't there.
    code, output = sandbox.run(f"uv venv --quiet --seed --python '{sys.base_prefix}/bin/python3' .venv", network=True, timeout=600)
    if code != 0:
        return output or "timed out"
    pip = "uv pip install --quiet --python .venv/bin/python"
    code, output = sandbox.run(f"{pip} pytest -e '.{'[' + ','.join(extras) + ']' if extras else ''}'", network=True, timeout=600)
    if code != 0:
        return output or "timed out"
    # A list can hold what doesn't install here, such as tools for docs.
    for more in [f"--group {group}" for group in groups] + [f"-r '{path}'" for path in lists]:
        sandbox.run(f"{pip} {more}", network=True, timeout=600)
    return None


def run_python(sandbox, tests):
    """As `run_go`. A test that can't be loaded isn't in there."""
    report = sandbox.directory / "autoreview-junit.xml"
    report.unlink(missing_ok=True)
    files = " ".join(f"'{path}'" for path in tests)
    code, output = sandbox.run(f".venv/bin/python -m pytest -q -p no:cacheprovider --junitxml={report.name} {files}")
    results = {}
    if report.is_file():
        for case in ElementTree.parse(report).iter("testcase"):
            if case.find("error") is None and case.find("skipped") is None:
                name = f"{case.get('classname')}::{case.get('name')}"
                results[name] = case.find("failure") is None
        report.unlink()
    return results, output, code is not None


def install_rust(sandbox, tests):
    """Without a Cargo.lock in the project, this writes one, as for its user."""
    packages = {module_of(sandbox.directory, path, "Cargo.toml") for path in tests}
    if None in packages:
        return "a test is outside of all packages"
    for package in sorted(packages):
        code, output = sandbox.run(f"cd './{package}' && cargo fetch", network=True, timeout=600)
        if code != 0:
            return output or "timed out"
    return None


def run_rust(sandbox, tests, only=""):
    """As `run_go`, with all tests of the packages, or those with `only` in their name."""
    results, text, ended = {}, "", True
    for package in sorted({module_of(sandbox.directory, path, "Cargo.toml") for path in tests}):
        # A build from nothing can take longer than any test should.
        code, output = sandbox.run(f"cd './{package}' && cargo test --offline --tests --no-run", timeout=900)
        if code == 0:
            code, output = sandbox.run(f"cd './{package}' && cargo test --offline --tests --no-fail-fast {only}")
            results.update({f"{package / target}::{name}": passed for (target, name), passed in libtest_results(output).items()})
        ended = ended and code is not None
        text += output
    return results, text, ended


def libtest_results(output):
    """{(root file of the target, test): passed} from what `cargo test` prints."""
    results, target, listing = {}, None, False
    for line in output.split("\n"):
        started = re.match(r"\s+Running (?:unittests )?(\S+\.rs) \(", line)
        if line == "failures:" or line.startswith("test result: "):
            # In between is what the failed tests printed, which can look the same.
            target, listing = None, line == "failures:"
        elif started and not listing:
            target = started[1]
        elif target:
            ran = re.fullmatch(r"test (\S+)(?: - should panic)? \.\.\. (ok|FAILED)", line)
            if ran:
                results[target, ran[1]] = ran[2] == "ok"
    return results


def install_js(sandbox, _tests):
    """With the project's own package manager, in the version that it asks for."""
    commands = {"pnpm-lock.yaml": "pnpm install --frozen-lockfile", "yarn.lock": "yarn install",
                "package-lock.json": "npm ci --no-audit --no-fund", "npm-shrinkwrap.json": "npm ci --no-audit --no-fund"}
    command = next((command for lock, command in commands.items() if (sandbox.directory / lock).is_file()), "npm install --no-audit --no-fund")
    # Install scripts of a project can start any of the package managers. Node 25 and later come without Corepack.
    shims = f"rm -rf '{sandbox.caches}/bin' && mkdir '{sandbox.caches}/bin' && if command -v corepack; then corepack enable --install-directory '{sandbox.caches}/bin'; fi"
    code, output = sandbox.run(f"{shims} && {command}", network=True, timeout=900)
    return None if code == 0 else output or "timed out"


def run_js(sandbox, tests, only=""):
    """As `run_go`, with Vitest or Jest. In the directory of the package, and if no test
    passes there, in that of the repository, which can have the settings."""
    results, text, ended = {}, "", True
    report = sandbox.directory / "autoreview-tests.json"
    for path in tests:
        package = module_of(sandbox.directory, path, "package.json") or Path()
        for start in dict.fromkeys([package, Path()]):
            program = js_runner(sandbox.directory, start)
            if not program:
                text += f"no Vitest and no Jest for {path}\n"
                continue
            report.unlink(missing_ok=True)
            options = f"--outputFile='{report}'" + (f" -t '{only}'" if only else "")
            command = f"'{program}' run --reporter=json" if program.name == "vitest" else f"'{program}' --json"
            code, output = sandbox.run(f"cd './{start}' && {command} {options} './{Path(path).relative_to(start)}'")
            ended = ended and code is not None
            found, problems = js_results(sandbox.directory, report) if report.is_file() else ({}, "")
            text += output + problems
            report.unlink(missing_ok=True)
            results.update({name: passed for name, passed in found.items() if name.startswith(f"{path}::")})
            if any(found.values()):
                break
    return results, text, ended


def js_runner(directory, start):
    """The program of Vitest or Jest for tests in `start`, chosen much as autoreview does."""
    try:
        manifest = (directory / start / "package.json").read_text(encoding="utf-8")
    except OSError:
        manifest = ""
    names = ["jest", "vitest"] if '"jest"' in manifest and '"vitest"' not in manifest else ["vitest", "jest"]
    programs = [directory / parent / "node_modules/.bin" / name for name in names for parent in (start, *start.parents)]
    return next((program for program in programs if program.exists()), None)


def js_results(directory, report):
    """{file::full title: passed} from the JSON that Vitest and Jest write alike,
    and why files or tests failed."""
    results, problems = {}, ""
    for file in json.loads(report.read_text(encoding="utf-8"))["testResults"]:
        path = Path(file["name"]).relative_to(directory)
        problems += (file.get("message") or "")[:1500] + "\n"
        for test in file["assertionResults"]:
            if test["status"] in ("passed", "failed"):
                name = " ".join([*test["ancestorTitles"], test["title"]])
                # The same title twice: it only passes if both do.
                results[f"{path}::{name}"] = test["status"] == "passed" and results.get(f"{path}::{name}", True)
                problems += "\n".join(test.get("failureMessages") or [])[:500] + "\n"
    return results, problems


INSTALL = {"Go": install_go, "Python": install_python, "Rust": install_rust, JS: install_js}
RUN = {"Go": run_go, "Python": run_python, "Rust": run_rust, JS: run_js}


def check(record, args):
    """`record` with the tests that show the bug, or with the reason why none does."""
    commit = record["commit"]
    repo = clone(args.workdir, record["repo"], args.depth, commit)
    parent = git(repo, "rev-parse", f"{commit}^1")
    language = record["language"]
    tests = [path for _, path in record["tests"]]
    runnable = test_files(record)
    if any(not re.fullmatch(r"[\w./+-]+", path) for path in tests + record["source"]):
        return left_out(record, "has an odd path")
    trees = {with_tests: sides(repo, record, tree(repo, parent, commit, tests) if with_tests else parent) for with_tests in (True, False)}
    with tempfile.TemporaryDirectory(dir=args.workdir) as scratch:
        directory = Path(scratch).resolve() / "project"
        checkout(repo, parent, directory)
        sandbox = Sandbox(directory, args.workdir / "caches" / record["repo"].replace("/", "__"))
        problem = INSTALL[language](sandbox, runnable)
        if problem:
            return left_out(record, "can't be installed", problem)

        in_time = []

        def results(side, with_tests):
            checkout(repo, trees[with_tests][side], directory)
            there = [path for path in runnable if (directory / path).is_file()]
            found, output, ended = RUN[language](sandbox, there) if there else ({}, "", True)
            in_time.append(ended)
            return found, output

        good, bad = 0, 1
        on_good, output = results(good, True)
        if not all(in_time):
            return left_out(record, "the tests take too long", output)
        if not any(on_good.values()):
            return left_out(record, "no shipped test passes with the fix", output)
        on_bad, output = results(bad, True)
        shows = {name for name, passed in on_good.items() if passed and on_bad.get(name) is False}
        if not all(in_time):
            return left_out(record, "the tests take too long", output)
        if not shows and not on_good.keys() <= on_bad.keys():
            return left_out(record, "the shipped tests don't build or don't end without the fix", output)
        if not shows:
            return left_out(record, "no shipped test fails without the fix", output)
        old_bad, old_good = results(bad, False)[0], results(good, False)[0]
        if not all(in_time):
            return left_out(record, "the tests take too long", output)
        # Also one that doesn't run any more.
        broken = sorted(name for name, passed in old_bad.items() if passed and not old_good.get(name))
        if broken:
            return left_out(record, "the fix breaks an old test", "\n".join(broken))
        for _ in range(RUNS - 1):
            again_good, again_bad = results(good, True)[0], results(bad, True)[0]
            shows = {name for name in shows if again_good.get(name) and again_bad.get(name) is False}
        if not all(in_time):
            return left_out(record, "the tests take too long", output)
        if not shows:
            return left_out(record, "the shipped tests don't do the same each time", output)
    return {**record, "parent": parent, "shows": sorted(shows), "failure": output[-3000:]}


def validate(args):
    done = {(row["repo"], row["commit"]) for row in read(args.out)}
    valid = Counter(row["repo"] for row in read(args.out) if "reason" not in row)
    for record in read(args.candidates):
        key = (record["repo"], record.get("commit"))
        if "reason" in record or key in done or valid[record["repo"]] >= args.per_repo:
            continue
        try:
            result = check(record, args)
        except FAILURES as error:
            result = left_out(record, "can't be checked", message(error))
        append_record(args.out, result)
        valid[record["repo"]] += "reason" not in result
        print(f"{key[0]} {key[1][:10]} {record['subject'][:60]}: {result.get('reason') or result['shows'][:2]}", flush=True)


def read(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def funnel(args):
    for path in (args.candidates, args.out):
        rows = read(path)
        for language in sorted({row["language"] for row in rows}):
            mine_ = [row for row in rows if row["language"] == language]
            left = [row for row in mine_ if "reason" not in row]
            print(f"{path.name}, {language}: {len(left)} of {len(mine_)} from {len({row['repo'] for row in left})} repositories")
            for reason, count in Counter(row["reason"] for row in mine_ if "reason" in row).most_common():
                print(f"  {count:5d}  {reason}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=("mine", "validate", "funnel"))
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--candidates", type=Path, help="what `mine` wrote (for validate and funnel)")
    parser.add_argument("--repos", type=Path, action="append", default=[], help="a list such as ../mining/repos-500.yaml")
    parser.add_argument("--languages", nargs="+", default=sorted(LANGUAGES), choices=sorted(LANGUAGES))
    parser.add_argument("--limit", type=int, help="how many more repositories to mine")
    parser.add_argument("--depth", type=int, default=400, help="commits of history to read per repository")
    parser.add_argument("--since", default="2023-01-01", help="older commits often don't install any more")
    parser.add_argument("--per-repo", type=int, default=3)
    parser.add_argument("--max-files", type=int, default=5)
    parser.add_argument("--max-lines", type=int, default=200)
    args = parser.parse_args()
    if args.step != "mine" and not args.candidates:
        parser.error(f"{args.step} needs --candidates")
    if args.step == "validate" and not shutil.which("bwrap"):
        parser.error("validate needs bubblewrap (bwrap)")
    args.workdir.mkdir(parents=True, exist_ok=True)
    {"mine": mine, "validate": validate, "funnel": funnel}[args.step](args)


if __name__ == "__main__":
    main()
