#!/usr/bin/env python3
"""Find historical fixes for specific rules, independently of what the rules report.

For each rule in ``targets.yaml`` the search looks for commits whose added
lines contain the rule's *fix token* (for example ``defer resp.Body.Close()``
for an unclosed response body) and whose removed lines do not. Each hit is a
candidate fix pair. ``probe.py`` then runs the rule on both snapshots of the
changed file, and a person labels the expected lines.

Because candidates are chosen from the fix and not from the rule's output, a
labelled hit that the rule misses is a false negative. That is what makes the
recall numbers in the corpus meaningful.
"""

import argparse
import fnmatch
import json
from pathlib import Path
import re
import subprocess

import yaml

from mine import FIX_MESSAGE, NOT_FIX

MAX_FILE_CHANGE = 40


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, check=True, text=True, errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=1200).stdout


def clone(workdir, slug):
    repo = workdir / slug.replace("/", "__")
    if not repo.exists():
        subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--shallow-since=2020-01-01",
                        f"https://github.com/{slug}.git", str(repo)], check=True, timeout=3600)
    return repo


def hunks(repo, commit, path):
    added, removed = [], []
    patch = git(repo, "show", "--format=", "--unified=0", commit, "--", path)
    new_line = 0
    for line in patch.splitlines():
        if line.startswith("@@"):
            new_line = int(re.search(r"\+(\d+)", line)[1])
        elif line.startswith("+") and not line.startswith("+++"):
            added.append((new_line, line[1:]))
            new_line += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])
    return added, removed


def search(repo, slug, target, limit):
    token = re.compile(target["added"])
    removed_token = re.compile(target.get("removed", target["added"]))
    log = git(repo, "log", "--no-merges", "--first-parent", f"-G{target['added']}", "--format=%x00%H%x01%s",
              "--name-only", "--", *target["paths"])
    hits = []
    for chunk in log.split("\0")[1:]:
        head, _, names = chunk.partition("\n")
        commit, _, subject = head.partition("\x01")
        files = [name for name in names.split() if any(fnmatch.fnmatch(name, glob) for glob in target["paths"])]
        if not files or len(files) > 3:
            continue
        for path in files:
            if re.search(target.get("skip_paths", r"$^"), path):
                continue
            if not FIX_MESSAGE.search(subject) or NOT_FIX.search(subject):
                continue
            added, removed = hunks(repo, commit, path)
            if len(added) + len(removed) > MAX_FILE_CHANGE:
                continue
            matched = [number for number, text in added if token.search(text)]
            if not matched or any(removed_token.search(text) for text in removed):
                continue
            if "require_removed" in target and not any(re.search(target["require_removed"], text) for text in removed):
                continue
            hits.append({"repo": slug, "rule": target["rule"], "tool": target["tool"], "commit": commit,
                         "subject": subject, "path": path, "fixLines": matched})
        if len(hits) >= limit:
            break
    return hits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    here = Path(__file__).parent
    parser.add_argument("--repos", type=Path, default=here / "repos.yaml")
    parser.add_argument("--targets", type=Path, default=here / "targets.yaml")
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--per-rule", type=int, default=8)
    args = parser.parse_args()
    repos = yaml.safe_load(args.repos.read_text(encoding="utf-8"))["repositories"]
    targets = yaml.safe_load(args.targets.read_text(encoding="utf-8"))["targets"]
    args.workdir.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as out:
        for entry in repos:
            repo = clone(args.workdir, entry["repo"])
            for target in targets:
                try:
                    found = search(repo, entry["repo"], target, args.per_rule)
                except subprocess.SubprocessError:
                    continue
                for hit in found:
                    out.write(json.dumps({**hit, "license": entry["license"]}) + "\n")
                out.flush()
                if found:
                    print(f"{entry['repo']} {target['rule']}: {len(found)}", flush=True)


if __name__ == "__main__":
    main()
