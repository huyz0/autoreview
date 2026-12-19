#!/usr/bin/env python3
"""Keep candidate repositories whose license is permissive, then pick and split them.

Reads the candidates file written by build_repos.py, fetches each repository's
license file from raw.githubusercontent.com (HEAD branch), and classifies it
from the text: MIT, Apache-2.0, BSD-2/3-Clause, ISC, MPL-2.0, Unlicense, Zlib
are kept; anything else (GPL family, no license, unknown) is dropped.

Kept repositories are capped per language and assigned to a split by a stable
hash of the repository name, so a repository is always in the same split:
about 70% "train" (used to find weak rules and tune fixes) and 30% "validation"
(only used to measure the effect of those fixes).

    check_licenses.py --candidates candidates.yaml --out repos-500.yaml
"""
import argparse
import concurrent.futures
import hashlib
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENSE-MIT", "LICENSE-APACHE", "LICENCE",
         "COPYING", "license", "License.txt", "LICENSE.rst")
AGENT = {"User-Agent": "autoreview-benchmark"}
TARGETS = {"TypeScript/JavaScript": 110, "Python": 80, "Go": 80, "Java": 70, "Rust": 50,
           "Kotlin": 50, "Ruby": 25, "PHP": 25, "C#": 25}
# Order matters: the first match wins, so copyleft markers are checked first.
CLASSES = [
    ("copyleft", r"GNU (AFFERO |LESSER |LIBRARY )?GENERAL PUBLIC LICENSE|Server Side Public License|Business Source License|Elastic License|Commons Clause"),
    ("Apache-2.0", r"Apache License,?\s+Version 2\.0"),
    ("MPL-2.0", r"Mozilla Public License,?\s+(Version|v\.?)\s*2\.0"),
    ("MIT", r"Permission is hereby granted, free of charge"),
    ("BSD", r"Redistribution and use in source and binary forms"),
    ("ISC", r"Permission to use, copy, modify, and(/or)? distribute this software for any purpose"),
    ("Unlicense", r"This is free and unencumbered software released into the public domain"),
    ("Zlib", r"This software is provided 'as-is', without any express or implied"),
]
PERMISSIVE = {"Apache-2.0", "MPL-2.0", "MIT", "BSD", "ISC", "Unlicense", "Zlib"}


def get(url):
    """Return the body, "" for 404, or None when the host keeps failing."""
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=20) as response:
                return response.read(200_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return ""
        except OSError:
            pass
        time.sleep(2 ** attempt)
    return None


def fetch(repo):
    for name in NAMES:
        body = get(f"https://raw.githubusercontent.com/{repo}/HEAD/{name}")
        if body:
            return body
        if body is None:
            return None
    return ""


def classify(text):
    if text is None:
        return "unreachable"
    if not text:
        return "none"
    for name, pattern in CLASSES:
        if re.search(pattern, text, re.IGNORECASE):
            return name
    return "unknown"


def split(repo, validation_share, salt=""):
    bucket = int(hashlib.sha256((salt + repo.lower()).encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return "validation" if bucket < validation_share else "train"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--candidates", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--exclude", type=Path, action="append", default=[],
                        help="repos.yaml-style files whose repositories are left out")
    parser.add_argument("--validation-share", type=float, default=0.3)
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--scale", type=float, default=1.0, help="multiply every language's cap")
    parser.add_argument("--salt", default="",
                        help="prefix hashed with each name, for a fresh split once a validation set has informed fixes")
    args = parser.parse_args()

    excluded = set()
    for path in args.exclude:
        for entry in (yaml.safe_load(path.read_text()) or {}).get("repositories", []):
            excluded.add((entry["repo"] if isinstance(entry, dict) else entry).lower())
    candidates = [c for c in yaml.safe_load(args.candidates.read_text())["candidates"]
                  if c["repo"].lower() not in excluded]

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        licenses = dict(zip((c["repo"] for c in candidates),
                            pool.map(lambda c: classify(fetch(c["repo"])), candidates)))

    targets = {language: round(cap * args.scale) for language, cap in TARGETS.items()}
    counts, picked, tally = {}, [], {}
    for candidate in candidates:
        license_name = licenses[candidate["repo"]]
        tally[license_name] = tally.get(license_name, 0) + 1
        language = candidate["language"]
        if license_name not in PERMISSIVE or counts.get(language, 0) >= targets.get(language, 0):
            continue
        counts[language] = counts.get(language, 0) + 1
        picked.append({"repo": candidate["repo"], "language": language, "license": license_name,
                       "split": split(candidate["repo"], args.validation_share, args.salt)})

    args.out.write_text(yaml.safe_dump({"repositories": picked}, sort_keys=False), encoding="utf-8")
    print("licenses:", dict(sorted(tally.items(), key=lambda kv: -kv[1])))
    for language, target in targets.items():
        print(f"{language}: {counts.get(language, 0)}/{target}")
    splits = [p["split"] for p in picked]
    print(f"picked {len(picked)}: train {splits.count('train')}, validation {splits.count('validation')}")


if __name__ == "__main__":
    main()
