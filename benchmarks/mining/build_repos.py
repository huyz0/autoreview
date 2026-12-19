#!/usr/bin/env python3
"""Build a large, language-balanced list of candidate GitHub repositories.

Sources are public package registries (npm, PyPI, crates.io) ranked by use,
and community-curated "awesome" lists for ecosystems without a popularity API
(Go, Java, Kotlin, Ruby, PHP, C#). Licenses are not trusted from these
sources: check_licenses.py reads each repository's LICENSE file and keeps
only permissive ones. Output is a YAML list in the format the miners read.
"""

import argparse
import json
from pathlib import Path
import re
import time
import urllib.request

import yaml

AGENT = {"User-Agent": "autoreview-corpus-builder"}
GITHUB = re.compile(r"github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/#?].*)?$")
AWESOME = {
    "Go": "avelino/awesome-go/main/README.md",
    "Java": "akullpp/awesome-java/master/README.md",
    "Kotlin": "mcxiaoke/awesome-kotlin/master/README.md",
    "Ruby": "markets/awesome-ruby/master/README.md",
    "PHP": "ziadoz/awesome-php/master/README.md",
    "C#": "quozd/awesome-dotnet/master/README.md",
}
SKIP_OWNERS = {"sponsors", "topics", "features", "marketplace", "orgs", "apps", "settings", "awesome-go"}


def get(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=30) as response:
                return response.read().decode("utf-8", "replace")
        except OSError:
            time.sleep(2 * (attempt + 1))
    return ""


def slug(url):
    match = GITHUB.search(url or "")
    if not match or match[1].lower() in SKIP_OWNERS:
        return None
    return f"{match[1]}/{match[2]}"


NPM_KEYWORDS = ("typescript", "javascript", "react", "node", "cli", "http", "vue", "express",
                "testing", "parser", "database", "graphql", "webpack", "eslint-plugin", "utility")


def npm(limit):
    found = []
    keywords = NPM_KEYWORDS[: max(6, limit * 6 // 110)]
    pages = max(1, limit // 110)
    for keyword in keywords:
        for offset in range(0, 250 * pages, 250):
            body = get(f"https://registry.npmjs.org/-/v1/search?text=keywords:{keyword}&size=250&from={offset}"
                       "&popularity=1.0&quality=0.0&maintenance=0.0")
            for item in json.loads(body or "{}").get("objects", []):
                repo = slug(item["package"].get("links", {}).get("repository"))
                if repo:
                    found.append(repo)
    return found[: limit * 4]


def pypi(limit):
    rows = json.loads(get("https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/"
                          "top-pypi-packages.min.json") or "{}").get("rows", [])
    found = []
    for row in rows[: limit * 4]:
        info = json.loads(get(f"https://pypi.org/pypi/{row['project']}/json") or "{}").get("info") or {}
        urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page") or ""]
        repo = next(filter(None, map(slug, urls)), None)
        if repo:
            found.append(repo)
        if len(found) >= limit * 2:
            break
    return found


def crates(limit):
    found = []
    for page in range(1, limit // 10 + 1):
        body = json.loads(get(f"https://crates.io/api/v1/crates?sort=downloads&per_page=100&page={page}") or "{}")
        found.extend(filter(None, (slug(c.get("repository")) for c in body.get("crates", []))))
        time.sleep(1)
    return found[: limit * 4]


def awesome(path, limit):
    text = get(f"https://raw.githubusercontent.com/{path}")
    found = [f"{m[1]}/{m[2]}" for m in re.finditer(r"\(https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?\)", text)
             if m[1].lower() not in SKIP_OWNERS]
    return found[: limit * 3]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--scale", type=int, default=1,
                        help="multiply every language's target, e.g. 3 for a ~1,500-repository list")
    args = parser.parse_args()
    k = args.scale
    plan = [("TypeScript/JavaScript", lambda: npm(110 * k), 110 * k), ("Python", lambda: pypi(80 * k), 80 * k),
            ("Rust", lambda: crates(50 * k), 50 * k)]
    plan += [(language, (lambda p=path, n=count * k: awesome(p, n)), count * k)
             for (language, path), count in zip(AWESOME.items(), (80, 70, 50, 25, 25, 25))]
    seen, out = set(), []
    for language, source, count in plan:
        candidates = [repo for repo in dict.fromkeys(source()) if repo.lower() not in seen]
        for repo in candidates:
            seen.add(repo.lower())
        out.extend({"repo": repo, "language": language} for repo in candidates)
        print(f"{language}: {len(candidates)} candidates (target {count})", flush=True)
    args.out.write_text(yaml.safe_dump({"candidates": out}, sort_keys=False), encoding="utf-8")


if __name__ == "__main__":
    main()
