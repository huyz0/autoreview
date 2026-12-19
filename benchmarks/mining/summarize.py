#!/usr/bin/env python3
"""Summarize a mining run per rule family.

Reads the JSON lines written by mine.py and the rule catalog printed by
`autoreview rules list`, and reports for each rule family:

* commits:     fix commits reviewed in which the family could fire
* introduced:  findings each fix commit introduced on its changed lines,
               i.e. what a reviewer of that pull request would have been shown
* removed:     findings on lines the fix changed that the fix made disappear
               (candidate true positives, still unverified)
* per100:      introduced findings per 100 reviewed commits, a noise rate

Unverified counts are not precision or recall. Verified labels live in the
replay manifests under benchmarks/corpus/ and are scored by `rules replay`.
"""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess


def catalog(binary):
    families = {}
    listing = subprocess.run([binary, "rules", "list"], check=True, text=True,
                             stdout=subprocess.PIPE).stdout
    for row in listing.splitlines():
        rule, category, _kind, subcategory = (row.split("\t") + ["", "", ""])[:4]
        top = subcategory.split(".")[0] if subcategory else ""
        families[rule] = f"{category}/{top}" if top and top != category else category
    return families


def family(finding, families):
    tool, rule = finding["tool"] or "", finding["rule"] or ""
    if tool in {"autoreview-complexity", "autoreview-duplication", "autoreview-churn"}:
        return f"design/{tool.removeprefix('autoreview-')}"
    if rule in families:
        return families[rule]
    return f"external/{tool}" if tool else "unknown"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--markdown", action="store_true")
    args = parser.parse_args()

    families = catalog(args.autoreview)
    reviewed, failed, incomplete = 0, 0, 0
    introduced, removed = Counter(), Counter()
    rules = defaultdict(Counter)
    languages = Counter()
    seconds = []
    for line in args.corpus.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        sides = [record.get("introduced", {}), record.get("removed", {})]
        if "error" in record or any("error" in side for side in sides):
            failed += 1
            continue
        reviewed += 1
        if not all(side["gate"]["passed"] for side in sides):
            incomplete += 1
        seconds.extend(side["seconds"] for side in sides)
        for path in record["files"]:
            languages[Path(path).suffix] += 1
        for name, side, counter in (("introduced", sides[0], introduced), ("removed", sides[1], removed)):
            for finding in side["findings"]:
                key = family(finding, families)
                counter[key] += 1
                rules[key][(finding["rule"], name)] += 1

    rows = sorted(set(introduced) | set(removed), key=lambda key: -(introduced[key] + removed[key]))
    if args.markdown:
        print(f"Reviewed {reviewed} fix commits ({failed} failed, {incomplete} with incomplete coverage). "
              f"Median review {sorted(seconds)[len(seconds) // 2] if seconds else 0:.0f}s.\n")
        print("| Family | Introduced | Per 100 commits | Removed by fix |")
        print("| --- | ---: | ---: | ---: |")
        for key in rows:
            print(f"| {key} | {introduced[key]} | {100 * introduced[key] / max(reviewed, 1):.1f} | {removed[key]} |")
        return
    print(json.dumps({
        "reviewed": reviewed, "failed": failed, "incomplete": incomplete,
        "languages": dict(languages.most_common()),
        "families": [{
            "family": key, "introduced": introduced[key], "removed": removed[key],
            "per100": round(100 * introduced[key] / max(reviewed, 1), 1),
            "rules": [{"rule": rule, "side": side, "count": count}
                      for (rule, side), count in rules[key].most_common()],
        } for key in rows],
    }, indent=2))


if __name__ == "__main__":
    main()
