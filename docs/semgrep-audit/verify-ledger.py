import argparse
import collections
import csv
from pathlib import Path
import re
import subprocess

import yaml

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
FIELDS = [
    "upstream_path", "upstream_rule_id", "native_rule_ids", "verdict",
    "fixture_evidence", "remaining_semantic_difference",
]
VERDICTS = {"covered", "partial", "gap", "out-of-scope", "pending", "upstream-template"}


def upstream_keys(checkout):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(checkout), *args])

    files = git("ls-tree", "-r", "-z", "--name-only", PIN).decode().rstrip("\0").split("\0")
    keys = []
    for path in files:
        if (not path.endswith((".yml", ".yaml"))
                or re.search(r"\.test(?:\.fixed)?\.ya?ml$", path)):
            continue
        source = git("show", f"{PIN}:{path}")
        if not re.search(rb"(?m)^rules\s*:", source):
            continue
        for document in yaml.safe_load_all(source):
            if isinstance(document, dict):
                keys.extend((path, rule["id"]) for rule in document.get("rules", [])
                            if isinstance(rule, dict) and "id" in rule)
    return collections.Counter(keys)


def main():
    parser = argparse.ArgumentParser(description="Verify the pinned Semgrep decision ledger.")
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--complete", action="store_true")
    arguments = parser.parse_args()
    ledger = Path(__file__).with_name("decisions.tsv")
    with ledger.open(newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != FIELDS:
            parser.error("the ledger header differs from the documented schema")
        decisions = list(reader)

    keys = collections.Counter((row["upstream_path"], row["upstream_rule_id"]) for row in decisions)
    if any(count != 1 for count in keys.values()):
        parser.error("the ledger contains duplicate path and rule ID pairs")
    expected = upstream_keys(arguments.checkout)
    if keys != expected:
        parser.error(f"missing: {sorted(expected - keys)}; extra: {sorted(keys - expected)}")

    counts = collections.Counter()
    for row in decisions:
        verdict = row["verdict"]
        if None in row or None in row.values() or verdict not in VERDICTS:
            parser.error(f"invalid row: {row['upstream_path']} / {row['upstream_rule_id']}")
        if verdict != "pending" and not all(row[field] for field in FIELDS[4:]):
            parser.error(f"missing fixture evidence or scope: {row['upstream_rule_id']}")
        if verdict in {"covered", "partial"} and not row["native_rule_ids"]:
            parser.error(f"missing native mapping: {row['upstream_rule_id']}")
        counts[verdict] += 1
    for verdict in sorted(VERDICTS):
        print(f"{verdict}\t{counts[verdict]}")
    if arguments.complete and counts["pending"]:
        parser.error(f"{counts['pending']} detector definitions remain pending")


if __name__ == "__main__":
    main()
