"""Check that conditional decisions use unique keys from the pinned audit."""

import argparse
import collections
import csv
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--complete", action="store_true")
    args = parser.parse_args()
    directory = Path(__file__).parent

    def rows(filename):
        with (directory / filename).open(newline="") as stream:
            yield from csv.DictReader(stream, delimiter="\t")

    def key(row):
        return row["upstream_path"], row["upstream_rule_id"]

    expected = {key(row) for row in rows("decisions.tsv") if row["verdict"] != "upstream-template"}
    conditional = list(rows("conditional-decisions.tsv"))
    keys = collections.Counter(map(key, conditional))
    duplicates = sorted(pair for pair, count in keys.items() if count != 1)
    if duplicates or keys.keys() - expected:
        parser.error(f"duplicate keys: {duplicates}; unknown keys: {sorted(keys.keys() - expected)}")

    activation_kinds = {"automatic", "repository-policy", "advisory", "inventory", "obsolete", "duplicate"}
    native_statuses = {"covered", "partial", "gap", "intentionally-unsupported"}
    counts = collections.Counter()
    for row in conditional:
        activation, status = row["activation_kind"], row["native_status"]
        if activation not in activation_kinds or status not in native_statuses:
            parser.error(f"invalid classification for {key(row)}")
        if not all(row[field] for field in ("activation_condition", "evidence", "semantic_difference")):
            parser.error(f"missing evidence or scope for {key(row)}")
        if status in {"covered", "partial"} and not row["native_rule_ids"]:
            parser.error(f"missing native mapping for {key(row)}")
        counts[status] += 1

    pending = len(expected - keys.keys())
    for status in sorted(native_statuses):
        print(f"{status}\t{counts[status]}")
    print(f"pending\t{pending}")
    if args.complete and pending:
        parser.error(f"{pending} definitions remain pending")


if __name__ == "__main__":
    main()
