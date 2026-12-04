#!/usr/bin/env python3
"""Combine revision-specific Spring evidence scopes into AutoReview's input."""

import argparse
import json
import re
from pathlib import Path


def sha(text):
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", text):
        raise argparse.ArgumentTypeError("use a full Git object ID")
    return text


def read_scopes(paths):
    scopes = {}
    for path in paths:
        with path.open(encoding="utf-8") as source:
            scope = json.load(source)
        key = (scope["module"], scope["profile"])
        if key in scopes:
            raise ValueError(f"duplicate module/profile {key!r} in {path}")
        scopes[key] = scope
    return [scopes[key] for key in sorted(scopes)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=sha, required=True)
    parser.add_argument("--head", type=sha, required=True)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--before", type=Path, action="append", required=True)
    parser.add_argument("--after", type=Path, action="append", required=True)
    parser.add_argument(
        "--sarif", nargs=3, action="append", default=[], metavar=("MODULE", "PROFILE", "FILE")
    )
    args = parser.parse_args()
    try:
        data = {
            "version": 1,
            "base": args.base,
            "head": args.head,
            "producer": args.producer,
            "before": read_scopes(args.before),
            "after": read_scopes(args.after),
            "sarif": [],
        }
        for module, profile, path in args.sarif:
            with Path(path).open(encoding="utf-8") as source:
                data["sarif"].append({"module": module, "profile": profile, "document": json.load(source)})
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(data, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
