"""Committed repository snapshots for direct root .semgrepignore changes."""


ROOT = ".semgrepignore"
INCLUDE = "config/fixture.ignore"


def lines(*values, ending=b"\n"):
    return ending.join(value.encode() for value in values) + ending


BASE = {
    "README.txt": lines("Synthetic repository for reviewing Semgrep targeting declarations."),
}


CASES = {
    "root_delta": {
        "before": {
            ROOT: lines("# Prior exclusions", "/artifacts/old-report.txt", "/examples/generated/",
                        "/build/cache/*.map", "/reports/manifest.json"),
            INCLUDE: lines("/archive/first-batch.json"),
        },
        "after": {
            ROOT: lines("# Revised fixture entries", "/build/cache/*.map", "/examples/generated/   ",
                        "/examples/generated/", "", "   ", "!/reports/manifest.json",
                        ":include config/fixture.ignore", "/reports/new-summary.html",
                        "**/expanded/*.map", "/reports/new-summary.html", r"\#fixture-local.txt",
                        r"\!fixture-note.txt", r"\:fixture-index.txt", "/examples/item#draft.txt"),
            INCLUDE: lines("/archive/first-batch.json", "/archive/second-batch.json"),
        },
        "expected": [9, 10, 12, 13, 14, 15],
    },
    "new_root": {
        "before": {},
        "after": {ROOT: lines("# Generated fixture outputs", "/output/*.json",
                              r"\#local-fixture.map", ending=b"\r\n")},
        "expected": [2, 3],
    },
    "only_moved": {
        "before": {ROOT: lines("/reports/*.txt", "!/reports/keep.txt", "/output/")},
        "after": {ROOT: lines("!/reports/keep.txt", "/output/", "/reports/*.txt")},
        "expected": [],
    },
    "deleted_entry": {
        "before": {ROOT: lines("/reports/report.txt", "/output/")},
        "after": {ROOT: lines("/output/")},
        "expected": [],
    },
    "deleted_root": {
        "before": {ROOT: lines("/reports/report.txt")},
        "after": {ROOT: None},
        "expected": [],
    },
    "off_root_only": {
        "before": {ROOT: lines(":include config/fixture.ignore"), INCLUDE: lines("/archive/first.json")},
        "after": {
            INCLUDE: lines("/archive/first.json", "/archive/second.json"),
            "examples/.semgrepignore": lines("/vendor/snapshot.json"),
            "docs/.semgrepignore.example": lines("/docs/generated/"),
            ".gitignore": lines("/reports/stale-local.csv"),
        },
        "expected": [],
    },
    "diverged_target": {
        "before": {ROOT: lines("# Shared tracked root")},
        "target": {ROOT: lines("# Shared tracked root", "/output/example.json")},
        "after": {ROOT: lines("# Shared tracked root", "/output/example.json")},
        "expected": [2],
    },
}
