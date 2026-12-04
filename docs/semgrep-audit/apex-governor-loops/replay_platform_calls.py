"""Replay the pinned Apex governor rules and the authored loop controls."""

import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True

from replay_apex import (  # noqa: E402
    DML, EXPECTED_NATIVE, JAVA, PINS, SOQL, SOSL, PIN, commit, digest,
    disable_git_maintenance, git, pinned_sources, stage_controls, static,
)

METERED = "apex-governor-metered-call-in-repeated-loop-region"


def expected_hits():
    expected = {rule: dict(files) for rule, files in EXPECTED_NATIVE.items()}
    for rule, classname in ((DML, "AvoidNativeDmlInLoops"), (SOSL, "AvoidSoslInLoops")):
        expected[rule][f"pinned/{classname}.cls"] = list(PINS[classname][1])
    expected[DML]["apex/DmlContexts.cls"] = [5, 13, 44, 52]
    expected[SOQL]["apex/QueriesInLoops.cls"] = [5, 28, 37, 52]
    expected[SOSL]["apex/SearchesInLoops.cls"] = [5, 13]
    # The pin marks request allocations. The following calls consume the budget.
    approvals = {37, 48, 59, 70}
    calls = set(PINS["AvoidOperationsWithLimitsInLoops"][1]) - approvals
    calls.update(line + offset for line in approvals for offset in (2, 3, 4))
    expected[METERED] = {
        "pinned/AvoidOperationsWithLimitsInLoops.cls": sorted(calls),
        "apex/MeteredOperations.cls": [5, 17, 24, 31, 41],
    }
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    disable_git_maintenance()
    with tempfile.TemporaryDirectory(prefix="apex-governor-platform-") as directory:
        temp = Path(directory)
        repo = temp / "snapshot"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pins = pinned_sources(repo, args.upstream)
        controls = stage_controls(repo)
        expected = expected_hits()
        case = static(args.cli, repo, temp, base, "Apex governor findings",
                      ",".join([*expected, JAVA]), {"controls/DispatchCalibration.java": [5]},
                      expected)
    args.receipt.write_text(json.dumps({
        "semgrep_pin": PIN,
        "cli_sha256": digest(args.cli.read_bytes()),
        "pins": pins,
        "controls": controls,
        "case": case,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
