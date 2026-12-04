"""Assert exact Queue logging findings against the integrated test-built CLI."""

import argparse
import json
from pathlib import Path
import tempfile

from replay_diagnostics import (
    ACCOUNT, ACTIONS, HTTP_NATIVE, PIN, WORKSPACE, commit, git, linked_classic, log_json,
    monitor, run, sha, stage, storage, write,
)

RULE = "terraform-azure-storage-queue-logging-required"
CONFIG = "azureStorageQueueLogging"


def overlay(repo):
    sink_two = WORKSPACE.replace("audit-log-workspace", "second-log-workspace")
    settings = {
        "different-sinks": {
            "account.tf": storage(),
            "primary.tf": monitor(ACTIONS[:2]),
            "secondary.tf": monitor(ACTIONS[2:], workspace=sink_two, name="queue-delete"),
        },
        "duplicate-remote-name": {
            "account.tf": storage(),
            "primary.tf": monitor(ACTIONS[:2]),
            "secondary.tf": monitor(ACTIONS[2:], name="queue-duplicate").replace(
                '"queue-duplicate-audit"', '"queue-audit"'
            ),
        },
        "duplicate-terraform-owner": {
            "account.tf": storage(),
            "duplicate.tf": storage().replace("auditqueuedata01", "auditqueuedata02"),
            "diagnostic.tf": monitor(ACTIONS[:2]),
        },
        "override-module": {
            "account.tf": storage(),
            "diagnostic.tf": monitor(ACTIONS[:2]),
            "queue_override.tf": monitor(),
        },
        "classic-with-monitor": {
            "account.tf": storage(),
            "diagnostic.tf": monitor(ACTIONS[:2]),
            "analytics.tf": linked_classic(),
        },
        "classic-computed-operation": {
            "account.tf": storage(),
            "analytics.tf": linked_classic(delete="var.delete_logs"),
            "variables.tf": 'variable "delete_logs" { type = bool }\n',
        },
        "classic-not-queue-owner": {
            "account.tf": storage(),
            "unselected.tf": storage().replace('"data" {', '"other" {').replace(
                "auditqueuedata01", "auditqueuedata02"
            ),
            "analytics.tf": linked_classic(owner="azurerm_storage_account.other.id"),
        },
    }
    hashes = {}
    for name, files in settings.items():
        for file, content in files.items():
            path = f"prod/queue/{name}/{file}"
            data = content.encode()
            write(repo, path, data)
            hashes[path] = sha(data)
    return hashes, {
        "prod/queue/different-sinks/account.tf": [1],
        "prod/queue/classic-not-queue-owner/account.tf": [1],
    }


def policy(paths, key=CONFIG, check=None, kinds=(ACCOUNT,)):
    scope = {"paths": paths, "resourceTypes": list(kinds)}
    if check:
        scope["checks"] = [check]
    return {key: [scope]}


def assert_case(case, rule, queue, http):
    hits = case["hits"]
    assert hits.get(rule, {}) == queue, (case["label"], hits.get(rule), queue)
    assert hits.get(HTTP_NATIVE, {}) == http, (case["label"], hits.get(HTTP_NATIVE), http)


def unchanged_siblings(cli, temporary, rule, policy_key, check):
    cases = []
    selected = policy(["account.tf"], policy_key, check)
    scenarios = (
        ("unchanged matching JSON diagnostic", {"account.tf": storage(), "diagnostic.tf.json": log_json()},
         "account.tf", {}),
        ("unchanged partial sibling", {"account.tf": storage(), "diagnostic.tf": monitor(ACTIONS[:2])},
         "account.tf", {"account.tf": [1]}),
        ("changed writer with unchanged selected account", {"account.tf": storage(), "diagnostic.tf": monitor()},
         "diagnostic.tf", {"account.tf": [1]}),
        ("unchanged complete classic writer", {"account.tf": storage(), "analytics.tf": linked_classic()},
         "account.tf", {}),
        ("unchanged overriding declaration", {"account.tf": storage(), "diagnostic.tf": monitor(ACTIONS[:2]),
          "queue_override.tf": monitor()}, "account.tf", {}),
    )
    for i, (label, files, change, expected) in enumerate(scenarios):
        repo = temporary / f"sibling-{i}"
        repo.mkdir()
        git(repo, "init", "-q")
        write(repo, ".autoreview/config.yaml",
              (json.dumps({"artifactChecks": {"terraformPolicies": selected}}) + "\n").encode())
        for path, content in files.items():
            write(repo, path, content.encode())
        base = commit(repo, "Fixture configuration already in use")
        if change == "account.tf":
            updated = files[change].removesuffix("}\n") + '  tags = { owner = "changed" }\n}\n'
        else:
            updated = monitor(ACTIONS[:2])
        write(repo, change, updated.encode())
        case = run(cli, temporary, repo, base, label, selected, rule)
        assert_case(case, rule, expected, {})
        cases.append(case)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--expected-checkpoint", required=True)
    parser.add_argument("--rule", default=RULE)
    parser.add_argument("--policy-key", default=CONFIG)
    parser.add_argument("--check")
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.expected_checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="azure-queue-candidate-") as root:
        temporary = Path(root)
        repo = temporary / "fixture"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pins, controls, expected = stage(repo, args.upstream)
        extra, new_findings = overlay(repo)
        scoped = {**expected["queue"], **new_findings}
        # The initial check has no provider-version proof for the removed inline block.
        scoped.pop("prod/queue/legacy-disabled-action/account.tf")
        path = ["prod/queue/**/account.tf"]
        cases = []
        for label, config, queue in (
            ("exact Queue logging, policy enabled", policy(path, args.policy_key, args.check), scoped),
            ("exact Queue logging, policy disabled", {}, {}),
            ("exact Queue logging, owner path excluded", policy(["excluded/**"], args.policy_key, args.check), {}),
            ("exact Queue logging, only diagnostic path selected",
             policy(["prod/queue/**/diagnostic.tf"], args.policy_key, args.check), {}),
            ("exact Queue logging, owner resource kind excluded",
             policy(path, args.policy_key, args.check, ("azurerm_storage_queue",)), {}),
        ):
            case = run(cli, temporary, repo, base, label, config, args.rule)
            assert_case(case, args.rule, queue, expected["http"])
            cases.append(case)
        cases.extend(unchanged_siblings(cli, temporary, args.rule, args.policy_key, args.check))
    receipt = {"source_checkpoint": args.expected_checkpoint, "cli_sha256": sha(cli.read_bytes()),
               "semgrep_pin": PIN, "exact_rule_id": args.rule, "pinned_fixtures": pins,
               "initial_controls": controls, "added_controls": extra, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
