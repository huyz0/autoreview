"""Stage pinned and independent GitHub CI declarations with exact source anchors."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BASELINE = "d6f56688f0749a4bf75d451e0c31078cba191b82"
WORKFLOW = ".github/workflows"
COOLDOWN_PATH = ".github/dependabot.yml"
ENV = "github-actions-workflow-env-secret-policy"
INHERIT = "github-actions-reusable-secrets-inherit-policy"
BRANCH = "github-actions-push-branch-allowlist"
COOLDOWN = "dependabot-version-update-cooldown"
RULE_IDS = (ENV, INHERIT, BRANCH, COOLDOWN)

DEFINITIONS = (
    (
        "yaml/github-actions/security/gha-workflow-env-secret.yaml",
        "gha-workflow-env-secret", ENV,
        "yaml/github-actions/security/gha-workflow-env-secret.test.yaml",
        (10,), (18, 24),
    ),
    (
        "yaml/github-actions/security/secrets-inherit.yaml",
        "secrets-inherit", INHERIT,
        "yaml/github-actions/security/secrets-inherit.test.yaml",
        (11, 16, 23), (28,),
    ),
    (
        "yaml/github-actions/semgrep-configuration/semgrep-github-action-push-without-branches.yml",
        "semgrep-github-action-push-without-branches", BRANCH,
        "yaml/github-actions/semgrep-configuration/semgrep-github-action-push-without-branches.test.yml",
        (25,), (6,),
    ),
    (
        "package_managers/dependabot/dependabot-missing-cooldown.yaml",
        "dependabot-missing-cooldown", COOLDOWN,
        "package_managers/dependabot/dependabot-missing-cooldown.test.yaml",
        (45, 54, 99, 108, 117), (5, 16, 23, 38, 63, 74, 85),
    ),
)

# Keep the policy cases narrowly scoped to the applicable artifact paths.
CONFIG = {
    "workflowEnvSecrets": {"paths": [f"{WORKFLOW}/*.yml"]},
    "reusableSecretsInherit": {"paths": [f"{WORKFLOW}/*.yml"], "allow": [
        "./.github/workflows/shared-trusted.yml",
    ]},
    "pushBranchAllowlist": {"paths": [f"{WORKFLOW}/semgrep-*.yml"]},
    "dependabotCooldown": {"minimumDays": 7, "ecosystems": ["docker", "npm", "pip"]},
}

CONTROLS = {
    f"{WORKFLOW}/secret-scopes.yml": """name: Scoped deployment secrets
on: workflow_dispatch
env:
  SECRET_DEPLOY: ${{ secrets['DEPLOY_TOKEN'] }}  # expect github-actions-workflow-env-secret-policy
  PUBLIC_REGION: ${{ vars.REGION }}
  DOC: "${{ 'secrets.DEPLOY_TOKEN' }}"
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh
        env:
          STEP_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
""",
    f"{WORKFLOW}/reusable-controls.yml": """name: Reusable deployment calls
on: workflow_dispatch
jobs:
  shared:
    uses: ./.github/workflows/shared-trusted.yml
    secrets: inherit
  explicit:
    uses: octo-org/example-repo/.github/workflows/reusable.yml@main
    secrets:
      publish-token: ${{ secrets.DEPLOY_TOKEN }}
  narrow:
    uses: octo-org/example-repo/.github/workflows/reusable.yml@main
  regular:
    runs-on: ubuntu-latest
    steps:
      - run: echo 'secrets: inherit'
""",
    f"{WORKFLOW}/shared-trusted.yml": """name: Trusted call
on: workflow_call
jobs:
  called:
    runs-on: ubuntu-latest
    steps:
      - run: ./report.sh
""",
    f"{WORKFLOW}/local-reusable.yml": """name: Local call
on: workflow_call
jobs:
  called:
    runs-on: ubuntu-latest
    steps:
      - run: ./report.sh
""",
    f"{WORKFLOW}/semgrep-unfiltered.yml": """name: Semgrep scheduled on push
on: [workflow_dispatch, push]  # expect github-actions-push-branch-allowlist
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - run: semgrep scan --config=auto
""",
    f"{WORKFLOW}/semgrep-tags.yml": """name: Semgrep before release
on:
  push:
    tags: ['v*']
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - run: semgrep scan --config=auto
""",
    f"{WORKFLOW}/semgrep-manual.yml": """name: Manual Semgrep scan
on: workflow_dispatch
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - run: semgrep scan --config=auto
""",
    f"{WORKFLOW}/other-ci.yml": """name: Unrestricted build by choice
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make build
""",
    "examples/workflow.yml": """name: Documentation example
on: push
env:
  TOKEN: ${{ secrets.PUBLISH_TOKEN }}
jobs:
  release:
    uses: octo-org/example-repo/.github/workflows/reusable.yml@main
    secrets: inherit
""",
    "examples/dependabot.yml": """version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
""",
}

COOLDOWN_CONTROL = """version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
    cooldown:
      default-days: 9
      semver-major-days: 3  # expect dependabot-version-update-cooldown
  - package-ecosystem: "pip"
    directory: "/tests"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 0
  - package-ecosystem: "docker"
    directory: "/images"
    schedule:
      interval: "weekly"
    cooldown:
      default-days: 7
  - package-ecosystem: "gomod"
    directory: "/service"
    schedule:
      interval: "weekly"
"""


def upstream_blob(upstream, path):
    return subprocess.check_output(["git", "-C", upstream, "show", f"{PIN}:{path}"])


def markers(data, kind, rule):
    return [
        i + 1 for i, line in enumerate(data.decode().splitlines(), 1)
        if line.strip() == f"# {kind}: {rule}"
    ]


def split_stream(data):
    lines = data.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n") == b"---"]
    if not starts:
        yield 1, data
        return
    assert not any(line.strip() for line in lines[:starts[0]])
    for first, next_ in zip(starts, starts[1:] + [len(lines)]):
        yield first + 1, b"".join(lines[first:next_])


def fixture_data(upstream):
    for definition, upstream_id, native_id, fixture, positive, clean in DEFINITIONS:
        data = upstream_blob(upstream, fixture)
        definition_data = upstream_blob(upstream, definition)
        assert f"id: {upstream_id}".encode() in definition_data, definition
        assert markers(data, "ruleid", upstream_id) == list(positive), fixture
        assert markers(data, "ok", upstream_id) == list(clean), fixture
        yield dict(
            upstream_path=definition, upstream_rule_id=upstream_id, native_id=native_id,
            definition_sha256=sha256(definition_data).hexdigest(), fixture_path=fixture,
            fixture_sha256=sha256(data).hexdigest(), upstream_positive=list(positive),
            upstream_clean=list(clean),
        ), data


def rebased(record, first, chunk, field):
    stop = first + len(chunk.splitlines())
    return [line - first + 1 for line in record[field] if first <= line < stop]


def write(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)


def prepare(upstream, output=None):
    records, controls, dependabot_cases = [], {}, []
    for record, data in fixture_data(upstream):
        native_id = record["native_id"]
        record["staged_cases"] = []
        for document, (first, chunk) in enumerate(split_stream(data), 1):
            positive = rebased(record, first, chunk, "upstream_positive")
            clean = rebased(record, first, chunk, "upstream_clean")
            adapted = False
            if native_id == COOLDOWN:
                path = COOLDOWN_PATH
                support_path = f"dependabot/pinned-document-{document}.yml"
                if document >= 8:
                    # Each final upstream variant omits the required schedule.
                    # Appending the schedule preserves its original marked anchor.
                    chunk = chunk.rstrip(b"\n") + b'\n    schedule:\n      interval: "weekly"\n'
                    adapted = True
                dependabot_cases.append({"label": f"pinned document {document}",
                                         "input": support_path, "expected": positive})
            else:
                name = {
                    ENV: "pinned-workflow-env",
                    INHERIT: "pinned-reusable",
                    BRANCH: f"semgrep-pinned-{document}",
                }[native_id]
                path = f"{WORKFLOW}/{name}.yml"
                support_path = f"common/{path}"
            record["staged_cases"].append(dict(
                staged_path=path, input=support_path, document_start_at_pin=first,
                sha256=sha256(chunk).hexdigest(), positive=positive, clean=clean,
                appended_required_schedule=adapted,
            ))
            if output:
                write(output, support_path, chunk)
        if output:
            write(output, f"raw/{record['fixture_path']}", data)
        records.append(record)
    for path, content in CONTROLS.items():
        controls[path] = {}
        for line, text in enumerate(content.splitlines(), 1):
            _, marker, rule = text.partition("# expect ")
            if marker:
                controls[path].setdefault(rule, []).append(line)
        if output:
            write(output, f"common/{path}", content.encode())
    control_path = "dependabot/independent-controls.yml"
    if output:
        write(output, control_path, COOLDOWN_CONTROL.encode())
    cooldown_checks = [i for i, line in enumerate(COOLDOWN_CONTROL.splitlines(), 1)
                       if line.endswith(f"# expect {COOLDOWN}")]
    dependabot_cases.append({"label": "independent controls", "input": control_path,
                             "expected": cooldown_checks})
    return dict(
        semgrep_pin=PIN, compared_source_base=BASELINE, proposed_configuration=CONFIG,
        suggested_native_ids=list(RULE_IDS), upstream_mappings=records, control_paths=controls,
        dependabot_repo_path=COOLDOWN_PATH, dependabot_cases=dependabot_cases,
        case_matrix=[
            "default policy off",
            "each workflow check alone",
            "all workflow checks and wrong-scope controls",
            "Dependabot threshold 7 with each single-document case",
            "Dependabot threshold 3 against the missing, explicit 3 and invalid values",
            "Dependabot policy off against the missing and short values",
        ],
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    matrix = prepare(args.upstream, args.output)
    write(args.output, "matrix.json", (json.dumps(matrix, indent=2) + "\n").encode())
