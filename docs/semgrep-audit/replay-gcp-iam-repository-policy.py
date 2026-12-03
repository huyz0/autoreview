"""Replay twelve pinned GCP IAM definitions and scoped repository controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BASIC = "terraform-gcp-iam-broad-parent-basic-role"
POLICY = "terraform-gcp-iam-repository-policy"
DEFAULT_ACCOUNT = "defaultServiceAccount"
PUBLIC_CLOUD_RUN = "publicCloudRunInvoker"
RUN_V1 = "google_cloud_run_service"
RUN_V2 = "google_cloud_run_v2_service"
SOURCE = "terraform/gcp/security"
DEFAULT_COMPUTE = b"123456789012-compute@developer.gserviceaccount.com"


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, relative, payload):
    target = repo / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def fixture_cases():
    for scope in ("folder", "org", "project"):
        target = "organization" if scope == "org" else scope
        for variant in ("binding", "member"):
            resource = f"google_{target}_iam_{variant}"
            clean = [14] if variant == "binding" else [10]
            if scope != "project":
                yield (f"gcp-{scope}-impersonation-roles-iam-{variant}",
                       resource, None, [3], clean, [])
            yield (f"gcp-{scope}-member-default-service-account-iam-{variant}",
                   resource, DEFAULT_ACCOUNT, [3], clean,
                   [9] if variant == "binding" else [6])
    yield ("gcp-run-private-service-iam-binding", f"{RUN_V1}_iam_binding",
           PUBLIC_CLOUD_RUN, [24, 35, 46, 58, 70], [2, 13], [29, 40, 51, 64, 76])
    yield ("gcp-run-private-service-iam-member", f"{RUN_V1}_iam_member",
           PUBLIC_CLOUD_RUN, [19, 28], [2, 10], [23, 32])


def scoped_fixtures(repo, upstream):
    records, scopes, baseline, expected = [], [], set(), set()

    def scope(path, resource, check):
        scopes.append({"paths": [path], "resourceTypes": [resource], "checks": [check]})

    for upstream_id, resource, check, positive, clean, principal_lines in fixture_cases():
        upstream_path = f"{SOURCE}/{upstream_id}.tf"
        source = git(upstream, "show", f"{PIN}:{upstream_path}")
        path = f"prod/raw/{upstream_id}.tf"
        write(repo, path, source)
        if resource.startswith(("google_folder_", "google_organization_")):
            baseline.add((BASIC, path, 5))
        if upstream_id == "gcp-folder-member-default-service-account-iam-binding":
            baseline.add((BASIC, path, 16))
        elif upstream_id == "gcp-folder-member-default-service-account-iam-member":
            baseline.add((BASIC, path, 12))
        record = {
            "upstream_id": upstream_id,
            "upstream_path": upstream_path,
            "upstream_definition": upstream_path.removesuffix(".tf") + ".yaml",
            "fixture_sha256": hashlib.sha256(source).hexdigest(),
            "pinned_positive_resources": positive,
            "pinned_clean_resources": clean,
            "raw_snapshot": path,
            "mapped_native_id": BASIC if check is None else POLICY,
        }
        records.append(record)
        if check is None:
            record["exact_native_lines"] = [5]
            continue
        scope(path, resource, check)
        if check == DEFAULT_ACCOUNT and b"test-compute@appspot.gserviceaccount.com" in source:
            record["exact_native_lines"] = principal_lines
            expected.update((POLICY, path, line) for line in principal_lines)
            continue
        if check == DEFAULT_ACCOUNT:
            assert b"test-compute@developer.gserviceaccount.com" in source
            adapted = source.replace(b"test-compute@developer.gserviceaccount.com", DEFAULT_COMPUTE)
            adapted = adapted.replace(b"your-organization-id", b"123456789012")
            adapted = adapted.replace(b"your-project-id", b"example-project")
            adapted = adapted.replace(b"roles/other", b"roles/viewer")
            adapted = adapted.replace(b"roles/resourcemanager.organizationAdmin", b"roles/editor")
        else:
            assert b"roles/viewer" in source
            adapted = source.replace(b"roles/viewer", b"roles/run.invoker")
        assert len(source.splitlines()) == len(adapted.splitlines())
        path = f"prod/adapted/{upstream_id}.tf"
        write(repo, path, adapted)
        record["adapted_snapshot"] = path
        record["adapted_snapshot_sha256"] = hashlib.sha256(adapted).hexdigest()
        record["exact_native_lines"] = principal_lines
        scope(path, resource, check)
        expected.update((POLICY, path, line) for line in principal_lines)
        if resource.startswith(("google_folder_", "google_organization_")):
            baseline.add((BASIC, path, 5))
        if upstream_id == "gcp-folder-member-default-service-account-iam-member":
            baseline.add((BASIC, path, 12))
    return records, scopes, baseline, expected


CONTROL_FIXTURES = (
    ("default-identities.tf", "google_project_iam_binding", DEFAULT_ACCOUNT, '''variable "accounts" { type = list(string) }
resource "google_project_iam_binding" "mixed" {
  project = "example-project"
  role = "roles/logging.logWriter"
  members = toset([
    "serviceAccount:worker@example-project.iam.gserviceaccount.com",
    "serviceAccount:123456789012-compute@developer.gserviceaccount.com", # hit
  ])
  condition {
    title = "temporary"
    expression = "request.time < timestamp(\\"2030-01-01T00:00:00Z\\")"
  }
}
resource "google_project_iam_binding" "lookalikes" {
  project = "example-project"
  role = "roles/viewer"
  members = [
    "user:123456789012-compute@developer.gserviceaccount.com",
    "serviceAccount:service-123456789012@compute-system.iam.gserviceaccount.com",
    "serviceAccount:test-compute@developer.gserviceaccount.com",
    "serviceAccount:worker@example-project.iam.gserviceaccount.com",
  ]
}
resource "google_project_iam_binding" "unknown" {
  project = "example-project"
  role = "roles/viewer"
  members = var.accounts
}
'''),
    ("run-v2-member.tf", f"{RUN_V2}_iam_member", PUBLIC_CLOUD_RUN, '''variable "principal" { type = string }
resource "google_cloud_run_v2_service_iam_member" "public" {
  project = "example-project"
  location = "us-central1"
  name = "internal-api"
  role = "roles/run.invoker"
  member = "allAuthenticatedUsers" # hit
}
resource "google_cloud_run_v2_service_iam_member" "private" {
  project = "example-project"
  location = "us-central1"
  name = "internal-api"
  role = "roles/run.invoker"
  member = "serviceAccount:worker@example-project.iam.gserviceaccount.com"
  condition {
    title = "temporary"
    expression = "request.time < timestamp(\\"2030-01-01T00:00:00Z\\")"
  }
}
resource "google_cloud_run_v2_service_iam_member" "unknown" {
  project = "example-project"
  location = "us-central1"
  name = "internal-api"
  role = "roles/run.invoker"
  member = var.principal
}
'''),
    ("run-v2-binding.tf.json", f"{RUN_V2}_iam_binding", PUBLIC_CLOUD_RUN, '''{
  "resource": {
    "google_cloud_run_v2_service_iam_binding": {
      "public_api": {
        "project": "example-project",
        "location": "us-central1",
        "name": "internal-api",
        "role": "roles/run.invoker",
        "members": [
          "user:worker@example.com",
          "allUsers"
        ]
      },
      "private_api": {
        "project": "example-project",
        "location": "us-central1",
        "name": "internal-api",
        "role": "roles/run.invoker",
        "members": ["domain:example.com"]
      }
    }
  }
}
'''),
    ("run-private-invoker-controls.tf", f"{RUN_V1}_iam_member", PUBLIC_CLOUD_RUN, '''resource "google_cloud_run_service_iam_member" "viewer" {
  project = "example-project"
  location = "us-central1"
  service = "internal-api"
  role = "roles/viewer"
  member = "allUsers"
}
resource "google_cloud_run_service_iam_member" "wrong_target_shape" {
  project = "example-project"
  location = "us-central1"
  name = "internal-api"
  role = "roles/run.invoker"
  member = "allUsers"
}
'''),
)
UNSCOPED = '''resource "google_cloud_run_service_iam_member" "intentional" {
  project = "example-project"
  location = "us-central1"
  service = "public-website"
  role = "roles/run.invoker"
  member = "allUsers"
}
'''


def control_fixtures(repo, scopes, expected):
    controls = {}
    for name, resource, check, source in CONTROL_FIXTURES:
        path = f"prod/controls/{name}"
        write(repo, path, source.encode())
        scopes.append({"paths": [path], "resourceTypes": [resource], "checks": [check]})
        if name.endswith(".json"):
            hits = [number for number, text in enumerate(source.splitlines(), 1)
                    if text.strip() == '"allUsers"']
        else:
            hits = [number for number, text in enumerate(source.splitlines(), 1)
                    if text.endswith("# hit")]
        controls[path] = hits
        expected.update((POLICY, path, line) for line in hits)
    path = "dev/intentional-public.tf"
    write(repo, path, UNSCOPED.encode())
    controls[path] = []
    return controls


def replay(cli, repo, output, base, label, scopes):
    config = {"artifactChecks": {"terraformPolicies": {"gcpIam": scopes}}} if scopes else {}
    write(repo, ".autoreview/config.yaml", json.dumps(config).encode())
    head = commit(repo, label)
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=f"{BASIC},{POLICY}",
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report_path.is_file(), run.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert run.returncode == 0 and not report.get("analysisCoverage"), (
        run.returncode, report.get("analysisCoverage"), run.stderr.decode(),
    )
    hits = []
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in (BASIC, POLICY):
            continue
        location = finding["location"]
        hits.append((rule, location["path"], location["range"]["startLine"]))
    return {"case": label, "fixture_commit": head, "exact_native_hits": sorted(hits)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-gcp-iam-policy-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        records, scopes, baseline, expected = scoped_fixtures(repo, args.upstream)
        controls = control_fixtures(repo, scopes, expected)
        cases = []
        for label, active, scoped in (
            ("repository policy off", [], set()),
            ("matching path and resource", scopes, expected),
            ("nonmatching paths", [{**scope, "paths": ["staging/**"]} for scope in scopes], set()),
            ("nonmatching resource", [{**scope, "resourceTypes": ["google_sql_database_instance"]}
                                      for scope in scopes], set()),
            ("inferred resource type", [{"paths": scope["paths"], "checks": scope["checks"]}
                                        for scope in scopes], expected),
        ):
            case = replay(args.cli, repo, output, base, label, active)
            wanted = sorted(baseline | scoped)
            assert case["exact_native_hits"] == wanted, (case, wanted)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "native_rule_ids": [BASIC, POLICY],
        "pinned_fixtures": records,
        "supplementary_controls": controls,
        "fixture_semantics": [
            ("The four pinned parent impersonation patterns match the basic Editor "
             "role. They map to the existing broad-parent rule without enabling a policy. "
             "Named Editor grants in the default-account folder fixtures also report that rule."),
            ("The folder binding uses a valid App Engine default identity. The other "
             "default-account examples use nonnumeric Compute principals, so separate "
             "adaptations use numeric project numbers and valid target or role spellings."),
            ("The raw Cloud Run fixtures grant Viewer and remain quiet for the invocation "
             "policy. Matched adaptations grant Invoker to the same declared principals."),
            ("Conditions cannot erase a declaration. This replay does not establish "
             "effective authorization after IAM, organizational, or admission controls."),
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
