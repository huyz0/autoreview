"""Verify exact Kubernetes CPU Manager controls with a static-only AutoReview CLI."""

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from textwrap import indent

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, digest, git, write  # noqa: E402

CHECKPOINT = "0de360f4d1dfd4944232a13b7468ef44e3efd4df"
CLI_SHA = "2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60"
PIN_ID = "no-fractional-cpu-limits"
RULE = "kubernetes-static-cpu-manager-fractional-request"
POLICY = "kubernetesStaticCpuManager"
NON_ROOT = "kubernetes-run-as-non-root-policy"
MARK = "# expected-exclusive-fraction"
LIMIT_MARK = "# paired-limit"
NAMESPACE = "latency-production"


def disable_git_maintenance():
    os.environ.update({
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "maintenance.auto", "GIT_CONFIG_VALUE_0": "false",
        "GIT_CONFIG_KEY_1": "gc.auto", "GIT_CONFIG_VALUE_1": "0",
    })


def container(name="worker", *, cpu_limit="500m", cpu_request="500m", memory_limit="256Mi",
              memory_request="256Mi", selected=False, policy_control=False, init_sidecar=False,
              windows=False, resource_fields=True):
    image = "mcr.microsoft.com/windows/nanoserver:ltsc2022" if windows else "registry.k8s.io/pause:3.10"
    lines = [f"- name: {name}", f"  image: {image}"]
    if init_sidecar:
        lines.append("  restartPolicy: Always")
    if policy_control:
        lines.extend(("  securityContext:", "    runAsNonRoot: false"))
    if resource_fields:
        lines.append("  resources:")
        if cpu_limit is not None or memory_limit is not None:
            lines.append("    limits:")
            if cpu_limit is not None:
                lines.append(f"      cpu: {cpu_limit}" + (f" {LIMIT_MARK}" if selected else ""))
            if memory_limit is not None:
                lines.append(f"      memory: {memory_limit}")
        if cpu_request is not None or memory_request is not None:
            lines.append("    requests:")
            if cpu_request is not None:
                lines.append(f"      cpu: {cpu_request}" + (f" {MARK}" if selected else ""))
            if memory_request is not None:
                lines.append(f"      memory: {memory_request}")
    return "\n".join(lines) + "\n"


def manifest(name, regular, *, kind="Pod", ns=NAMESPACE, inits=(), os_name="linux", extra=""):
    pod_lines = []
    if os_name:
        pod_lines.extend(("os:", f"  name: {os_name}"))
    if kind == "CronJob":
        pod_lines.append("restartPolicy: Never")
    if extra:
        pod_lines.extend(extra.strip("\n").splitlines())
    for group, entries in (("initContainers", inits), ("containers", regular)):
        if entries:
            pod_lines.append(f"{group}:")
            pod_lines.extend(indent(item, "  ").rstrip() for item in entries)
    body = "\n".join(pod_lines) + "\n"
    api = {"Pod": "v1", "Deployment": "apps/v1", "DaemonSet": "apps/v1",
           "CronJob": "batch/v1", "ThirdPartyWorker": "example.test/v1"}[kind]
    manifest_header = f"apiVersion: {api}\nkind: {kind}\nmetadata:\n  name: {name}\n"
    if ns is not None:
        manifest_header += f"  namespace: {ns}\n"
    manifest_header += "spec:\n"
    if kind == "Pod":
        return manifest_header + indent(body, "  ")
    if kind == "CronJob":
        return manifest_header + (
            '  schedule: "*/30 * * * *"\n'
            "  jobTemplate:\n    spec:\n      template:\n        spec:\n" + indent(body, "          ")
        )
    return manifest_header + (
        f"  selector:\n    matchLabels:\n      app: {name}\n"
        f"  template:\n    metadata:\n      labels:\n        app: {name}\n    spec:\n"
        + indent(body, "      ")
    )


def controls():
    fractional = container()
    integer = container(cpu_limit='"1000m"', cpu_request='"1.0"')
    sidecar = container("telemetry", cpu_request='"0.25"', cpu_limit="250m",
                        memory_limit="128Mi", memory_request="128Mi")
    selected_case = container(cpu_limit='"500m"', cpu_request="0.5", selected=True,
                              memory_limit="256Mi", memory_request='"268435456"')
    limit_only = container(cpu_request=None)
    fixtures = {
        "pod-equal-effective": manifest("pod-equal", [selected_case]),
        "deployment-fraction-over-one": manifest("deploy-fraction", [
            container(cpu_limit="1500m", cpu_request='"1.5"', selected=True)], kind="Deployment"),
        "cronjob-template": manifest("batch-fraction", [
            container(cpu_limit="250m", cpu_request='"0.25"', selected=True)], kind="CronJob"),
        "pod-minimum-millicore": manifest("pod-minimum", [
            container(cpu_limit='"1e-3"', cpu_request="1m", selected=True)]),
        "pod-complete-init-and-sidecar": manifest("pod-init-ok", [selected_case, sidecar],
            inits=[container("bootstrap", cpu_limit=1, cpu_request="1000m"),
                   container("runtime-sidecar", init_sidecar=True)]),
        "pod-named-container": manifest("pod-named-role", [integer, sidecar]),
        "pod-cpu-mismatch": manifest("pod-cpu-burst", [container(cpu_request="250m")]),
        "pod-memory-mismatch": manifest("pod-memory-burst", [container(memory_request="128Mi")]),
        "pod-incomplete-sidecar": manifest("pod-sidecar-burst", [fractional, container(
            "telemetry", cpu_request="200m", memory_request=None)]),
        "pod-incomplete-init": manifest("pod-init-burst", [fractional],
            inits=[container("bootstrap", resource_fields=False)]),
        "pod-limit-only": manifest("pod-admission-unknown", [limit_only]),
        "pod-memory-limit-only": manifest("pod-memory-admission", [container(memory_request=None)]),
        "pod-no-limits": manifest("pod-cpu-no-limit", [container(cpu_limit=None)]),
        "pod-best-effort": manifest("pod-best-effort", [container(resource_fields=False)]),
        "pod-service-admission": manifest("pod-limit-range", [limit_only]) + (
            "\n---\napiVersion: v1\nkind: LimitRange\nmetadata:\n  name: cpu-default\n"
            f"  namespace: {NAMESPACE}\nspec:\n  limits:\n"
            "    - type: Container\n      defaultRequest:\n        cpu: 200m\n"
        ),
        "pod-no-namespace": manifest("pod-namespace-unknown", [fractional], ns=None),
        "pod-excluded-namespace": manifest("pod-namespace-other", [fractional], ns="other"),
        "pod-unknown-os": manifest("pod-os-unknown", [fractional], os_name=None),
        "pod-windows": manifest("pod-win", [container(windows=True)], os_name="windows"),
        "pod-controller-kind-excluded": manifest("node-daemon", [fractional], kind="DaemonSet"),
        "pod-unrelated-api": manifest("pod-third-party", [fractional], kind="ThirdPartyWorker"),
        "pod-cpu-integer-decimal": manifest("pod-integer-decimal", [integer]),
        "pod-cpu-integer-scientific": manifest("pod-integer-science", [
            container(cpu_limit='"2e0"', cpu_request="2000m")]),
        "pod-cpu-integer-whole-two": manifest("pod-integer-twocore", [
            container(cpu_limit=2, cpu_request="2")]),
        "pod-invalid-quantity": manifest("pod-invalid-cpu", [
            container(cpu_limit='"INVALID"', cpu_request='"INVALID"')]),
        "pod-zero-not-guaranteed": manifest("pod-zero-cpu", [
            container(cpu_limit="0", cpu_request="0")]),
        "pod-level-resource-manager": manifest("pod-resource-pool", [fractional],
            extra='resources:\n  limits:\n    cpu: 4\n    memory: 512Mi\n'
                  '  requests:\n    cpu: 4\n    memory: 512Mi\n'),
        "pod-independent-nonroot": manifest("pod-policy-calibration",
            [container(cpu_limit="1", cpu_request="1", policy_control=True)]),
    }
    return fixtures


def marked_lines(contents, marker):
    return [line for line, text in enumerate(contents.splitlines(), 1) if marker in text]


def stage(repo, upstream):
    stem = f"yaml/kubernetes/best-practice/{PIN_ID}"
    definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
    assert re.search(rb"\bid:\s+" + PIN_ID.encode() + rb"\s", definition)
    pin_fixtures = []
    for suffix in (".test.yaml", ".fixed.test.yaml"):
        source = f"{stem}{suffix}"
        fixture = git(upstream, "show", f"{PIN}:{source}")
        raw = fixture.decode()
        positive = [i + 1 for i in marked_lines(raw, f"# ruleid: {PIN_ID}")]
        clean = [i + 1 for i in marked_lines(raw, f"# ok: {PIN_ID}")]
        assert positive == [33] and clean == [37, 67, 129]
        relative = f"pinned/{PIN_ID}{suffix}"
        write(repo, relative, fixture)
        pin_fixtures.append({"path": source, "sha256": digest(fixture), "target": relative,
                             "positive": positive, "clean": clean})
    pin = {"id": PIN_ID, "path": f"{stem}.yaml", "definition_sha256": digest(definition),
           "fixtures": pin_fixtures}
    expected, evidence, comparator, hashes = {}, {}, {}, {}
    for scope in ("prod", "dev"):
        for label, contents in controls().items():
            path = f"{scope}/{label}.yaml"
            data = contents.encode()
            hashes[path] = digest(data)
            write(repo, path, data)
            if scope == "prod" and (matches := marked_lines(contents, MARK)):
                expected[path] = matches
                evidence[path] = marked_lines(contents, LIMIT_MARK)
            if scope == "prod" and label == "pod-independent-nonroot":
                comparator[path] = marked_lines(contents, "runAsNonRoot: false")
    return pin, expected, evidence, comparator, hashes


def execute(cli, repo, out, base, label, scopes, expectations, companion, evidence, rule, selector):
    write(repo, ".autoreview/config.yaml",
          (json.dumps({"artifactChecks": scopes}) + "\n").encode())
    head = commit(repo, label)
    env = dict(os.environ, XDG_CACHE_HOME=str(out / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    report_path = out / "report.json"
    report_path.unlink(missing_ok=True)
    result = subprocess.run([cli, "diff", "--base", base, "--head", head, "--expected-head", head,
                             "--static-only", "--report-json", report_path], cwd=repo, env=env,
                            capture_output=True, timeout=45)
    assert report_path.is_file() and result.returncode in (0, 1), (label, result.returncode)
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not report.get("analysisCoverage"), (label, report.get("analysisCoverage"))
    hits, related = defaultdict(lambda: defaultdict(list)), {}
    for finding in report["findings"]:
        native = finding["source"].get("ruleId", "unknown")
        location = finding["location"]
        path = location["path"]
        hits[native][path].append(location["range"]["startLine"])
        if native == rule:
            related[path] = sorted({loc["range"]["startLine"]
                                    for loc in finding.get("relatedLocations") or [] if loc["path"] == path})
            assert set(evidence[path]).issubset(related[path]), (label, path, related[path])
    assert hits.get(rule, {}) == expectations, (label, hits.get(rule, {}), expectations)
    assert hits.get(NON_ROOT, {}) == companion, (label, hits.get(NON_ROOT, {}), companion)
    return {"label": label, "selector": selector, "base": base, "head": head, "coverage_skips": [],
            "exact_cpu": hits.get(rule, {}), "limit_evidence": related,
            "exact_comparator": hits.get(NON_ROOT, {}),
            "other_findings": {rid: {p: sorted(lines) for p, lines in paths.items()}
                               for rid, paths in hits.items() if rid not in (rule, NON_ROOT)}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--checkpoint", default=CHECKPOINT)
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--policy-key", default=POLICY)
    parser.add_argument("--rule", default=RULE)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    disable_git_maintenance()
    cli = args.cli.resolve(strict=True)
    cli_digest = digest(cli.read_bytes())
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    if not args.candidate:
        assert cli_digest == CLI_SHA
    with tempfile.TemporaryDirectory(prefix="k8s-static-cpu-controls-") as root:
        output = Path(root)
        repo = output / "fixtures"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture tree")
        pin, expected, evidence, comparator, hashes = stage(repo, args.upstream)
        comparator_scope = {"kubernetesRunAsNonRoot": ["prod/pod-independent-nonroot.yaml"]}
        cases = [
            ("all static rules, policies disabled", {}, {}, {}, None),
            ("exact nonroot comparator selected", comparator_scope, {}, comparator, NON_ROOT),
            ("exact nonroot comparator excluded", {"kubernetesRunAsNonRoot": ["other/**"]}, {}, {}, NON_ROOT),
            ("exact nonroot comparator disabled", {}, {}, {}, NON_ROOT),
        ]
        if args.candidate:
            scope = {"paths": ["prod/**"], "namespaces": [NAMESPACE],
                     "kinds": ["Pod", "Deployment", "CronJob"], "containers": ["worker"]}
            cases.extend([
                ("exact selected static CPU policy", {args.policy_key: [scope]}, expected, {}, args.rule),
                ("exact selected static CPU policy and independent comparator",
                 {args.policy_key: [scope], **comparator_scope}, expected, comparator, args.rule),
                ("exact static CPU policy disabled", {}, {}, {}, args.rule),
                ("exact static CPU owner path excluded",
                 {args.policy_key: [{**scope, "paths": ["other/**"]}]}, {}, {}, args.rule),
                ("exact static CPU namespace excluded",
                 {args.policy_key: [{**scope, "namespaces": ["other-namespace"]}]}, {}, {}, args.rule),
                ("exact static CPU workload kind excluded",
                 {args.policy_key: [{**scope, "kinds": ["StatefulSet"]}]}, {}, {}, args.rule),
                ("exact static CPU container excluded",
                 {args.policy_key: [{**scope, "containers": ["unselected"]}]}, {}, {}, args.rule),
            ])
        receipts = [execute(cli, repo, output, base, label, config, candidate, neighbor, evidence,
                            args.rule, selector)
                    for label, config, candidate, neighbor, selector in cases]
    receipt = {"source_checkout": args.checkpoint, "cli_sha256": cli_digest,
               "cli_archive_source": CHECKPOINT, "pin": PIN, "upstream": pin, "proposed_native": args.rule,
               "control_sha256": hashes, "proposed_cpu_spans": expected,
               "proposed_limit_evidence": evidence, "cases": receipts}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
