"""Assert exact classic Service Fabric rule behavior against an integrated test-built CLI."""

import argparse
import json
from pathlib import Path
import tempfile

from matrix import CLASSIC, CLIENT, COMMON_INPUTS, ENTRA, FIREWALL, classic, protection
from replay import PIN, commit, git, run, sha, stage, write

TRANSPORT = "terraform-azure-service-fabric-weak-cluster-protection"
DEPLOYMENT = "terraform-azure-deployment-requirements"
CHECK = "serviceFabricEntraAuthentication"


def additional_controls(repo):
    wrong_map = """  fabric_settings {
    name = "Security"
    parameters = { name = "ClusterProtectionLevel", value = "Sign" }
  }
"""
    wrong_list = """  fabric_settings {
    name = "Security"
    parameters = [{ name = "ClusterProtectionLevel", value = "Sign" }]
  }
"""
    computed = """  fabric_settings {
    name = "Security"
    parameters = var.fabric_parameters
  }
"""
    dynamic = """  dynamic "fabric_settings" {
    for_each = var.manage_entra ? [1] : []
    content {
      name = "Security"
      parameters = { ClusterProtectionLevel = "EncryptAndSign" }
    }
  }
"""
    weak = protection('"Sign"')
    no_certificate = classic(ENTRA + weak).replace(
        '  certificate {\n    thumbprint      = var.cluster_certificate_thumbprint\n'
        '    x509_store_name = "My"\n  }\n', ""
    )
    managed_weak = "resource \"azurerm_service_fabric_managed_cluster\""
    controls = {
        "wrong-map": classic(ENTRA + wrong_map),
        "wrong-list": classic(ENTRA + wrong_list),
        "mixed-arm-map": classic(ENTRA + wrong_map.replace(
            'name = "ClusterProtectionLevel", value = "Sign"',
            'name = "ClusterProtectionLevel", value = "Sign", ClusterProtectionLevel = "Sign"')),
        "computed-map": classic(ENTRA + computed),
        "dynamic-section": classic(ENTRA + weak + dynamic),
        "duplicate-section": classic(ENTRA + weak + protection('"EncryptAndSign"')),
        "case-duplicate-section": classic(ENTRA + weak + protection('"EncryptAndSign"', '"security"')),
        "duplicate-parameter": classic(ENTRA + weak.replace(
            'ClusterProtectionLevel = "Sign"',
            'ClusterProtectionLevel = "Sign"\n      clusterprotectionlevel = "EncryptAndSign"')),
        "competing-credential": classic(ENTRA + weak.replace(
            'ClusterProtectionLevel = "Sign"',
            'ClusterProtectionLevel = "Sign"\n      ClusterCredentialType = "None"')),
        "missing-certificate": no_certificate,
        "counted": classic(CLIENT + weak).replace('  vm_image', '  count = 0\n  vm_image'),
        "uncertain-endpoint": classic(CLIENT).replace(
            '"https://audit-classic-cluster.westus2.cloudapp.azure.com:19080"', 'var.management_endpoint'),
        "malformed-entra": classic(CLIENT + '  azure_active_directory {}\n'),
        "single-node": classic(ENTRA + weak).replace("instance_count       = 3", "instance_count       = 1"),
        "cross-kind-same-fields": classic(ENTRA + weak).replace(f'resource "{CLASSIC}"', managed_weak),
    }
    define_more = COMMON_INPUTS + ('variable "fabric_parameters" { type = map(string) }\n'
                                   'variable "management_endpoint" { type = string }\n')
    overlays = {}
    for name, file in controls.items():
        folder = f"prod/fabric/edge-{name}"
        write(repo, f"{folder}/variables.tf", define_more.encode())
        path = f"{folder}/main.tf"
        data = file.encode()
        overlays[path] = sha(data)
        write(repo, path, data)

    json_cluster = {
        "name": "audit-classic-json",
        "resource_group_name": "rg-service-fabric",
        "location": "westus2",
        "reliability_level": "Bronze",
        "upgrade_mode": "Automatic",
        "vm_image": "Windows",
        "management_endpoint": "https://audit-classic-json.westus2.cloudapp.azure.com:19080",
        "certificate_common_names": [{
            "x509_store_name": "My",
            "common_names": [{"certificate_common_name": "audit-classic-json.example.com"}],
        }],
        "client_certificate_common_name": [{"common_name": "release.example.com", "is_admin": False}],
        "node_type": [{"name": "primary", "instance_count": 3, "is_primary": True,
                       "client_endpoint_port": 19000, "http_endpoint_port": 19080}],
        "fabric_settings": [{"name": "Security", "parameters": {"ClusterProtectionLevel": "Sign"}}],
    }
    path = "prod/fabric/json-certificate-only/main.tf.json"
    json_text = json.dumps({"resource": {CLASSIC: {"cluster": json_cluster}}}, indent=2) + "\n"
    write(repo, path, json_text.encode())
    overlays[path] = sha(json_text.encode())
    lines = json_text.splitlines()
    transport = next(i for i, line in enumerate(lines, 1) if '"ClusterProtectionLevel":' in line)
    auth = next(i for i, line in enumerate(lines, 1) if '"cluster":' in line)
    return overlays, {path: [transport]}, {path: [auth]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--expected-checkpoint", required=True)
    parser.add_argument("--check", default=CHECK)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    checkpoint = git(args.checkout, "rev-parse", "HEAD").decode().strip()
    assert checkpoint == args.expected_checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    cli = args.cli.resolve(strict=True)
    digest = sha(cli.read_bytes())
    with tempfile.TemporaryDirectory(prefix="azure-fabric-candidate-") as folder:
        temporary = Path(folder)
        repo = temporary / "fixture"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pins, controls, baseline_firewall = stage(repo, args.upstream)
        overlays, transport, auth = additional_controls(repo)
        for path, info in controls.items():
            if anchors := info["proposed_anchors"].get("transport"):
                transport[path] = anchors
            if anchors := info["proposed_anchors"].get("aad"):
                auth[path] = anchors
        selected = {"paths": ["prod/fabric/**"], "resourceTypes": [CLASSIC], "checks": [args.check]}
        cases = []
        for label, settings, selector, expected_auth in (
            ("exact automatic transport, Azure policy off", [], TRANSPORT, {}),
            ("exact gated Entra, Azure policy on", [selected], DEPLOYMENT, auth),
            ("exact gated Entra, Azure policy off", [], DEPLOYMENT, {}),
            ("exact gated Entra, selected path excluded",
             [{**selected, "paths": ["excluded/**"]}], DEPLOYMENT, {}),
            ("exact gated Entra, other resource kind",
             [{**selected, "resourceTypes": ["azurerm_api_management"]}], DEPLOYMENT, {}),
        ):
            policies = {"azureDeploymentRequirements": settings} if settings else {}
            case = run(cli, temporary, repo, base, label, policies, selector)
            results = case["hits"]
            assert results.get(TRANSPORT, {}) == transport, (label, results.get(TRANSPORT, {}), transport)
            assert results.get(DEPLOYMENT, {}) == expected_auth, (label, results.get(DEPLOYMENT, {}), expected_auth)
            assert results.get(FIREWALL, {}) == baseline_firewall, (label, results.get(FIREWALL, {}))
            cases.append(case)
    receipt = {"source_checkpoint": checkpoint, "cli_sha256": digest, "semgrep_pin": PIN,
               "pinned_fixtures": pins, "control_fixtures": controls,
               "additional_controls": overlays, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
