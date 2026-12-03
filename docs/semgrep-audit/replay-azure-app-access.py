"""Replay six Azure App Service and Function App access declarations."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "terraform-azure-app-service-requirements"
POLICY = "azureAppServiceRequirements"
APP = "azurerm_app_service"
FUNCTION = "azurerm_function_app"
WEB = "azurerm_linux_web_app"
LINUX_FUNCTION = "azurerm_linux_function_app"
SHARED = runpy.run_path(str(Path(__file__).with_name("replay-gke-operations-policy.py")))
git, commit, write, replay = (SHARED[name] for name in ("git", "commit", "write", "replay"))

# Pinned path, native scope, upstream positive/clean anchors, native anchors.
RAW = (
    ("appservice/azure-appservice-auth", APP, ("platformAuthentication",), (3,), (11,), (3,)),
    ("azure-functionapps-enable-auth", FUNCTION, ("platformAuthentication",),
     (3, 14), (27,), (3, 22)),
    ("appservice/azure-appservice-identity", APP, ("managedIdentity", "clientCertificate"),
     (3,), (11,), (3, 3)),
    ("appservice/azure-appservice-identityprovider-enabled", APP, ("systemAssignedIdentity",),
     (3,), (26,), (3,)),
    ("appservice/azure-appservice-disallowed-cors", APP, ("restrictedCorsOrigins",),
     (13,), (29, 55), (13,)),
    ("azure-functionapp-disallow-cors", FUNCTION, ("restrictedCorsOrigins",),
     (12,), (18, 33), (12,)),
)

PLAN = 'variable "service_plan_id" { type = string }\n'
IDENTITY = 'variable "identity_id" { type = string }\n'
STORAGE = '''variable "storage_account_name" { type = string }
variable "storage_access_key" {
  type      = string
  sensitive = true
}
'''
AUTH_INPUTS = '''variable "client_id" { type = string }
variable "tenant_id" { type = string }
'''
ENABLED_AUTH = '''  auth_settings_v2 {
    auth_enabled           = true
    require_authentication = true
    unauthenticated_action = "Return401"
    active_directory_v2 {
      client_id            = var.client_id
      tenant_auth_endpoint = "https://login.microsoftonline.com/${var.tenant_id}/v2.0"
    }
  }'''


def app(kind, label, *, settings="", site="  site_config {}", marker=""):
    storage = ""
    if kind == LINUX_FUNCTION:
        storage = """
  storage_account_name       = var.storage_account_name
  storage_account_access_key = var.storage_access_key"""
    return f'''resource "{kind}" "{label}" {{{marker}
  name                = "{label.replace("_", "-")}"
  resource_group_name = "example-service-group"
  location            = "West Europe"
  service_plan_id     = var.service_plan_id{storage}
{settings}
{site}
}}
'''


def cors(origins, marker=""):
    return f'''  site_config {{
    cors {{
      allowed_origins     = {origins}{marker}
      support_credentials = false
    }}
  }}'''


CONTROLS = {
    "web-authentication.tf": (WEB, ("platformAuthentication",), "\n".join((
        PLAN, AUTH_INPUTS, 'variable "auth_state" { type = bool }\n',
        app(WEB, "auth_omitted", marker=" # hit"),
        app(WEB, "auth_disabled", settings='''  auth_settings_v2 {
    auth_enabled = false # hit
  }'''),
        app(WEB, "auth_enabled", settings=ENABLED_AUTH),
        app(WEB, "app_authorization", settings=ENABLED_AUTH.replace(
            'require_authentication = true\n    unauthenticated_action = "Return401"',
            'require_authentication = false')),
        app(WEB, "auth_computed", settings='''  auth_settings_v2 {
    auth_enabled = var.auth_state
  }'''),
    ))),
    "function-authentication.tf": (LINUX_FUNCTION, ("platformAuthentication",), "\n".join((
        PLAN, AUTH_INPUTS, STORAGE,
        app(LINUX_FUNCTION, "auth_omitted", marker=" # hit"),
        app(LINUX_FUNCTION, "auth_enabled", settings=ENABLED_AUTH),
    ))),
    "system-identity.tf": (WEB, ("systemAssignedIdentity",), "\n".join((
        PLAN, IDENTITY,
        app(WEB, "identity_omitted", marker=" # hit"),
        app(WEB, "user_assigned_only", settings='''  identity {
    type         = "UserAssigned" # hit
    identity_ids = [var.identity_id]
  }'''),
        app(WEB, "system_assigned", settings='  identity { type = "SystemAssigned" }'),
        app(WEB, "combined_identities", settings='''  identity {
    type         = "SystemAssigned, UserAssigned"
    identity_ids = [var.identity_id]
  }'''),
    ))),
    "identity-and-client-certificates.tf": (WEB, ("managedIdentity", "clientCertificate"), "\n".join((
        PLAN, IDENTITY,
        app(WEB, "optional_certificate", settings='''  client_certificate_enabled = true
  client_certificate_mode    = "OptionalInteractiveUser" # hit
  identity {
    type         = "UserAssigned"
    identity_ids = [var.identity_id]
  }'''),
        app(WEB, "required_certificate", settings='''  client_certificate_enabled = true
  client_certificate_mode    = "Required"
  identity {
    type         = "UserAssigned"
    identity_ids = [var.identity_id]
  }'''),
    ))),
    "web-cors.tf": (WEB, ("restrictedCorsOrigins",), "\n".join((
        PLAN,
        app(WEB, "all_origins", site=cors('["*"]', " # hit")),
        app(WEB, "domain_wildcard", site=cors('["https://*.example.com"]')),
        app(WEB, "cors_omitted"),
        '''data "azurerm_linux_web_app" "external" {
  name                = "external"
  resource_group_name = "example-service-group"
}
''',
    ))),
    "function-cors.tf": (LINUX_FUNCTION, ("restrictedCorsOrigins",), "\n".join((
        PLAN, STORAGE, 'variable "configured_origins" { type = set(string) }\n',
        app(LINUX_FUNCTION, "all_origins", site=cors('toset(["*"])', " # hit")),
        app(LINUX_FUNCTION, "named_origin", site=cors('["https://client.example.com"]')),
        app(LINUX_FUNCTION, "computed_origins", site=cors("var.configured_origins")),
    ))),
}


def stage(repo, upstream):
    fixtures, scopes, expected = [], [], {}
    for stem, kind, checks, positive, clean, hits in RAW:
        rule = stem.rsplit("/", 1)[-1]
        upstream_stem = f"terraform/azure/security/{stem}"
        definition = git(upstream, "show", f"{PIN}:{upstream_stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{upstream_stem}.tf")
        markers = tuple(line + 1 for line, text in enumerate(source.decode().splitlines(), 1)
                        if text.strip() == f"# ruleid: {rule}")
        assert markers == positive and f"id: {rule}".encode() in definition, rule
        path = f"prod/{rule}.tf"
        write(repo, path, source)
        write(repo, f"dev/{rule}.tf", source)
        scopes.append({"paths": [path], "resourceTypes": [kind], "checks": list(checks)})
        expected[path] = list(hits)
        fixtures.append({
            "upstream_id": rule,
            "upstream_definition": upstream_stem + ".yaml",
            "upstream_fixture": upstream_stem + ".tf",
            "definition_sha256": hashlib.sha256(definition).hexdigest(),
            "fixture_sha256": hashlib.sha256(source).hexdigest(),
            "pinned_positives": positive,
            "pinned_clean_controls": clean,
        })
    for name, (kind, checks, source) in CONTROLS.items():
        path = f"prod/controls/{name}"
        write(repo, path, source.encode())
        scopes.append({"paths": [path], "resourceTypes": [kind], "checks": list(checks)})
        expected[path] = [line for line, text in enumerate(source.splitlines(), 1)
                          if text.endswith("# hit")]
    return fixtures, scopes, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-azure-app-access-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        fixtures, scopes, expected = stage(repo, args.upstream)
        cases = []
        for label, selected, hits in (
            ("policy off", [], {}),
            ("matching policy", scopes, expected),
            ("nonmatching path", [{**scope, "paths": ["stage/**"]} for scope in scopes], {}),
            ("different resource", [{**scope, "resourceTypes": ["azurerm_service_plan"]}
                                    for scope in scopes], {}),
            ("resource type omitted", [{key: value for key, value in scope.items()
                                        if key != "resourceTypes"} for scope in scopes], expected),
        ):
            case = replay(args.cli, repo, output, base, label, selected, policy=POLICY, rule=RULE)
            assert case["exact_native_hits"] == hits, (case, hits)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "native_rule_id": RULE,
        "pinned_fixtures": fixtures,
        "precise_native_locations": expected,
        "fixture_semantics": [
            (
                "AzureRM 4 removed the generic App Service and Function App resource aliases. "
                "Raw pins preserve the old spelling and modern controls use current Linux types."
            ),
            (
                "PlatformAuthentication checks enablement, independently of request-level "
                "authorization. The combined identity/certificate pin requires both existing "
                "checks. OptionalInteractiveUser allows requests without a client certificate."
            ),
            (
                "SystemAssignedIdentity accepts the combined system/user mode as well as "
                "system-only. Configured variables remain unresolved."
            ),
            (
                "RestrictedCorsOrigins reports a literal universal wildcard in the typed CORS "
                "site configuration. Domain-limited wildcards, default CORS, and unresolved "
                "collections do not prove a universal wildcard. Intentional public CORS can be "
                "kept outside the selected repository paths."
            ),
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
