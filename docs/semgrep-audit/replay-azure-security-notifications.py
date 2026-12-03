"""Replay seven pinned Azure notification definitions and provider controls."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import runpy
import tempfile

RULE = "terraform-azure-security-notifications-policy"
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CONTACT = "azurerm_security_center_contact"
SQL_ALERT = "azurerm_mssql_server_security_alert_policy"
PROVIDER = "https://registry.terraform.io/providers/hashicorp/azurerm/5.14.0/docs/resources/"
PROVIDER_SQL_SOURCE = (
    "https://github.com/hashicorp/terraform-provider-azurerm/blob/v5.14.0/"
    "internal/services/mssql/mssql_server_security_alert_policy_resource.go#L117-L142"
)
PROVIDER_SQL_V4 = (
    "https://registry.terraform.io/providers/hashicorp/azurerm/4.64.0/docs/resources/"
    "mssql_server_security_alert_policy"
)
AZAPI_CONTACT = "https://learn.microsoft.com/azure/templates/microsoft.security/securitycontacts"

# category, upstream ID, resource, proposed typed check, positive resource lines,
# clean resource lines, proposed exact hit lines.
RAW = (
    ("best-practice", "azure-securitcenter-email-alert", CONTACT,
     "defenderAlertEmail", (3,), (8,), (3,)),
    ("best-practice", "azure-securitycenter-contact-emails", CONTACT,
     "defenderContactEmail", (3,), (11,), (3,)),
    ("best-practice", "azure-securitycenter-contact-phone", CONTACT,
     "defenderContactPhone", (3,), (8,), (3,)),
    ("best-practice", "azure-securitycenter-email-alert-admins", CONTACT,
     "defenderAdminNotifications", (3,), (9,), (5,)),
    ("best-practice", "azure-sqlserver-email-alerts-enabled", SQL_ALERT,
     "sqlAlertRecipients", (3,), (17,), (3,)),
    ("best-practice", "azure-sqlserver-email-alerts-toadmins-enabled", SQL_ALERT,
     "sqlAdminNotifications", (3,), (17,), (3,)),
    ("best-practice", "azure-sqlserver-threat-detection-types", SQL_ALERT,
     "sqlAllThreatCategories", (3,), (17,), (9,)),
)

FIXTURE_SEMANTICS = (
    "All contact pins omit the provider-required name and duplicate their logical "
    "resource label. Preserve the raw examples, and use independently named controls "
    "to establish provider shape. The email-setting positive is schema-incomplete by "
    "construction because AzureRM also requires a nonempty email argument.",
    "A typed contact's alert_notifications and alerts_to_admins booleans correspond "
    "to separate AzureRM settings. The older resource exposes no severity argument. "
    "The contact rule reports declared settings without claiming a deployed severity "
    "threshold, deliverability, recipient identity, or absence of alternative routing.",
    "The API-versioned AzAPI security contact has a distinct source, severity and "
    "role schema. Generic AzAPI resources remain outside this typed contract.",
    "For SQL, all three upstream checks require state Enabled. Report one shared "
    "disabled-state finding at the state field even when multiple checks select the "
    "same resource; evaluate the selected setting only with literal Enabled state.",
    "AzureRM v4 uses email_account_admins and v5 uses email_account_admins_enabled. "
    "The omitted values default to false in both. Preserve raw v4 evidence, verify "
    "current v5 explicitly, and treat mixed representations as indeterminate.",
    "SQL disabled_alerts is an optional set. The current provider sends no disabled "
    "list on creation for both an omitted set and an explicit empty set. Leave both "
    "quiet, report declared supported categories, and preserve computed sets as "
    "indeterminate. The upstream requires an explicitly written empty list.",
    "Email settings need a declared literal nonblank address or an unresolved value "
    "that could satisfy the policy. This check leaves organization address allowlists "
    "and message delivery to separate evidence.",
)


def render(kind, resource, lines, hit=False):
    header = f'resource "{kind}" "{resource}" {{'
    if hit:
        header += " # hit"
    return "\n".join((header, *(f"  {line}" for line in lines), "}", ""))


def contact(name, *, email='"soc@example.com"', phone=None, alert="true", admins="true",
            hit=False):
    settings = [
        f'name = "{name.replace("_", "-")}"',
        f"alert_notifications = {alert}",
        f"alerts_to_admins = {admins}",
    ]
    if email is not None:
        settings.append(f"email = {email}")
    if phone is not None:
        settings.append(f"phone = {phone}")
    return render(CONTACT, name, settings, hit)


def sql(name, *, state='"Enabled"', recipients=None, admins=None, legacy_admins=None,
        disabled=None, hit=False):
    settings = [
        'resource_group_name = "rg-application-data"',
        f'server_name = "{name.replace("_", "-")}"',
        f"state = {state}",
    ]
    if recipients is not None:
        settings.append(f"email_addresses = {recipients}")
    if admins is not None:
        settings.append(f"email_account_admins_enabled = {admins}")
    if legacy_admins is not None:
        settings.append(f"email_account_admins = {legacy_admins}")
    if disabled is not None:
        settings.append(f"disabled_alerts = {disabled}")
    return render(SQL_ALERT, name, settings, hit)


CONTROLS = {
    "defender-alert-email.tf": (CONTACT, ("defenderAlertEmail",), "\n".join((
        'variable "mail_opt_in" { type = bool }\n',
        contact("mail_disabled", alert="false # hit"),
        contact("mail_enabled", alert="true"),
        contact("mail_computed", alert="var.mail_opt_in"),
        render("azurerm_security_center_subscription_pricing", "unrelated",
               ('tier = "Free"', 'resource_type = "VirtualMachines"')),
    ))),
    "defender-contact-email.tf": (CONTACT, ("defenderContactEmail",), "\n".join((
        'variable "security_email" { type = string }\n',
        contact("binding_missing", email=None, hit=True),
        contact("address_configured", email='"security@example.com"'),
        contact("address_computed", email="var.security_email"),
    ))),
    "defender-contact-phone.tf": (CONTACT, ("defenderContactPhone",), "\n".join((
        'variable "security_phone" { type = string }\n',
        contact("phone_omitted", hit=True),
        contact("phone_configured", phone='"+1-202-555-0142"'),
        contact("phone_computed", phone="var.security_phone"),
    ))),
    "defender-admin-notifications.tf": (CONTACT, ("defenderAdminNotifications",), "\n".join((
        'variable "admin_opt_in" { type = bool }\n',
        contact("admins_disabled", admins="false # hit"),
        contact("admins_enabled", admins="true"),
        contact("admins_computed", admins="var.admin_opt_in"),
    ))),
    "sql-alert-recipients.tf": (SQL_ALERT, ("sqlAlertRecipients",), "\n".join((
        'variable "sql_contacts" { type = list(string) }\n',
        'variable "sql_contact" { type = string }\n',
        'variable "sql_state" { type = string }\n',
        sql("recipients_omitted", hit=True),
        sql("recipients_empty", recipients="[] # hit"),
        sql("recipients_configured", recipients='["security@example.com"]'),
        sql("recipients_computed", recipients="var.sql_contacts"),
        sql("recipient_computed", recipients="[var.sql_contact]"),
        sql("state_disabled", state='"Disabled" # hit',
            recipients='["security@example.com"]'),
        sql("state_computed", state="var.sql_state", recipients="[]"),
    ))),
    "sql-admin-notifications.tf": (SQL_ALERT, ("sqlAdminNotifications",), "\n".join((
        'variable "mail_admins" { type = bool }\n',
        sql("v5_admins_disabled", admins="false # hit"),
        sql("v5_admins_enabled", admins="true"),
        sql("v5_admins_computed", admins="var.mail_admins"),
        sql("provider_default_off", hit=True),
        sql("policy_disabled", state='"Disabled" # hit', admins="true"),
    ))),
    "sql-threat-categories.tf": (SQL_ALERT, ("sqlAllThreatCategories",), "\n".join((
        'variable "skip_alerts" { type = set(string) }\n',
        sql("some_categories_disabled", disabled='["Sql_Injection"] # hit'),
        sql("all_categories_explicit", disabled="[]"),
        sql("all_categories_default"),
        sql("categories_computed", disabled="var.skip_alerts"),
        sql("policy_disabled", state='"Disabled" # hit', disabled="[]"),
    ))),
    "sql-overlapping-alert-requirements.tf": (
        SQL_ALERT, ("sqlAlertRecipients", "sqlAdminNotifications", "sqlAllThreatCategories"),
        sql("one_finding_for_disabled_policy", state='"Disabled" # hit'),
    ),
}


def write_fixtures(repo, upstream, git):
    """Write exact pinned cases and replay scopes for a temporary fixture checkout."""
    from hashlib import sha256

    fixtures, scopes, expected = [], [], {}
    for category, rule, resource, check, positives, clean, hits in RAW:
        stem = f"terraform/azure/{category}/{rule}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert f"id: {rule}".encode() in definition
        lines = source.decode().splitlines()
        assert tuple(index + 1 for index, text in enumerate(lines, 1)
                     if text == f"# ruleid: {rule}") == positives
        assert tuple(index + 1 for index, text in enumerate(lines, 1)
                     if text == "# pass") == clean
        relative = f"prod/{rule}.tf"
        for environment in ("prod", "dev"):
            path = repo / environment / f"{rule}.tf"
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(source)
        fixtures.append({
            "upstream_id": rule,
            "upstream_definition": stem + ".yaml",
            "upstream_fixture": stem + ".tf",
            "definition_sha256": sha256(definition).hexdigest(),
            "fixture_sha256": sha256(source).hexdigest(),
            "pinned_positive_resources": positives,
            "pinned_clean_resources": clean,
            "snapshot_path": relative,
        })
        scopes.append({"paths": [relative], "resourceTypes": [resource], "checks": [check]})
        expected[relative] = list(hits)
    for name, (resource, checks, source) in CONTROLS.items():
        relative = f"prod/controls/{name}"
        path = repo / relative
        path.parent.mkdir(exist_ok=True)
        path.write_text(source)
        scopes.append({"paths": [relative], "resourceTypes": [resource], "checks": list(checks)})
        expected[relative] = [index for index, text in enumerate(source.splitlines(), 1)
                              if text.endswith("# hit")]
    return fixtures, scopes, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    shared = runpy.run_path(Path(__file__).with_name("replay-gke-operations-policy.py"))
    assert shared["PIN"] == PIN
    with tempfile.TemporaryDirectory(prefix="autoreview-azure-security-notifications-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        shared["git"](repo, "init", "-q")
        base = shared["commit"](repo, "Empty base")
        fixtures, scopes, expected = write_fixtures(repo, args.upstream, shared["git"])
        controls = {path: lines for path, lines in expected.items() if path.startswith("prod/controls/")}
        expected = {path: lines for path, lines in expected.items() if lines}
        cases = []
        for label, active, wanted in shared["scoped_cases"](scopes, expected):
            case = shared["replay"](
                args.cli, repo, output, base, label, active,
                policy="azureSecurityNotifications", rule=RULE,
            )
            assert case["exact_native_hits"] == wanted, (case, wanted)
            cases.append(case)
    with args.cli.open("rb") as cli:
        digest = file_digest(cli, "sha256").hexdigest()
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": digest,
        "native_rule_id": RULE,
        "pinned_fixtures": fixtures,
        "supplementary_controls": controls,
        "fixture_semantics": FIXTURE_SEMANTICS,
        "provider_references": [PROVIDER, PROVIDER_SQL_SOURCE, PROVIDER_SQL_V4, AZAPI_CONTACT],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
