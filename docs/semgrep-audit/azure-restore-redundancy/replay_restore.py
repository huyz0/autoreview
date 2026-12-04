"""Replay Azure geo-backup pins, restore inheritance, and Terraform ownership controls."""

import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))

from matrix import BACKUPS, INPUTS, MYSQL, PG, RAW, server  # noqa: E402
from replay import PIN, commit, configure, digest, git, run, write  # noqa: E402

CHECKPOINT = "8907ac6244a424b12628b6ee2db5d8cb556243d1"
ARCHIVE = "9e4a4035a373d37ab64154f3b1f93b6469e7da3a"
ARCHIVE_SHA = "dac33c0cbe0833952b64644870c12e702da538ae16b991f9f64a60bfdbbb852d"
KINDS = [MYSQL, PG]
VERSIONS = {MYSQL: "8.4", PG: "16"}
EXTRA_INPUTS = INPUTS + 'variable "restore_time" { type = string }\nvariable "restore_mode" { type = string }\n'
MODES = {"pitr": "PointInTimeRestore", "geo": "GeoRestore", "replica": "Replica"}


def append(body, fields):
    return body.removesuffix("}\n") + fields + "}\n"


def full_server(kind, geo, mode="Default", label="selected"):
    output = server(kind, VERSIONS[kind], geo=geo, name=label)
    return output.replace('create_mode         = "Default"', f"create_mode         = {mode}") if mode != "Default" else output


def linked(kind, style="pitr", geo=None, reference=None):
    output = server(kind, VERSIONS[kind], geo=geo, name="restored", mode=MODES[style])
    if reference is not None:
        output = output.replace(f"{kind}.fixture.id", reference)
    if style == "pitr":
        output = append(output, "  point_in_time_restore_time_in_utc = var.restore_time\n")
    elif style == "geo":
        output = output.replace('"eastus2"', '"centralus"')
    if style == "geo" and kind == PG:
        output = append(output, "  point_in_time_restore_time_in_utc = var.restore_time\n")
    return output


def linked_json(kind):
    data = {
        "name": "audit-paired-source-db",
        "resource_group_name": "\x24{var.resource_group_name}",
        "location": "eastus2",
        "create_mode": "PointInTimeRestore",
        "source_server_id": "\x24{" + kind + ".fixture.id}",
        "point_in_time_restore_time_in_utc": "\x24{var.restore_time}",
    }
    return json.dumps({"resource": {kind: {"restored": data}}}, indent=2) + "\n"


def field_line(text):
    return next(i for i, line in enumerate(text.splitlines(), 1) if "geo_redundant_backup_enabled =" in line)


def controls_for(kind):
    on = server(kind, VERSIONS[kind], geo=True)
    off = server(kind, VERSIONS[kind], geo=False)
    absent = server(kind, VERSIONS[kind], geo=None)
    owned = full_server(kind, False)
    default_names = {
        "default-owned-false": (owned, field_line(owned), field_line(owned)),
        "null-geo": (full_server(kind, "null"), None, field_line(full_server(kind, "null"))),
        "null-mode": (full_server(kind, False, "null"), None, field_line(full_server(kind, False, "null"))),
        "null-mode-omitted-geo": (full_server(kind, None, "null"), None, 1),
        "default-delegated": (append(owned, "  lifecycle { ignore_changes = [geo_redundant_backup_enabled] }\n"),
                              field_line(owned), None),
        "default-ignore-all": (append(owned, "  lifecycle { ignore_changes = all }\n"), field_line(owned), None),
        "default-ignore-tags": (append(owned, "  lifecycle { ignore_changes = [tags] }\n"),
                                field_line(owned), field_line(owned)),
        "default-ignore-own-omission": (append(full_server(kind, None),
                                             "  lifecycle { ignore_changes = [geo_redundant_backup_enabled] }\n"),
                                        1, None),
        "default-unresolved-mode": (full_server(kind, False, "var.restore_mode"), None, None),
    }
    for name, (source, current, direct) in default_names.items():
        yield name, {"target.tf": source}, "target.tf", current, direct, None
    target = linked(kind)
    alternate = PG if kind == MYSQL else MYSQL
    restore_names = {
        "pitr-known-local-off": ({"source.tf": off, "target.tf": target}, 1),
        "pitr-known-local-default": ({"source.tf": absent, "target.tf": target}, 1),
        "pitr-known-local-on": ({"source.tf": on, "target.tf": target}, None),
        "pitr-unresolved-source-flag": ({"source.tf": server(kind, VERSIONS[kind], geo="var.geo_enabled"),
                                       "target.tf": target}, None),
        "pitr-source-delegation": ({"source.tf": append(off,
            "  lifecycle { ignore_changes = [geo_redundant_backup_enabled] }\n"), "target.tf": target}, None),
        "pitr-overridden-source": ({"source.tf": off, "source_override.tf": on, "target.tf": target}, None),
        "pitr-ambiguous-source": ({"source.tf": off, "other.tf": on, "target.tf": target}, None),
        "pitr-unresolved-source-ID": ({"target.tf": linked(kind, reference="var.external_server_id")}, None),
        "pitr-other-engine": ({"source.tf": server(alternate, VERSIONS[alternate], geo=False),
            "target.tf": linked(kind, reference=f"{alternate}.fixture.id")}, None),
        "pitr-source-is-replica": ({"source.tf": server(kind, VERSIONS[kind], mode="Replica", geo=None).replace(
            f"{kind}.fixture.id", "var.external_server_id"),
            "target.tf": target}, None),
        "pitr-target-conflicting-option": ({"source.tf": on, "target.tf": linked(kind, geo=False)}, None),
        "pitr-target-delegated": ({"source.tf": off, "target.tf": append(
            target, "  lifecycle { ignore_changes = [geo_redundant_backup_enabled] }\n")}, None),
        "geo-outage-local-fallback": ({"source.tf": on, "target.tf": linked(kind, style="geo", geo=False)}, None),
        "geo-genuine-geo-target": ({"source.tf": on, "target.tf": linked(kind, style="geo", geo=True)}, None),
        "replica-source-local-only": ({"source.tf": off, "target.tf": linked(kind, style="replica")}, None),
        "replica-source-geo": ({"source.tf": on, "target.tf": linked(kind, style="replica")}, None),
    }
    for name, (files, proposed) in restore_names.items():
        yield name, files, "target.tf", None, None, proposed
    json_body = linked_json(kind)
    where = next(i for i, line in enumerate(json_body.splitlines(), 1) if '"restored":' in line)
    yield "pitr-hcl-owner-json-target", {"source.tf": off, "target.tf.json": json_body}, "target.tf.json", None, None, where


def stage(repo, upstream):
    pins = []
    for origin, positive, clean in RAW:
        if not origin.endswith("-geo-backup-enabled"):
            continue
        path = f"terraform/azure/{origin}"
        spec = Path(origin).name
        fixture = git(upstream, "show", f"{PIN}:{path}.tf")
        definition = git(upstream, "show", f"{PIN}:{path}.yaml")
        lines = fixture.decode().splitlines()
        assert tuple(i + 1 for i, line in enumerate(lines, 1) if f"ruleid: {spec}" in line) == positive
        assert tuple(i + 1 for i, line in enumerate(lines, 1) if line == "# pass") == clean
        assert any(line.strip() == f"- id: {spec}" for line in definition.decode().splitlines())
        staged = f"pinned/{spec}/main.tf"
        write(repo, staged, fixture)
        pins.append({"id": spec, "definition": f"{path}.yaml", "fixture": f"{path}.tf",
                     "def_sha256": digest(definition), "fixture_sha256": digest(fixture),
                     "replay_path": staged, "positive_lines": positive, "clean_lines": clean})
    current = {"pinned/azure-postgresql-flexi-server-geo-backup-enabled/main.tf": [35, 44]}
    direct, inherited, manifests = {}, {}, {}
    for scope in ("prod", "dev"):
        for engine, kind in (("mysql", MYSQL), ("postgres", PG)):
            for label, files, target, baseline, author, restore in controls_for(kind):
                folder = f"{scope}/{engine}/{label}"
                for name, body in files.items():
                    path = f"{folder}/{name}"
                    encoded = body.encode()
                    write(repo, path, encoded)
                    manifests[path] = digest(encoded)
                write(repo, f"{folder}/variables.tf", EXTRA_INPUTS.encode())
                path = f"{folder}/{target}"
                if scope == "prod" and baseline:
                    current[path] = [baseline]
                if scope == "prod" and author:
                    direct[path] = [author]
                if scope == "prod" and restore:
                    inherited[path] = [restore]
    return pins, manifests, current, direct, inherited


def check(cli, repo, output, base, label, scopes, expected, selector=BACKUPS):
    configure(repo, "databaseBackups", scopes)
    capture = run(cli, repo, output, base, label, selector)
    assert not capture["analysis_coverage"], (label, capture["analysis_coverage"])
    report = json.loads((output / "report.json").read_bytes())
    assert report["target"]["commits"] == {"head": capture["fixture_head"], "base": base}
    actual = capture["native_hits"].get(BACKUPS, {})
    assert actual == expected, (label, actual, expected)
    capture["fixture_base"] = base
    return capture


def selected(paths, kinds=KINDS):
    return [{"paths": paths, "resourceTypes": kinds}]


def unchanged(cli, output, enable_inheritance):
    records = []
    for kind in KINDS:
        off = server(kind, VERSIONS[kind], geo=False)
        on = server(kind, VERSIONS[kind], geo=True)
        target = linked(kind)
        for label, source, changed, other, positive in (
            ("changed target, unchanged local source", off, "target", None, True),
            ("changed target, unchanged geo source", on, "target", None, False),
            ("changed source, unchanged selected target", on, "source", None, True),
            ("changed target, unchanged Terraform override", off, "target", on, False),
        ):
            repo = Path(tempfile.mkdtemp(prefix="owner-update-", dir=output))
            git(repo, "init", "-q")
            policy = selected(["target.tf"], [kind])
            configure(repo, "databaseBackups", policy)
            write(repo, "source.tf", source.encode())
            write(repo, "target.tf", target.encode())
            write(repo, "variables.tf", EXTRA_INPUTS.encode())
            if other:
                write(repo, "source_override.tf", other.encode())
            base = commit(repo, "Already managed restore fixture")
            if changed == "source":
                write(repo, "source.tf", off.encode())
            else:
                write(repo, "target.tf", append(target, '  tags = { evidence = "change" }\n').encode())
            would_report = {"target.tf": [1]} if positive else {}
            case = check(cli, repo, output, base, f"{kind}: {label}", policy,
                         would_report if enable_inheritance else {})
            case["proposed_inherited_findings"] = would_report
            records.append(case)
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--checkpoint", default=CHECKPOINT)
    parser.add_argument("--candidate", choices=("direct", "inheritance", "both"))
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    archive_digest = digest(cli.read_bytes())
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    if args.candidate is None:
        assert archive_digest == ARCHIVE_SHA
    with tempfile.TemporaryDirectory(prefix="azure-restore-owner-") as temp:
        output = Path(temp)
        repo = output / "all"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty control base")
        pins, controls, current, direct, inherited = stage(repo, args.upstream)
        direct_change = args.candidate in ("direct", "both")
        inheritance_change = args.candidate in ("inheritance", "both")
        direct_change = direct | {p: locs for p, locs in current.items() if p.startswith("pinned/")} if direct_change else current
        proposed = direct_change | inherited if inheritance_change else direct_change
        configure_scope = selected(["pinned/**", "prod/**/target.tf", "prod/**/target.tf.json"])
        cases = [
            check(cli, repo, output, base, "all native rules, policies off", [], {}, None),
            check(cli, repo, output, base, "exact database backup, selected target", configure_scope, proposed),
            check(cli, repo, output, base, "exact database backup, excluded path", selected(["other/**"]), {}),
            check(cli, repo, output, base, "exact database backup, excluded kind",
                  selected(["prod/**"], ["azurerm_mysql_server"]), {}),
        ]
        cases.extend(unchanged(cli, output, inheritance_change))
    receipt = {"checkout": args.checkpoint, "archive_cli_source": ARCHIVE, "cli_sha256": archive_digest,
               "pin": PIN, "mode": args.candidate or "baseline", "pins": pins, "control_files": controls,
               "existing_policy_locations": current, "proposed_direct_locations": direct,
               "proposed_inherited_locations": inherited, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
