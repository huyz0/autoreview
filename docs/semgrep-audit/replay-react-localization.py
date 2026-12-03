"""Replay five pinned React localization definitions using exact native rule IDs.

Run with ast-grep on PATH and AUTOREVIEW_TYPESCRIPT_MODULE configured for
the test-built CLI's unrelated static JavaScript and TypeScript checks.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "typescript/react/portability/i18next"
KEY_RULE = "react-i18next-key-format"
TEXT_RULE = "react-unlocalized-user-text"
KEY_CHECK = "i18nextKeyFormat"
TEXT_CHECK = "unlocalizedUserText"

FIXTURES = (
    ("i18next-key-format", KEY_RULE,
     ("import i18next, { t } from 'i18next';",),
     (2, 5, 9, 12, 16, 20, 23, 25, 29, 33, 37, 40, 43, 46, 49, 61, 68, 74)),
    ("jsx-label-not-i18n", TEXT_RULE, ("import { TextField, Tab } from '@mui/material';",), (4, 12)),
    ("jsx-not-internationalized", TEXT_RULE, (), (13,)),
    ("mui-snackbar-message", TEXT_RULE, ("import { enqueueSnackbar } from 'notistack';",), (2,)),
    ("useselect-label-not-i18n", TEXT_RULE, ("import { useSelect } from './useSelect';",), (6,)),
)


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, relative, data):
    target = repo / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write_fixtures(repo, upstream):
    evidence, expected = [], {KEY_RULE: {}, TEXT_RULE: {}}
    for upstream_id, native_id, imports, anchors in FIXTURES:
        definition = f"{SOURCE}/{upstream_id}.yaml"
        source = f"{SOURCE}/{upstream_id}.tsx"
        rule = git(upstream, "show", f"{PIN}:{definition}")
        raw = git(upstream, "show", f"{PIN}:{source}")
        assert f"id: {upstream_id}".encode() in rule
        labels = [line for line in raw.decode().splitlines() if f"ruleid: {upstream_id}" in line]
        assert len(labels) == len(anchors), source
        group = "keys" if native_id == KEY_RULE else "text"
        basename = Path(source).name
        raw_path = f"app/{group}/raw/{basename}"
        write(repo, raw_path, raw)
        replay_path = raw_path
        if imports:
            replay_path = f"app/{group}/bound/{basename}"
            data = ("\n".join(imports) + "\n").encode() + raw
            write(repo, replay_path, data)
        else:
            data = raw
        native_lines = [line + len(imports) for line in anchors]
        expected[native_id][replay_path] = native_lines
        evidence.append({
            "upstream_definition": definition,
            "upstream_fixture": source,
            "upstream_rule_id": upstream_id,
            "definition_sha256": hashlib.sha256(rule).hexdigest(),
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "raw_path": raw_path,
            "raw_expected_native_lines": [] if imports else list(anchors),
            "replay_path": replay_path,
            "prepended_imports": list(imports),
            "replay_sha256": hashlib.sha256(data).hexdigest(),
            "native_rule_id": native_id,
            "native_lines": native_lines,
        })

    key_control = "app/keys/controls/api-bindings.ts"
    write(repo, key_control, b"""import engine from 'i18next';
import { useTranslation } from 'react-i18next';
const { t: translate } = useTranslation();
translate('invalidAlias');
translate('checkout.cart.confirm', { count: 1 });
engine.t([`checkout.cart.error.${error}`, 'checkout.cart.generic']);
translate([`error.${error}`, 'checkout.cart.generic']);
engine.t([`checkout.cart.error.${error}`, 'generic']);
engine.t(runtimeKey);
const client = { t: (value: string) => value };
client.t('unrelatedKey');
function local() {
  const t = (value: string) => value;
  return t('localPlaceholder');
}
""")
    expected[KEY_RULE][key_control] = [4, 7, 8]

    text_control = "app/text/controls/visible-surfaces.tsx"
    write(repo, text_control, b"""import { TextField as Field, Tab } from '@mui/material';
import { Trans, useTranslation } from 'react-i18next';
import { enqueueSnackbar as notify } from 'notistack';
import { useSelect as choose } from './useSelect';
import { useSelect } from './otherSelect';
const { t: translate } = useTranslation();
export const localize = () => <>
  <Field label="Delivery instructions" />
  <Tab label={translate('checkout.cart.confirm')} />
  <Field label={label} />
  <Field label="30%" />
  <Field label="HTTP" />
  <Other label="Internal display name" />
  <section>Shipping options</section>
  <section>{translate('checkout.cart.instructions')}</section>
  <section>{technicalLabel}</section>
  <section>HTTPS</section>
  <section>SHA-256</section>
  <section>v2.1.0</section>
  <section>checkout.cart.instructions</section>
  <section>   </section>
  <Trans i18nKey="checkout.cart.tip">Translation default <em>with emphasis</em></Trans>
  <pre>Copy this command literally</pre>
  <code>Run this command literally</code>
  <script>Sample Script</script>
  <style>Sample Style</style>
</>;
notify('Items updated', { variant: 'success' });
notify(translate('checkout.cart.updated'), { variant: 'success' });
notify(notification, { variant: 'success' });
choose('', currencies, 'Preferred currency', '47%');
choose('', currencies, '50%', '47%');
choose('', currencies, selectedLabel, '47%');
choose('', currencies, translate('checkout.cart.currency'), '47%');
useSelect('', currencies, 'Unrelated hook input', '47%');
""")
    expected[TEXT_RULE][text_control] = [8, 14, 28, 31]

    for path in ("app/text/bound/useSelect.ts", "app/text/controls/useSelect.ts",
                 "app/text/controls/otherSelect.ts"):
        write(repo, path, b"export function useSelect(...args: unknown[]) { return args; }\n")
    write(repo, "tsconfig.json", b"""{
      "compilerOptions": {"jsx": "preserve", "module": "esnext", "noEmit": true},
      "include": ["app", "internal"]
    }\n""")

    # Both files contain recognized positives but fall outside the matching policy.
    write(repo, "internal/key.ts", b"import { t } from 'i18next'; t('shortKey');\n")
    write(repo, "internal/view.tsx", b"export const view = <div>Internal status</div>;\n")
    return evidence, expected


def replay(cli, repo, output, base, label, scopes):
    config = {"artifactChecks": {"reactLocalization": scopes}} if scopes else {}
    write(repo, ".autoreview/config.yaml", json.dumps(config).encode())
    head = commit(repo, label)
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "correctness", "--static-only", "--report-json", report_path],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=f"{KEY_RULE},{TEXT_RULE}",
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report_path.is_file(), run.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    coverage = report.get("analysisCoverage", [])
    assert all(
        item["analyzer"] == "call-sequence"
        and item["reason"] == "factory_binding_inventory_incomplete"
        and item.get("rule") == "typescript-factory-promise-unobserved"
        for item in coverage
    ), coverage
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode())
    hits = {KEY_RULE: {}, TEXT_RULE: {}}
    for finding in report["findings"]:
        rule_id = finding["source"].get("ruleId")
        if rule_id not in hits:
            continue
        location = finding["location"]
        hits[rule_id].setdefault(location["path"], []).append(location["range"]["startLine"])
    return {
        "case": label,
        "fixture_commit": head,
        "exit_code": run.returncode,
        "unrelated_analysis_coverage": coverage,
        "exact_native_hits": {
            rule: {path: sorted(lines) for path, lines in paths.items()}
            for rule, paths in hits.items()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="autoreview-react-localization-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        evidence, expected = write_fixtures(repo, args.upstream)
        keys = {"paths": ["app/keys/**/*"], "checks": [KEY_CHECK]}
        text = {
            "paths": ["app/text/**/*"], "checks": [TEXT_CHECK],
            "selectionLabelHooks": [{"module": "./useSelect", "name": "useSelect"}],
        }
        off = {KEY_RULE: {}, TEXT_RULE: {}}
        cases = []
        for label, scopes, wanted in (
            ("policy off", [], off),
            ("key policy only", [keys], {**off, KEY_RULE: expected[KEY_RULE]}),
            ("text policy only", [text], {**off, TEXT_RULE: expected[TEXT_RULE]}),
            ("both checks enabled on their respective paths", [keys, text], expected),
            ("path policy does not match", [{"paths": ["other/**/*"],
                                           "checks": [KEY_CHECK, TEXT_CHECK]}], off),
        ):
            case = replay(args.cli, repo, output, base, label, scopes)
            assert case["exact_native_hits"] == wanted, (case, wanted)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "upstream_fixtures": evidence,
        "controls": {
            "api_bindings": "app/keys/controls/api-bindings.ts",
            "visible_surfaces": "app/text/controls/visible-surfaces.tsx",
            "excluded_keys": "internal/key.ts",
            "excluded_visible_copy": "internal/view.tsx",
        },
        "semantic_notes": [
            ("Four raw fixtures omit API imports and are clean under native binding proof. "
             "Import-prefixed copies retain every raw byte and enable their proven contexts."),
            ("The unmodified JSX text fixture is in a localized path and requires no API binding. "
             "The diagnostic anchors the first non-whitespace text, inside the upstream opening element anchor."),
            ("The pinned upstream key format and the user's untranslated-text policy are independently routed. "
             "Several upstream clean translated text fixtures use keys which violate the pinned key format."),
            ("Technical values, numeric labels, non-visible element contents, translated JSX, and unknown "
             "identifiers stay quiet in the text check. The application declares its own useSelect module."),
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
