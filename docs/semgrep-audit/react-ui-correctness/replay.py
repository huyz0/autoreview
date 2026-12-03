"""Replay six pinned React UI correctness mappings and supplemental controls."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

localization_replay = Path(__file__).resolve().parents[1] / "replay-react-localization.py"
spec = importlib.util.spec_from_file_location("localization_replay", localization_replay)
existing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(existing)

BEST = "typescript/react/best-practice"
SNAPSHOT = "react-prop-state-stale-snapshot"
IDS = (SNAPSHOT, existing.KEY_RULE, existing.TEXT_RULE)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def control(repo, name, source):
    location = f"app/controls/{name}"
    existing.write(repo, location, source.encode())
    return location


def fixture_set(repo, upstream):
    evidence, old_hits = existing.write_fixtures(repo, upstream)
    cases = ((f"{BEST}/react-props-in-state", (4, 24, 63, 69),
              "import React, { useState, useMemo } from 'react';"),
             (f"{BEST}/react-props-spreading", (3, 9), None))
    state_hits = {}
    for stem, anchors, imports in cases:
        rule_id = stem.split("/")[-1]
        definition = f"{stem}.yaml"
        rule = existing.git(upstream, "show", f"{existing.PIN}:{definition}")
        assert f"id: {rule_id}".encode() in rule
        for extension in ("jsx", "tsx"):
            fixture = f"{stem}.{extension}"
            raw = existing.git(upstream, "show", f"{existing.PIN}:{fixture}")
            found = tuple(line + 1 for line, value in enumerate(raw.decode().splitlines(), 1)
                          if re.search(r"// ruleid:\s*" + re.escape(rule_id) + "$", value))
            assert found == anchors, (fixture, found)
            raw_path = f"app/state/raw/{rule_id}.{extension}"
            existing.write(repo, raw_path, raw)
            item = {
                "upstream_definition": definition,
                "upstream_fixture": fixture,
                "upstream_rule_id": rule_id,
                "definition_sha256": digest(rule),
                "raw_sha256": digest(raw),
                "raw_path": raw_path,
                "raw_expected_native_lines": [],
                "upstream_marker_anchors": list(anchors),
                "native_rule_id": SNAPSHOT if imports else None,
            }
            if imports:
                replay = f"app/state/bound/{rule_id}.{extension}"
                data = f"{imports}\n".encode() + raw
                existing.write(repo, replay, data)
                state_hits[replay] = [64]
                item.update(replay_path=replay, prepended_imports=[imports],
                            replay_sha256=digest(data), native_lines=[64])
            evidence.append(item)
    for item in evidence:
        if "upstream_marker_anchors" not in item:
            distance = len(item["prepended_imports"])
            item["upstream_anchor_lines"] = [line - distance for line in item["native_lines"]]
    return evidence, {SNAPSHOT: state_hits, **old_hits}


def supplemental(repo):
    runtime = control(repo, "state-and-forwarding.jsx", """import React, { useState as state } from 'react';
import Summary from './Summary';
const normalize = (value) => value.trim();
export function Heading({ heading }) {
  const [copied] = state(heading); // existing
  return <h2>{copied}</h2>;
}
export function FormattedHeading({ heading }) {
  const [copied] = state(() => normalize(heading)); // proposed: derived stale state
  return <h2>{copied}</h2>;
}
export class LegacyHeading extends React.Component {
  constructor(props) {
    super(props);
    this.state = { heading: props.heading }; // proposed: stale class state
  }
  render() {
    return <h2>{this.state.heading}</h2>;
  }
}
export function DefaultHeading({ initialHeading }) {
  const [copied] = state(initialHeading);
  return <h2>{copied}</h2>;
}
export function LiveHeading({ heading }) {
  return <h2>{normalize(heading)}</h2>;
}
export function EditableHeading({ defaultHeading }) {
  const [draft, setDraft] = state(defaultHeading);
  return <input value={draft} onChange={(event) => setDraft(event.target.value)} />;
}
export function NonReactHeading({ heading }) {
  const state = (input) => [input];
  const [copied] = state(heading);
  return <h2>{copied}</h2>;
}
export function SummaryWithDefaults(props) {
  return <Summary {...props} />;
}
export const NativeImage = ({ alt, src }) => <img {...{ alt, src }} />;
export const MatchingImage = ({ src }) => <img alt="" {...{ alt: '', src }} />;
export const Collision = ({ src }) => <img alt="Map of the delivery area" {...{ alt: '', src }} />;
export const DeliberateOverride = ({ src }) => <img {...{ alt: '', src }} alt="Map of the delivery area" />;
export const UnknownOrder = ({ imageAttrs }) => <img alt="Map of the delivery area" {...imageAttrs} />;
""")
    copy = control(repo, "copy.jsx", """import { TextField as Field } from '@mui/material';
import Tab from '@mui/material/Tab';
import { enqueueSnackbar as notify, useSnackbar } from 'notistack';
import { useTranslation } from 'react-i18next';
import { useSelect as choose } from './useSelect.js';
import { useSelect } from './otherSelect.js';
const options = [{ name: 'EUR' }];
export function CheckoutCopy(props) {
  const { t: translate } = useTranslation();
  const { enqueueSnackbar: queue } = useSnackbar();
  const label = 'Shipping address';
  const field = { label: 'Order comments' };
  const translated = { label: translate('checkout.cart.destination') };
  const summary = 'Order summary';
  const key = 'invalidKey';
  translate(key);
  translate('checkout.cart.destination');
  translate(['checkout.cart.destination', 'checkout.cart.default']);
  translate(['checkout.cart.destination', 'invalidFallback', 'checkout.cart.default']);
  notify('Payment confirmed');
  notify({ message: 'Invoice received', variant: 'success' });
  notify(summary, { variant: 'success' });
  queue('Order received', { variant: 'success' });
  notify(translate('checkout.cart.saved'), { variant: 'success' });
  notify({ message: translate('checkout.cart.saved'), variant: 'success' });
  choose('', options, label, '47%');
  choose('', options, translate('checkout.cart.currency'), '47%');
  useSelect('', options, 'Outside locale policy', '47%');
  return <>
    <Field label={label} />
    <Field {...field} />
    <Field {...translated} label="Current destination" />
    <Field label="Overridden destination" {...translated} />
    <Field label="Unknown effective label" {...props.field} />
    <Field {...props.field} label="Known effective label" />
    <Field label={translate('checkout.cart.destination')} />
    <Field label="HTTPS" />
    <Field label="30%" />
    <Tab label="Delivery settings" />
  </>;
}
export function LocalField() {
  const Field = (args) => args.label;
  return <Field label="Internal display name" />;
}
export function MutableCopy(props) {
  let label = 'Draft label';
  if (props.useSaved) label = props.savedLabel;
  const options = { label: 'Draft option' };
  if (props.useSaved) options.label = props.savedLabel;
  return <><Field label={label} /><Field {...options} /></>;
}
""")
    for path in ("app/controls/useSelect.js", "app/controls/otherSelect.js"):
        existing.write(repo, path, b"export function useSelect(value, options, label, width) { return { value, options, label, width }; }\n")
    existing.write(repo, "app/controls/Summary.jsx", b"export default function Summary() { return null; }\n")
    return runtime, copy


def replay(cli, repo, output, base, label, scopes):
    config = {"artifactChecks": {"reactLocalization": scopes}} if scopes else {}
    existing.write(repo, ".autoreview/config.yaml", json.dumps(config).encode())
    head = existing.commit(repo, label)
    path = output / "report.json"
    path.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "correctness", "--static-only", "--report-json", path],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS),
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert path.is_file(), run.stderr.decode(errors="replace")
    report = json.loads(path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    coverage = report.get("analysisCoverage", [])
    assert all(item["analyzer"] == "call-sequence"
               and item.get("rule") == "typescript-factory-promise-unobserved"
               and item["reason"] in {"factory_binding_inventory_incomplete",
                                      "typed_promise_source_unavailable"}
               for item in coverage), coverage
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode())
    hits = {rule: {} for rule in IDS}
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId")
        assert rule in hits, finding
        location = finding["location"]
        hits[rule].setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"case": label, "fixture_commit": head, "exit_code": run.returncode,
            "unrelated_analysis_coverage": coverage,
            "exact_native_hits": {
                rule: {path: sorted(lines) for path, lines in paths.items()}
                for rule, paths in hits.items()
            }}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--improvement", choices=("keys", "jsx", "snackbar", "selection"),
                        action="append", default=[],
                        help="require proposed behavior for an implemented supplemental family")
    parser.add_argument("--candidate-localization", action="store_true",
                        help="require all proposed localization improvements")
    parser.add_argument("--receipt", type=Path,
                        help="write only the JSON receipt to this path")
    args = parser.parse_args()
    improvements = set(args.improvement)
    if args.candidate_localization:
        improvements.update(("keys", "jsx", "snackbar", "selection"))
    with tempfile.TemporaryDirectory(prefix="autoreview-react-ui-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        existing.git(repo, "init", "-q")
        base = existing.commit(repo, "Empty base")
        evidence, expected = fixture_set(repo, args.upstream)
        runtime, copy = supplemental(repo)
        expected[SNAPSHOT][runtime] = [5]
        expected[existing.KEY_RULE][copy] = [16, 19] if "keys" in improvements else [18]
        text_lines = [30, 31, 32, 35, 39] if "jsx" in improvements else [32, 33, 34, 35, 39]
        if "snackbar" in improvements:
            text_lines.extend((20, 21, 22, 23))
        if "selection" in improvements:
            text_lines.append(26)
        expected[existing.TEXT_RULE][copy] = sorted(text_lines)
        keys = {"paths": ["app/keys/**/*", "app/controls/**/*"], "checks": [existing.KEY_CHECK]}
        text = {"paths": ["app/text/**/*", "app/controls/**/*"],
                "checks": [existing.TEXT_CHECK],
                "selectionLabelHooks": [{"module": "./useSelect", "name": "useSelect"},
                                        {"module": "./useSelect.js", "name": "useSelect"}]}
        off = {**expected, existing.KEY_RULE: {}, existing.TEXT_RULE: {}}
        cases = []
        for label, scopes, wanted in (
            ("policy off", [], off),
            ("keys only", [keys], {**off, existing.KEY_RULE: expected[existing.KEY_RULE]}),
            ("text only", [text], {**off, existing.TEXT_RULE: expected[existing.TEXT_RULE]}),
            ("both localization policies", [keys, text], expected),
            ("unmatched paths", [{"paths": ["other/**/*"],
                                  "checks": [existing.KEY_CHECK, existing.TEXT_CHECK]}], off),
        ):
            case = replay(args.cli, repo, output, base, label, scopes)
            assert case["exact_native_hits"] == wanted, (case, wanted)
            cases.append(case)
        controls_repo = output / "supplemental-repo"
        controls_repo.mkdir()
        existing.git(controls_repo, "init", "-q")
        controls_base = existing.commit(controls_repo, "Empty base")
        supplemental(controls_repo)
        for label, scopes in (("supplemental policy on", [keys, text]),
                              ("supplemental policy off", [])):
            case = replay(args.cli, controls_repo, output, controls_base, label, scopes)
            assert not case["unrelated_analysis_coverage"], case
            wanted = {
                rule: {path: lines for path, lines in paths.items() if path in {runtime, copy}}
                for rule, paths in (expected if scopes else off).items()
            }
            assert case["exact_native_hits"] == wanted, (case, wanted)
            cases.append(case)
    receipt = json.dumps({
        "semgrep_pin": existing.PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": digest(args.cli.read_bytes()),
        "upstream_fixtures": evidence,
        "supplemental_controls": {"state_and_forwarding": runtime, "copy": copy},
        "improvements": sorted(improvements),
        "cases": cases,
    }, indent=2)
    if args.receipt:
        args.receipt.write_text(receipt + "\n")
    else:
        print(receipt)


if __name__ == "__main__":
    main()
