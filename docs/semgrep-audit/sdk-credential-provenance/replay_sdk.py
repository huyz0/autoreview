"""Static provider credential fixtures. Detection summaries never serialize source text."""

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, git, write  # noqa: E402

CHECKPOINT = "87ac4b1d2ef1252ef701271ac368a082c1ad3ec5"
ARCHIVE = "84ea1e2d2b399b89caffd38259d185f93a9386cb"
ARCHIVE_SHA = "2561c3d0f897d5ab05c995017112622536cfb34bb8bbdca33be9347013f8e8a1"
BOTO3 = "python-boto3-hardcoded-credential"
JWT = "node-jsonwebtoken-hardcoded-signing-key"
DUPLICATE = "duplicate-code-block-cross-file"
PROPOSED = {"py": "python-provider-sdk-literal-credential", "js": "node-provider-sdk-literal-credential"}

PIN_ANCHORS = {
    ("anthropic", "js"): ((5,), (8, 11, 14, 17)),
    ("anthropic", "py"): ((6, 9), (12, 15, 18, 21)),
    ("huggingface", "js"): ((5, 8), (11, 14)),
    ("huggingface", "py"): ((7, 10, 13, 16, 19), (22, 25, 28, 31)),
    ("gemini", "js"): ((5,), (8, 11, 14)),
    ("gemini", "py"): ((7, 10), (13, 16, 19)),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin_inventory(upstream):
    pins = []
    for (provider, ext), (positive, clean) in PIN_ANCHORS.items():
        family = f"{provider}-hardcoded-api-key"
        lang = {"js": "javascript", "py": "python"}[ext]
        rule_id = f"{family}-{lang}"
        stem = f"ai/ai-best-practices/{family}/{rule_id}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.{ext}")
        assert re.search(rb"\bid:\s*" + rule_id.encode() + rb"\s", definition), rule_id
        lines = source.decode().splitlines()
        for mark, expected in (("ruleid", positive), ("ok", clean)):
            found = tuple(i + 2 for i, line in enumerate(lines, 1) if re.search(fr"\b{mark}:\s*{rule_id}", line))
            assert found == expected, (rule_id, mark, found, expected)
        pins.append({"id": rule_id, "path": f"{stem}.yaml", "fixture_path": f"{stem}.{ext}",
                     "definition_sha256": digest(definition), "raw_sha256": digest(source),
                     "pinned_positive_lines": positive, "pinned_clean_lines": clean})
    return pins


def synthetic(provider, label):
    # These values are derived exclusively from names in this fixture.
    suffix = hashlib.blake2b(f"autoreview-offline-only::{provider}::{label}".encode(), digest_size=60).hexdigest()
    prefix, length = {
        "anthropic": ("sk-ant-api03-", 93),
        "huggingface": ("hf_", 34),
        "gemini": ("AIza", 35),
        "boto": ("", 40),
        "jwt": ("", 36),
    }[provider]
    return prefix + suffix[:length]


def python_cases():
    return {
        "anthropic/direct": ("anthropic", 'from anthropic import Anthropic\nclient = Anthropic(api_key="{key}")\n', 2),
        "anthropic/alias-binding": ("anthropic", 'from anthropic import AsyncAnthropic as Client\nKEY = "{key}"\nclient = Client(api_key=KEY)\n', 3),
        "anthropic/namespace": ("anthropic", 'import anthropic as sdk\nclient = sdk.Anthropic(api_key="{key}")\n', 2),
        "anthropic/environment": ("anthropic", 'import os\nfrom anthropic import Anthropic\nclient = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])\n', None),
        "anthropic/reassigned": ("anthropic", 'from anthropic import Anthropic as Client\nfrom internal_service import Client\nclient = Client(api_key="{key}")\n', None),
        "anthropic/parameter-shadow": ("anthropic", 'from anthropic import Anthropic as Client\ndef create(Client):\n    return Client(api_key="{key}")\n', None),
        "anthropic/local-module": ("anthropic", 'from anthropic import Anthropic\nclient = Anthropic(api_key="{key}")\n', None),
        "anthropic/other-keyword": ("anthropic", 'import anthropic\nclient = anthropic.Anthropic(base_url="{key}")\n', None),
        "anthropic/unknown-expansion": ("anthropic", 'import anthropic\nfrom internal_service import options\nclient = anthropic.Anthropic(**options)\nEXAMPLE = "{key}"\n', None),
        "hf/token": ("huggingface", 'from huggingface_hub import InferenceClient\nclient = InferenceClient(token="{key}")\n', 2),
        "hf/async-api-key": ("huggingface", 'from huggingface_hub import AsyncInferenceClient as Client\nSAVED_TOKEN = "{key}"\nclient = Client(api_key=SAVED_TOKEN)\n', 3),
        "hf/positional-model": ("huggingface", 'from huggingface_hub import InferenceClient\nclient = InferenceClient("{key}")\n', None),
        "hf/runtime-token": ("huggingface", 'from huggingface_hub import InferenceClient, get_token\nclient = InferenceClient(token=get_token())\n', None),
        "hf/transformers-model": ("huggingface", 'from transformers import AutoModel as Model\nmodel = Model.from_pretrained("example/model", token="{key}")\n', 2),
        "hf/unrelated-model": ("huggingface", 'from internal_service import AutoModel as Model\nmodel = Model.from_pretrained("example/model", token="{key}")\n', None),
        "hf/local-hub-module": ("huggingface", 'from huggingface_hub import InferenceClient\nclient = InferenceClient(token="{key}")\n', None),
        "gemini/current": ("gemini", 'from google import genai\nclient = genai.Client(api_key="{key}")\n', 2),
        "gemini/legacy": ("gemini", 'import google.generativeai as genai\ngenai.configure(api_key="{key}")\n', 2),
        "gemini/name-collision": ("gemini", 'import internal_service as genai\nclient = genai.Client(api_key="{key}")\n', None),
        "gemini/runtime-vertex": ("gemini", 'from google import genai\nclient = genai.Client(vertexai=True, project="example", location="us-central1")\n', None),
        "gemini/dynamic-rebinding": ("gemini", 'from google import genai\nfrom internal_service import choose\ngenai = choose(genai)\nclient = genai.Client(api_key="{key}")\n', None),
    }


def javascript_cases():
    return {
        "anthropic/default-import": ("anthropic", 'import Client from "@anthropic-ai/sdk";\nconst client = new Client({{apiKey: "{key}"}});\n', 2),
        "anthropic/commonjs-binding": ("anthropic", 'const {{Anthropic: Client}} = require("@anthropic-ai/sdk");\nconst config = {{apiKey: "{key}"}};\nconst client = new Client(config);\n', 3),
        "anthropic/spread-clobbered": ("anthropic", 'import Anthropic from "@anthropic-ai/sdk";\nimport {{runtime}} from "./config.js";\nconst client = new Anthropic({{apiKey: "{key}", ...runtime}});\n', None),
        "anthropic/rebound": ("anthropic", 'import {{Anthropic as SDK}} from "@anthropic-ai/sdk";\nimport {{Local}} from "./config.js";\nlet Client = SDK;\nClient = Local;\nnew Client({{apiKey: "{key}"}});\n', None),
        "anthropic/local-wrapper": ("anthropic", 'import Anthropic from "./config.js";\nnew Anthropic({{apiKey: "{key}"}});\n', None),
        "anthropic/shadowed-require": ("anthropic", 'function create(require) {{\n  const {{Anthropic}} = require("@anthropic-ai/sdk");\n  return new Anthropic({{apiKey: "{key}"}});\n}}\n', None),
        "anthropic/runtime-source": ("anthropic", 'import Anthropic from "@anthropic-ai/sdk";\nnew Anthropic({{apiKey: process.env.ANTHROPIC_API_KEY}});\n', None),
        "anthropic/stable-initializer-negative": ("anthropic", 'import Anthropic from "@anthropic-ai/sdk";\nconst config = {{apiKey: "{key}"}};\nconfig.apiKey = process.env.ANTHROPIC_API_KEY;\nnew Anthropic(config);\n', None),
        "hf/positional-token": ("huggingface", 'import {{InferenceClient as Client}} from "@huggingface/inference";\nconst handle = "{key}";\nconst client = new Client(handle);\n', 3),
        "hf/runtime-provider": ("huggingface", 'import {{InferenceClient}} from "@huggingface/inference";\nnew InferenceClient(process.env.HF_TOKEN);\n', None),
        "hf/another-package": ("huggingface", 'import {{InferenceClient}} from "./config.js";\nnew InferenceClient("{key}");\n', None),
        "hf/shadowed-constructor": ("huggingface", 'import {{InferenceClient}} from "@huggingface/inference";\nfunction create(InferenceClient) {{\n  return new InferenceClient("{key}");\n}}\n', None),
        "gemini/current": ("gemini", 'import {{GoogleGenAI as Client}} from "@google/genai";\nconst client = new Client({{apiKey: "{key}"}});\n', 2),
        "gemini/legacy": ("gemini", 'import {{GoogleGenerativeAI}} from "@google/generative-ai";\nconst client = new GoogleGenerativeAI("{key}");\n', 2),
        "gemini/legacy-wrong-package": ("gemini", 'import {{GoogleGenerativeAI}} from "@google/genai";\nconst client = new GoogleGenerativeAI("{key}");\n', None),
        "gemini/vertex-with-adc": ("gemini", 'import {{GoogleGenAI}} from "@google/genai";\nnew GoogleGenAI({{vertexai: true, project: "example", location: "global"}});\n', None),
        "gemini/new-client-noncredential": ("gemini", 'import {{GoogleGenAI}} from "@google/genai";\nnew GoogleGenAI({{project: "{key}", location: "global", vertexai: true}});\n', None),
    }


def create_files(repo, rule_ids):
    proposed = defaultdict(dict)
    sentinels = {}
    hashes = {}
    for ext, cases in (("py", python_cases()), ("js", javascript_cases())):
        for name, (provider, pattern, line) in cases.items():
            path = f"services/{ext}/{name}/client.{ext}"
            key = synthetic(provider, path)
            rendered = pattern.format(key=key).encode()
            write(repo, path, rendered)
            hashes[path] = digest(rendered)
            if "{key}" in pattern:
                sentinels[path] = (provider, key, line is not None)
            if line is not None:
                proposed[rule_ids[ext]][path] = [line]

    helpers = {
        "services/py/anthropic/local-module/anthropic.py": "class Anthropic:\n    pass\n",
        "services/py/hf/local-hub-module/huggingface_hub.py": "class InferenceClient:\n    pass\n",
        "services/js/anthropic/spread-clobbered/config.js": "export const runtime = loadRuntimeOptions();\n",
        "services/js/anthropic/rebound/config.js": "export class Local {}\n",
        "services/js/anthropic/local-wrapper/config.js": "export default class Anthropic {}\n",
        "services/js/hf/another-package/config.js": "export class InferenceClient {}\n",
    }
    for path, content in helpers.items():
        write(repo, path, content.encode())
        hashes[path] = digest(content.encode())

    for kind in ("boto", "jwt"):
        key = synthetic(kind, "deliberate-overlap")
        if kind == "boto":
            body = '''import boto3
def build_client(configuration):
    access_secret = "{key}"
    config = configuration.copy()
    config["retry"] = 2
    config["service"] = "s3"
    client_type = boto3.Session
    session = client_type(aws_secret_access_key=access_secret)
    return session.client(config["service"])
'''.format(key=key)
            suffix = "py"
        else:
            body = '''import jwt from "jsonwebtoken";
export function createCredential(payload) {{
  const signingCredential = "{key}";
  const claims = Object.assign({{}}, payload);
  const issuedAt = 1700000000;
  claims.iat = issuedAt;
  const settings = {{algorithm: "HS256"}};
  const signed = jwt.sign(claims, signingCredential, settings);
  return signed;
}}
'''.format(key=key)
            suffix = "js"
        for label in ("alpha", "beta"):
            path = f"redaction/{kind}/{label}.{suffix}"
            write(repo, path, body.encode())
            sentinels[path] = (kind, key, True)
            hashes[path] = digest(body.encode())
    for provider, suffix, body in (
        ("anthropic", "py", '''from anthropic import Anthropic
def authenticated_client(configuration):
    local_material = "{key}"
    timeout = configuration.get("anthropic_timeout", 10)
    retries = configuration.get("configured_retry_count", 2)
    factory = Anthropic
    return factory(api_key=local_material, timeout=timeout, max_retries=retries)
'''),
        ("gemini", "js", '''import {{GoogleGenAI}} from "@google/genai";
export function createClient(configuration) {{
  const localMaterial = "{key}";
  const version = configuration?.apiVersion ?? "v1beta";
  const config = {{apiKey: localMaterial, httpOptions: {{apiVersion: version}}}};
  const Client = GoogleGenAI;
  return new Client(config);
}}
'''),
    ):
        key = synthetic(provider, "deliberate-provider-overlap")
        for label in ("alpha", "beta"):
            path = f"redaction/{provider}/{label}.{suffix}"
            contents = body.format(key=key).encode()
            write(repo, path, contents)
            sentinels[path] = (provider, key, True)
            hashes[path] = digest(contents)
            proposed[rule_ids[suffix]][path] = [7]
    values = {key for _, key, _ in sentinels.values()}
    assert all(first not in second for first in values for second in values if first != second)
    return hashes, dict(proposed), sentinels


def exposed_fields(payload, value, path=""):
    if isinstance(payload, str) and value in payload:
        yield path
    elif isinstance(payload, dict):
        for key, nested in payload.items():
            yield from exposed_fields(nested, value, f"{path}.{key}" if path else key)
    elif isinstance(payload, list):
        for nested in payload:
            yield from exposed_fields(nested, value, path + "[]")


def compact_findings(report, sentinels, rule_ids):
    positions = defaultdict(lambda: defaultdict(list))
    leakage = defaultdict(set)
    field_leakage = defaultdict(set)
    primary_redaction = defaultdict(list)
    overlap_ranges = []
    for finding in report["findings"]:
        origin = finding["source"].get("ruleId", "unknown")
        location = finding["location"]
        locations = [location, *(finding.get("relatedLocations") or [])]
        serialized = json.dumps(finding)
        positions[origin][location["path"]].append(location["range"]["startLine"])
        exposed = set()
        for family, value, _ in set(sentinels.values()):
            if value in serialized:
                leakage[family].add(origin)
                field_leakage[family].update(exposed_fields(finding, value))
                exposed.add(family)
        ranges = [{"path": loc["path"], "range": loc["range"], "side": loc.get("side", "new")}
                  for loc in locations]
        if exposed:
            overlap_ranges.append({"rule_id": origin, "families": sorted(exposed), "locations": ranges})
        if origin in {BOTO3, JWT, *rule_ids.values()}:
            primary_redaction[origin].append({
                "path": location["path"],
                "line": location["range"]["startLine"],
                "all_excerpts_present_and_scoped": all(
                    loc.get("snippet") and all(value not in loc["snippet"] for _, value, _ in sentinels.values())
                    for loc in locations
                ),
                "related_locations": ranges[1:],
                "suggestion_present": bool(finding.get("suggestion") or finding.get("suggestedPatch")),
            })
    return (
        {rule: {path: sorted(lines) for path, lines in paths.items()} for rule, paths in positions.items()},
        {kind: sorted(rules) for kind, rules in leakage.items()},
        {kind: sorted(fields) for kind, fields in field_leakage.items()},
        dict(primary_redaction),
        overlap_ranges,
    )


def replay(cli, repo, root, base, label, selector, sentinels, rule_ids):
    write(repo, ".autoreview/config.yaml", b'{"artifactChecks":{"gitleaks":false}}\n')
    head = commit(repo, label)
    path = root / "report.json"
    path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(root / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", path], cwd=repo, env=env, capture_output=True, timeout=40,
    )
    assert path.is_file() and result.returncode in (0, 1), (label, result.returncode, digest(result.stderr))
    data = path.read_bytes()
    report = json.loads(data)
    assert report["target"]["commits"] == {"base": base, "head": head}, label
    assert not report.get("analysisCoverage"), (label, [{k: i.get(k) for k in ("ruleId", "analyzer", "tool", "path", "reason", "code", "status")} for i in report["analysisCoverage"]])
    positions, leakage, field_leakage, primary, overlaps = compact_findings(report, sentinels, rule_ids)
    channels = {}
    for notable, raw in (("stdout", result.stdout), ("stderr", result.stderr), ("report", data)):
        channels[notable] = sorted({kind for kind, value, _ in sentinels.values() if value.encode() in raw})
    candidate_plaintext = sorted({
        family for family, value, bound in sentinels.values()
        if bound and family not in ("boto", "jwt") and value.encode() in data
    })
    return {"label": label, "exact_selector": selector, "fixture_base": base, "fixture_head": head,
            "coverage_skips": [], "positions": positions, "plaintext_by_family_and_rule": leakage,
            "plaintext_by_family_and_finding_field": field_leakage,
            "plaintext_channels": channels,
            "plaintext_report_fields": {field: sorted({
                family for family, value, _ in sentinels.values() if value in json.dumps(payload)
            }) for field, payload in report.items() if any(
                value in json.dumps(payload) for _, value, _ in sentinels.values()
            )},
            "bound_provider_plaintext_in_report": candidate_plaintext,
            "primary_redaction": primary, "plaintext_overlap_ranges": overlaps}


def verify(case, proposed=None, require_comparator_redaction=False):
    expected_controls = {
        BOTO3: {f"redaction/boto/{label}.py": [8] for label in ("alpha", "beta")},
        JWT: {f"redaction/jwt/{label}.js": [8] for label in ("alpha", "beta")},
    }
    for rule_id, expected in (expected_controls | (proposed or {})).items():
        assert case["positions"].get(rule_id, {}) == expected, (case["label"], rule_id,
                                                               case["positions"].get(rule_id), expected)
        assert all(item["all_excerpts_present_and_scoped"] for item in case["primary_redaction"][rule_id])
    assert not case["plaintext_channels"]["stdout"] and not case["plaintext_channels"]["stderr"]
    assert "jwt" not in case["plaintext_channels"]["report"]
    assert JWT not in case["plaintext_by_family_and_rule"].get("jwt", [])
    assert BOTO3 not in case["plaintext_by_family_and_rule"].get("boto", [])
    assert DUPLICATE in case["positions"], (case["label"], "duplicate overlap control missing")
    if require_comparator_redaction:
        assert all({"boto", "jwt"}.isdisjoint(families)
                   for families in case["plaintext_channels"].values()), (
            case["label"], case["plaintext_channels"],
        )
    if not proposed:
        if not require_comparator_redaction:
            assert case["plaintext_by_family_and_rule"].get("boto") == [DUPLICATE], case["label"]
        assert set(case["positions"]) <= {BOTO3, JWT, DUPLICATE, "duplicate-code-block",
                                         "duplicate-code-block-normalized"}, (
            case["label"], sorted(set(case["positions"]) - {BOTO3, JWT, DUPLICATE, "duplicate-code-block",
                                                            "duplicate-code-block-normalized"}),
        )
    else:
        assert not case["bound_provider_plaintext_in_report"], (
            case["label"], case["bound_provider_plaintext_in_report"],
        )
        assert not any(rule in origins for rule in proposed
                       for origins in case["plaintext_by_family_and_rule"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--checkpoint", default=CHECKPOINT)
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--require-comparator-redaction", action="store_true")
    parser.add_argument("--python-rule", default=PROPOSED["py"])
    parser.add_argument("--javascript-rule", default=PROPOSED["js"])
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    cli_digest = digest(cli.read_bytes())
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    if not args.candidate and not args.require_comparator_redaction:
        assert cli_digest == ARCHIVE_SHA
    pins = pin_inventory(args.upstream)
    rule_ids = {"py": args.python_rule, "js": args.javascript_rule}
    with tempfile.TemporaryDirectory(prefix="provider-credential-redaction-") as directory:
        root = Path(directory)
        repo = root / "fixtures"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture tree")
        inventory, expected, sentinels = create_files(repo, rule_ids)
        selectors = [None, BOTO3, JWT]
        if args.candidate:
            selectors.extend(rule_ids.values())
        cases = []
        for selector in selectors:
            case = replay(cli, repo, root, base, selector or "all-native", selector, sentinels, rule_ids)
            verify(case, expected if args.candidate else None, args.require_comparator_redaction)
            cases.append(case)
    receipt = {"checkpoint": args.checkpoint, "archived_source": ARCHIVE, "cli_sha256": cli_digest,
               "semgrep_pin": PIN, "pins": pins, "synthetic_control_digests": inventory,
               "proposed_locations": expected, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
