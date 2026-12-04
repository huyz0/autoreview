# Semgrep authoring registry and engine options

The fixture checkout starts at `7a34c1df11cf95b316ec3646f3f19d2473d4cda2` and uses the test-built archive `openapi-operation-focused-1ee5973c` from `1ee5973ce1f1e25e0c1a858b6a289de76ea7bf9b`. The replay checks both staged Git commits in changed-line, static-only review, loads the exact definitions and companion YAML files from `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, and compares findings by native ID, primary line, and related lines.

| Definition | Raw fixture markers and archive behavior |
| --- | --- |
| `yaml/semgrep/metadata-cwe-prohibited-or-discouraged.yaml` · `metadata-cwe-prohibited-or-discouraged` | Clean :9 and positive :19. Both stay quiet with repository-wide policy off and with `cweFormat` selected for this fixture. |
| `yaml/semgrep/metadata-incorrect-option.yaml` · `metadata-incorrect-option` | Positives :35 and :37. Both stay quiet in the raw companion and its line-preserving adaptation with a valid search pattern replacing the final null `patterns` field. |

The unscoped replay yields only `semgrep-config-interfile-under-metadata` at `rules/engine-options.yaml:51` with related `options` at :52. The configured `artifactChecks.semgrepAuthoring` replay preserves that diagnostic and adds the exact `semgrep-config-registry-metadata` format findings at `rules/cwe-policy.yaml:21,22` with related rule ID at :13. The identical unselected copy stays quiet. Both runs have zero skipped checks.

## Registry CWE mapping

The Semgrep engine treats rule metadata as user-supplied annotation. Registry submissions in category `security` require an appropriate CWE. The public guidance does not identify a frozen Registry source of prohibited IDs beyond the repository's authored lint. The pinned repository metadata schema accepts a CWE-prefixed string or list. The native `cweFormat` check requires a numeric identifier and a nonempty title separated by a colon, which explains the format-only finding on `CWE-79` even though the pinned repository schema accepts that spelling. The format check accepts well-formed discouraged and prohibited entries. [Semgrep rule syntax](https://docs.semgrep.dev/writing-rules/rule-syntax#metadata) · [Registry requirements](https://docs.semgrep.dev/contributing/contributing-to-semgrep-rules-repository#cwe) · [Pinned Registry metadata schema](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/metadata-schema.yaml.schm)

MITRE's public CWE 5.0 identifies `CWE-257` as allowed, treats category `CWE-320` as prohibited for mapping, and discourages `CWE-20`. These agree with the raw examples and the relevant authored controls. MITRE mapping recommendations govern applicability to real-world vulnerabilities. An authoring policy can use them when the repository has explicitly selected a versioned CWE release and a policy for advisory versus prohibited results. It should test an exact numeric ID from a direct `metadata.cwe` scalar or sequence entry, with no diagnostic for malformed or unresolved values. Registry-specific overrides, the full historical membership of the pinned regex, and application to non-security metadata require a separate authority choice. [MITRE CWE releases](https://cwe.mitre.org/data/downloads) · [CWE-257](https://cwe.mitre.org/data/definitions/257.html) · [CWE-320](https://cwe.mitre.org/data/definitions/320.html) · [CWE-20](https://cwe.mitre.org/data/definitions/20.html) · [MITRE mapping guidance](https://cwe.mitre.org/documents/cwe_usage/guidance.html)

## Engine option names

The pinned rule named `metadata-incorrect-option` concerns direct rule-level `options`. Its unanchored negative lookahead excludes `constant_propagation_typo` because it starts with a known key. The same regex selects `strict_mvar_name_binding`, although that exact Boolean option appears in the public v1.150.0 manifest and is absent from v1.100.0. The public v1.150.0 parser warns about unrecognized names and ignores them for forward compatibility. These observations support a version-qualified warning about an ineffective option. They provide no basis to reject arbitrary keys under `metadata.options` or to describe every unknown option as a rule-load error. [Pinned options definition](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/yaml/semgrep/metadata-incorrect-option.yaml) · [Rule options in Semgrep v1.100.0](https://github.com/semgrep/semgrep/blob/v1.100.0/interfaces/Rule_options.atd) · [Rule options in Semgrep v1.150.0](https://github.com/semgrep/semgrep/blob/v1.150.0/interfaces/Rule_options.atd) · [Option parser in Semgrep v1.150.0](https://github.com/semgrep/semgrep/blob/v1.150.0/src/parsing/Parse_rule.ml#L205-L218)

Only classify exact direct keys against a repository-selected Semgrep version and engine edition with a verified option manifest. A fixed rule compatibility range can be evidence for that scope. The engine edition, applicable ranges, and effective values still need separate proof. Typed option values, extensions, and unresolved YAML merges or aliases should remain separate from this key-membership check. The offline replay uses Python to calibrate the pinned option regex and the archived AutoReview CLI for native findings.

## Verified option manifests

The data fixtures contain 40 direct keys for Semgrep CE 1.100.0 and 42 for CE 1.150.0. The newer record adds `strict_mvar_name_binding` and `taint_interproc_lambdas`. The derivation reads the tagged ATD `type t` record, strips nested comments, extracts direct fields, and checks for renamed JSON fields or duplicate names. The script verifies each exact source SHA-256 and Git blob ID before extraction. The keys establish parser recognition. Whether an option such as `interfile` takes effect depends on the analysis engine. [Semgrep CE v1.100.0 ATD](https://github.com/semgrep/semgrep/blob/v1.100.0/interfaces/Rule_options.atd) · [Semgrep CE v1.150.0 ATD](https://github.com/semgrep/semgrep/blob/v1.150.0/interfaces/Rule_options.atd)

| Version | Raw ATD SHA-256 |
| --- | --- |
| 1.100.0 | `3119761d00567a4e44db583774987eb17dd28b87b4f8bd5d023fbb10ef7c5a29` |
| 1.150.0 | `5d1106a1f4b055fc843147541987434657b6be37820e2b06b4dcd8112a4ca18c` |

To regenerate a manifest, save the exact tagged source as `v<VERSION>-Rule_options.atd` and run `derive_option_keys.py VERSION DIRECTORY`. The command emits the version's JSON manifest on standard output. The analyzer embeds both manifests from [the core source directory](../../../crates/core/src/analyzers/semgrep_config_checks).

## Candidate replay

Use `--candidate` with the test-built CLI to check the proposed `artifactChecks.semgrepRegistryPolicies` policy alongside the two archive cases. The candidate uses independent per-path selections for versions 1.100.0 and 1.150.0. The older version warns on the two newer fields. The newer version accepts both fields and warns on the exact `constant_propagation_typo` key. The two unknown pinned option keys also report under the selected 1.150.0 policy with the preserved search formula. All option findings use `semgrep-config-engine-option-unknown` and relate to their rule declaration.

The candidate uses `semgrep-config-cwe-mapping-restricted` only for explicitly configured prohibited ID 320 and discouraged ID 20. It exercises scalar and list metadata, an unconfigured numeric prefix, a string containing an ID in commentary, and identical files outside selected paths. The fixture classifies IDs through user policy. It makes no claim about Registry membership. Both candidate IDs stay quiet with the proposed policy disabled while the existing native checks continue to report.

The [candidate receipt](candidate.json) records nine exact findings under the two new IDs, with related rule declarations and zero skipped checks.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/semgrep-authoring-registries/replay.py \
  /workspace/audit-runtime/verified-clis/openapi-operation-focused-1ee5973c /workspace/semgrep-rules \
  --expected docs/semgrep-audit/semgrep-authoring-registries/baseline.json
```
