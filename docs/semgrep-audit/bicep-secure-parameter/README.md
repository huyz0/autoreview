# Bicep secure parameter

At Semgrep Rules `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, `generic/bicep/security/secure-parameter-for-secrets.yaml` uses the generic matcher on `*.bicep`. It selects `param $NAME string` when the name contains `password`, `secret`, or `token`, case-insensitively, and excludes the text pattern with preceding `@secure()`. The pinned fixture marks lines 9 and 12 as findings, with clean declarations on lines 3 and 6. The replay materializes the original bytes from Git. [Pinned definition](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/generic/bicep/security/secure-parameter-for-secrets.yaml) [Pinned fixture](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/generic/bicep/security/secure-parameter-for-secrets.bicep)

## Exact baseline

Run from the repository root with the archived CLI and pinned Semgrep checkout.

```sh
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/bicep-secure-parameter/replay.py \
  /workspace/audit-runtime/verified-clis/kube-django-c-guard-focused-3d4318cd \
  /workspace/semgrep-rules --receipt /tmp/bicep-secure-parameter-baseline.json
```

The CLI from `3d4318cdbb33d37b2dfc8f23873d6dde050c5e8f` has SHA-256 `cf3124b819b18c6a6981ddb037c2bb7f3ba26d45e8191049fd509d80a0bed9f0`. Both the all-native run and the exact ID selection `secure-parameter-for-secrets,bicep-secure-parameter-for-secrets,c-string-literal-address-comparison` returned zero Bicep findings and zero reported coverage skips. Each reported the supported C finding at `controls/calibration.c:2`. AutoReview does not dispatch a Bicep semantic analyzer at the frozen checkpoint `049fcd8f350c8c3776f4029f29d98ae2d2c7942f`. The direct probe of installed ast-grep 0.51.3 rejects `--lang bicep` with status 2. The successful supervised replay took 2.071 s and left the global zombie count at 41 with zero adopted children. The receipt records hashes, exact fixture SHAs, findings and tool availability.

No Bicep CLI or Semgrep binary was available on PATH. The authored syntax is a proposed compiler comparison packet, and its expected outcomes are independent of the verified AutoReview baseline.

## Proposed semantic controls

| Source | Expected scope |
| --- | --- |
| `pinned/secure-parameter-for-secrets.bicep:9,12` | Exact pin positives for unprotected named `string` declarations. Lines 3 and 6 remain clean. |
| `controls/direct.bicep:2,5` | Unprotected sensitive-name strings. Ignore decorator-like text in the comment preceding line 5. |
| `controls/direct.bicep:8` | Unprotected `object` with a sensitive name. Bicep supports secure objects, so this is native scope beyond the pin. Line 11 is clean. |
| `controls/decorated.bicep:5,9,13` | Protected despite comments, blank lines, stacked decorators or explicit `sys` qualification. |
| `controls/local-types.bicep:12,13,14,17` | Lines 12 and 13 inherit secure local alias types. Line 14 uses an unprotected local string alias. Line 17 adds the secure decorator at the parameter declaration. |
| `controls/non-applicable.bicep:1–4,7,10–11` | Integers, booleans and arrays cannot directly carry `@secure()`. The deployment label and the documented Key Vault secret identifier are not secret values. Ignore pseudo-declarations inside a multiline string. |
| `controls/import-consumer.bicep:3` | The sibling declares a secure exported alias. Verify imported security with the compiler, or leave imported type resolution quiet in a local-only analyzer. |

Bicep `@secure()` protects deployment exposure for string and object parameters. Those types can also receive `@secure()` on user-defined type declarations. Secure object fields and ordinary secret reference names should not be confused with protection of an entire parameter. Bicep permits qualification by `sys` to resolve decorator ambiguity. Parameter defaults and the protection of a passed value are separate checks. [Parameters and decorator namespace](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/parameters) [Data types](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/data-types) [User-defined types](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/user-defined-data-types)

## Parser decision

The exact test-built candidate at `50a78488542546b8c95e2d6dd19c45a7265f2c4f` reported both raw positives, all three direct controls and the unprotected local alias. The all-native and exact-selector scans agreed with zero reported coverage skips. Secure local string and object aliases, built-in decorator qualification, unknown imported types and the reference-name control stayed quiet. [Candidate receipt](candidate.json)

Microsoft's `secure-secrets-in-params` implementation recognizes names containing `password`, `pwd`, `secret`, `accountkey` or `acctkey`. The upstream Semgrep pin additionally recognizes `token`; the authored `accessToken` control distinguishes them. The Microsoft rule recognizes secure type aliases and excludes known metadata identifiers such as `keyVaultSecretName`. Keep these naming and type differences explicit when comparing results. A bounded compiler reference replay requires a pinned, checksum-verified release of the official CLI, an explicit linter configuration, and `bicep lint <file> --no-restore`. Capture diagnostic IDs and spans, intentional lint waivers and unresolved module dependencies. [Official rule source](https://github.com/Azure/bicep/blob/main/src/Bicep.Core/Analyzers/Linter/Rules/SecretsInParamsMustBeSecureRule.cs) [Official rule tests](https://github.com/Azure/bicep/blob/main/src/Bicep.Core.UnitTests/Diagnostics/LinterRuleTests/SecretsInParamsMustBeSecureTests.cs) [Official linter rule](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/linter-rule-secure-secrets-in-parameters) [CLI lint](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/bicep-cli#lint) [Official releases](https://github.com/Azure/bicep/releases)

The MIT Tree-sitter Bicep grammar recognizes top-level parameter declarations, decorator groups, type declarations and local/import syntax. Crates.io publishes `tree-sitter-bicep 1.1.0` at 68,282 bytes with checksum `c02553520c500f552f1dee90d02a29717c82d5b395204b3995d356c6d15931f9`. Its signed upstream tag identifies commit `bff59884307c0ab009bd5e81afd9324b46a6c0f9`. The Rust binding uses `tree-sitter-language 0.1` and the generated parser is ABI 14, within the workspace Tree-sitter 0.26 runtime's supported 13–15 range. Verify parse trees for comments, decorator grouping, qualified calls and local aliases before mapping findings. This evidence checked metadata and grammar source only. [Sparse registry index](https://index.crates.io/tr/ee/tree-sitter-bicep) [Crate documentation](https://docs.rs/crate/tree-sitter-bicep/1.1.0) [Upstream release](https://github.com/tree-sitter-grammars/tree-sitter-bicep/releases/tag/v1.1.0) [Bicep grammar](https://github.com/tree-sitter-grammars/tree-sitter-bicep/blob/bff59884307c0ab009bd5e81afd9324b46a6c0f9/grammar.js) [Generated parser](https://github.com/tree-sitter-grammars/tree-sitter-bicep/blob/bff59884307c0ab009bd5e81afd9324b46a6c0f9/src/parser.c) [Tree-sitter 0.26 ABI](https://github.com/tree-sitter/tree-sitter/blob/v0.26.11/lib/include/tree_sitter/api.h)

With a parser available, start with complete top-level parameters of directly confirmed `string` or `object` type and unique local aliases to those types. Bind preceding decorator groups to the matching declaration, and count a valid bare or qualified built-in `secure` call or a proved secure local alias. Keep parse errors, unresolved binding, imports and ambiguous types quiet until a complete proof is available. A parameter name gives a likelihood signal. Confirm selector or name-heuristic policy for genuine secret values and common identifiers before extending beyond the exact pin. A source-text scan cannot prove declaration ownership, types, or decorator binding.
