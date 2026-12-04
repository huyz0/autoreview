# OpenAPI operation policies

| Pinned rule | Pin behavior | Archived native behavior |
| --- | --- | --- |
| `yaml/openapi/security/use-of-basic-authentication.yaml` | Flags an OpenAPI 3 HTTP Basic scheme declaration. The raw positive starts on line 30 and the API-key peer on line 34 is clean. The fixture also selects Basic as one root security alternative. | No Basic finding. |
| `yaml/openapi/security/openai-consequential-action-false.yaml` | Matches `post`, `put`, `patch` and `delete` mappings with explicit `x-openai-isConsequential: false`. Raw method anchors are 16, 23, 30 and 37. GET at line 9 is clean. | No Actions confirmation finding. |

The replay reads the exact rule and fixture bytes from Semgrep Rules `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. It records fixture/definition digests and the original annotations. The archived AutoReview CLI is from `f3aaca50971b76ea01b8c642a1abfe4b6e5781c8`, SHA-256 `716eecc657bb90a7e16704929c4ddd76398541c19b995d003342cd12b491593c`. [Basic rule](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/yaml/openapi/security/use-of-basic-authentication.yaml) [Actions rule](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/yaml/openapi/security/openai-consequential-action-false.yaml)

All four runs reported zero findings for the two mappings and zero coverage skips. They exercised the all-native and exact fixture selector modes with the proposed policy keys absent and present. The archived schema has no selector for either proposal. The adjacent rule `openapi-query-api-key` reported the upstream query fixture at line 31 each time. Its header alternative and the Basic/Actions controls gave no equivalent findings. The generic `duplicate-code-block-cross-file` at the raw Basic fixture's line 1 was independent of the auth semantics. The supervisor observed 41 zombies before and after, zero adopted children and 4.266 seconds of replay.

```sh
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/openapi-operation-policy/replay.py \
  /workspace/audit-runtime/verified-clis/s3-flask-spring-focused-f3aaca50 \
  /workspace/semgrep-rules --receipt /tmp/openapi-operation-policy-baseline.json
```

The optional `--candidate-sha256` flag requires the exact newer CLI hash and verifies both policy modes, matching the policy-on findings and related locations exactly by rule ID and line. The controls use reserved domains and inert OpenAPI descriptions.

## Effective Basic authentication

A repository can explicitly deny use of Basic on selected contract paths via proposed `artifactChecks.openApiBasicAuthenticationDenied`, reported as `openapi-basic-authentication-in-use`. Require a unique typed OpenAPI 3 operation and its effective Security Requirement. Operation-level `security` overrides root `security`; an empty array removes security. Different list entries are OR alternatives. Every named scheme in a single entry must be applied together. An empty mapping is an anonymous alternative; another known alternative can still expose Basic when the policy bans any use. A live application of a typed `type: http` / `scheme: basic` local security scheme is enough to report policy use, with the scheme declaration as related evidence. Verify aliases only when a complete cycle-free, same-document binding to a unique component is available. [OpenAPI Operation Object](https://spec.openapis.org/oas/v3.1.0#operation-object) [Security Requirement Object](https://spec.openapis.org/oas/v3.1.0#security-requirement-object)

Expected selected positives are `auth-policy.yaml:12` (inherited OR), `:16` (explicit AND) and `:23` (anonymous OR direct Basic). All resolve to the immediate scheme at line 56. The raw Basic proof is the actual GET at line 12 and its related scheme at line 31. The raw excerpt lacks a complete operation response object. The authored comparison includes responses.

The header override at `auth-policy.yaml:30`, the anonymous override at `:36` and unused `deadBasic` scheme at `:61` stay quiet. The sibling-file reference at operation `:41` and direct same-document reference at `:47` remain unresolved in the first candidate. The unselected JSON contract also stays quiet even though it uses a known Basic scheme. This is a selected contract policy. RFC 7617 discusses use of Basic with transport protection. A declared OpenAPI server URL alone cannot establish actual deployment behavior. [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617.html)

## Effective OpenAI Actions confirmation

Scope proposed `artifactChecks.openAiActionsConfirmation` using both repository path and exact unique `operationId`, reported as `openai-actions-confirmation-required`. Selection is evidence that the operation requires confirmation in the intended consumer. A typed literal false allows “Always Allow” under this provider contract; true requires confirmation. For an omitted flag, GET defaults to false and every other operation defaults to true. Resolve the field directly on the selected operation. Ignore lookalike YAML, path-level values, duplicate or unresolved ownership, and malformed extension types. The pinned operation regex omits this consumer proof and relies on methods as a proxy for effect. The receipt includes the proposed config in replay source. [OpenAI Actions production notes](https://developers.openai.com/api/docs/actions/production#consequential-flag)

Expected selected positives are `actions-policy.yaml:11` for the explicit false and `:31` for the selected GET without an extension. Preserve the selected true at `:15` and omitted DELETE at `:17`. The distinct, unselected read-only POST and public GET remain quiet at `:23` and `:28`. A quoted false at `:37` is unresolved. A path-level flag at `:40` has no effect on the selected POST. The identically named operation in unselected `other-consumer.json` and the lookalike operation in `not-openapi.yaml` remain quiet. The selected raw Actions positives have false extension fields at lines 18, 25, 32 and 39. Their raw excerpts omit complete operation response objects; the authored equivalents include them.

Both policies can reuse a typed OpenAPI document and operation iterator built on the existing marked YAML facilities. Keep this operation ownership separate from the existing query-key detector's declaration-level behavior. Resolve security requirements and consumer settings only after repository scope selects the recognized document.
