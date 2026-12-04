# Hugo localhost base URL scope

Audit source and verified test-built archive both correspond to `0de360f4d1dfd4944232a13b7468ef44e3efd4df`. The CLI SHA-256 is `2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60`. The runner stages pinned sources from `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, invokes archived static review with exact base and head commits, and selects the native ID through `AUTOREVIEW_FIXTURE_RULE_IDS`. The runner disables Git automatic maintenance for its own Git and AutoReview subprocesses. It never runs Hugo or the authored workflows.

| Pinned definition | Raw markers | Exact native replay |
| --- | --- | --- |
| `generic/hugo/best-practice/localhost-base-url.yaml` | Positive :2 | No match. Its literal `http://localhost:1313/` satisfies the current structural check. |
| `generic/hugo/best-practice/invalid-base-url.yaml` | Positive :2, clean :21 and :24 | No match on the exact aggregate source. Duplicate assignments make the TOML document unusable. The ledger's previous isolated-line evidence remains separate. |

The archive ran `hugo-base-url-missing-scheme-or-host` and reported only the five structural controls below. It parsed TOML, YAML and JSON and kept the key and multiline value ranges. It also reported malformed values in an unused development role and in a structurally bad default file overridden by production. Current native behavior is per changed file and scoped to syntax.

| Control | Exact native range |
| --- | --- |
| `formats/toml/config/production/hugo.toml` | :2 |
| `formats/yaml/config/_default/hugo.yaml` | :2–3 |
| `formats/json/config/production/hugo.json` | :2 |
| `formats/dev/config/development/hugo.yaml` | :1 |
| `formats/overridden/config/_default/hugo.toml` | :1 |

## Proposed contextual coverage

A narrowly scoped mapping can report an effective loopback HTTP(S) host for a repository-selected public production Hugo build. Conventional Hugo builds default to production and the local server defaults to development. Hugo applies the selected environment configuration over `config/_default`. `HUGO_BASEURL` overrides configuration and `--baseURL` overrides both. A plain config finding cannot establish which deployment or invocation consumes that file. [Hugo configuration and precedence](https://gohugo.io/configuration/introduction/) · [Hugo CLI flags](https://gohugo.io/commands/hugo/)

- Explicit production positives for a selected conventional build are `explicit-toml/config/production/hugo.toml:2`, `explicit-yaml/config/production/hugo.yaml:2`, and `explicit-json/config/production/hugo.json:2`. They cover IPv4, hostname case and terminal dot, and bracketed IPv6. A localhost default inherited by production is at `default-inherited/config/_default/hugo.yaml:2`. The pinned spelling includes localhost and specifically 127.0.0.1. The production host check may cover the IPv4 loopback block and IPv6 loopback as structural analogues. [RFC 6761 localhost](https://www.rfc-editor.org/rfc/rfc6761#section-6.3) · [IANA IPv4 special-purpose address registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)
- Keep development and preview controls quiet in a production-only policy. The public production override in `overridden/config/production/hugo.toml:1` supersedes the local default. A hostname containing the text `localhost` or a URL with a local marker in its query or path remains distinct from an actual loopback host. Keep duplicate, nested, non-string, blank or data-resource values outside the first proof.
- `ci-override` shows a selected invocation whose literal command-line value supersedes its environment and configuration. `ci-dynamic` shows an unresolved CI variable override. The workflow is an invocation fixture. It supplies no deployment evidence beyond those literal job declarations. A matcher can start with a declared production policy that attests config inputs and leaves invocation-level override resolution unresolved. An actual deployment assertion requires explicit selection or independently proved workflow scope and exact effective inputs.
- Reuse the existing Hugo key parser, marked ranges and snapshot reader as a source fact. Resolve a single supported top-level value from a selected root and environment, preserving its config path and span. Track genuinely contributing defaults, overriding options and invocation locations in related evidence. To catch an inherited setting newly exposed by deletion of an override, a changed-file-only scan is insufficient. Compare selected affected config provenance or reevaluate the changed site's resolved inputs. Custom `--config` or `--configDir`, environment selectors, external deployment variables, runtime workflows, language-specific values and theme/module merges remain outside the first narrow scope.

## Replay

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/hugo-base-url-scope/replay.py \
  /workspace/audit-runtime/verified-clis/schedule-batch-django-mail-0de360f4 \
  /workspace/semgrep-rules
```
