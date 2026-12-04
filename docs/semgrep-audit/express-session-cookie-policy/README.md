# Express session cookie contract fixtures

Audit base and test-built archive `0de360f4d1dfd4944232a13b7468ef44e3efd4df`. CLI SHA-256 `2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60`. The runner stages the exact shared definition `javascript/express/security/audit/express-cookie-settings.yaml` and its fixture source from Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The Express source is parsed only. No server, middleware or request is run.

| Pinned rule | Raw positive | Proposed exact policy ID |
| --- | --- | --- |
| `express-cookie-session-default-name` | :18 | `express-session-cookie-name-policy` |
| `express-cookie-session-no-path` | :87 | `express-session-cookie-path-policy` |
| `express-cookie-session-no-expires` | :103 | `express-session-cookie-max-age-policy` |

The archive reports no native finding for these raw anchors. In both the policy-off and intended-policy-on staged commits, the archive emits exactly `express-session-cookie-without-secure` at `selected/flags.cjs:12,19` and `express-session-cookie-without-http-only` at :13,20, related to their middleware calls at :8 and :17. The new policy is ignored by that archived implementation. The raw source sketches include wrong shapes, branched mutations and an alternate `expires` path. They are useful as exact baseline evidence but do not establish the selected deployment's contract.

## Candidate assertions

`artifactChecks.expressSessionCookies` selects both `selected/` package shapes, expects `accounts.sid` and `/account`, and limits browser cookie `maxAge` to 900,000 milliseconds. Separate scopes in `defaults/` allow the stock names and path and omit the optional max-age requirement. `excluded/` remains outside the policy.

| Policy | `selected/express-session.cjs` | `selected/cookie-session.mjs` |
| --- | --- | --- |
| Name | :6 omitted, :13 explicit | :7 omitted, :14 explicit, :27 omitted |
| Path | :6 omitted, :15 explicit | :7 omitted, :15 explicit, :27 omitted |
| Maximum age | :6 omitted, :16 explicit | :7 omitted, :16 explicit, :27 omitted |

Explicit sites must retain their related call at CJS :11 or ESM :19. The synthetic signing value shares the source line of the CJS related call to test excerpt handling. The runner asserts that no exact finding location or related location exposes that value and writes only rule IDs and source locators to its receipt. The stock defaults, exact name/path, equal or smaller ages, legacy `express-session` `key` alias, dynamic or escaped options, scoped-out files, and custom import/parameter lookalikes should stay quiet. Alternate `expires` leaves the age verdict unresolved. The policy-off candidate must continue to emit only the two adjacent Secure and HttpOnly rules at their existing exact sites.

## Supported scope

`express-session` uses a top-level name and nested `cookie.path` and `cookie.maxAge`. Its default name is `connect.sid`, and v1.18.2 also reads a legacy top-level `key` when `name` is absent or falsey. `cookie-session` uses the top-level name, path, and maxAge, with default name `session`. Both packages default the path to `/`. The `cookie-session` nested lookalike at :27 does not provide its effective options. Browser expiration alone supplies no conclusion about server-side session expiry or replay. Explicit `expires`, computed ages, dynamic spreads, middleware call-time mutations, and custom cookie handling are external to the initial stock-literal proof. [Express session options](https://expressjs.com/en/resources/middleware/session/) · [Express session v1.18.2 implementation](https://github.com/expressjs/session/blob/v1.18.2/index.js) · [Cookie-session options](https://expressjs.com/en/resources/middleware/cookie-session/)

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 70 -- \
  python3 docs/semgrep-audit/express-session-cookie-policy/replay.py \
  /workspace/audit-runtime/verified-clis/schedule-batch-django-mail-0de360f4 \
  /workspace/semgrep-rules
```

Use `--candidate` with the integrated test-built CLI to assert the proposed anchors and secret handling. The archived replay checks its executable SHA-256. The runner disables Git auto maintenance for itself and the CLI subprocess, and static review verifies the exact fixture base and head.
