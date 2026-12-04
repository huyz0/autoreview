# Java Servlet response and equality replay

This fixture-only replay uses Semgrep pin a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2 and the test-built CLI from AutoReview checkpoint 8c9742e69033c595a9530091f3dc91ec71474c1f. Its SHA-256 is a26ef314346019a2396e968fc0f93079fcaeb098149a3501da5853546fdb7ec5. The pinned Java language tree has one non-security correctness definition with a partial mapping, so this replay includes it alongside four related Servlet response definitions. The receipt records 25 pinned positive markers, 17 clean markers, 43 authored control anchors and 13 separate static cases. The fixtures were reviewed as source without starting a Servlet container or executing Java.

| Upstream rule ID | Exact raw native result | Separate proof and remaining difference |
| --- | --- | --- |
| cookie-missing-httponly | java-insecure-cookie at 31 and 33. The dedicated emission rule is silent. | With stock javax imports and configured name cookie, java-servlet-session-cookie-missing-http-only reports at prefixed lines 12 and 20, corresponding to raw emissions 8 and 16. The raw explicit false at 33 remains the generic setting diagnostic. The rest of the pin includes unknown ownership, helper calls and branch-local state. |
| cookie-missing-secure-flag | java-insecure-cookie at 32 and 33. The dedicated emission rule is silent. | The same controlled prefix and name configuration recover java-servlet-session-cookie-missing-secure at prefixed line 12, corresponding to raw emission 8. Explicit false at raw line 32 remains the generic setting diagnostic. |
| url-rewriting | No mapped diagnostic. Pinned calls at 18, 23, 28 and 33 are quiet. | All authored session-tracking modes stay quiet. A useful finding can follow a stock encoder result to a delivered link or redirect in the same web application, require an existing or created session and prove that URL tracking is enabled by its descriptor or initialization. |
| permissive-cors | No mapped diagnostic. The fixture has Servlet and Spring cases and includes invalid literal origin values. | java-permissive-cors reports authored header lines 7, 31 and 45. Missing typed addHeader at 12 and literal lowercase null at 16 are useful candidates. The reported intermediate overwrite at 31 and non-Servlet recorder at 45 expose overmatching. |
| eqeq | java-self-comparison at 8. Pinned boolean inequality at 13 and floating inequality at 19 stay quiet. | The operator determines the diagnostic. For stable operands, integer, boolean and reference self-inequality evaluate false. A floating self-comparison can be a deliberate NaN check. Existing authored hits include assert, repeated calls, increments and 1 == 1. |

## Servlet cookie state

- The native flag IDs follow a stock Servlet response emission and cookie identity. A directly proven Servlet session ID at CookieFlags.java line 10 reports both missing flags even with no configured names. With an exact configured APP_SESSION name, line 15 also reports both. Empty configuration and lowercase app_session leave line 15 quiet. The two import-prefixed pinned replays add exactly four lines before the original source. Off and on receipts use identical prefixed source hashes.
- Proven missing HttpOnly at 21, missing Secure through a straight alias at 28 and Jakarta generic attribute removal at 44 report. Explicit true settings at 36 and present generic attributes at 51 remain quiet. The unrelated preference at 70, expired and empty cookie at 76, emission attempted after flushBuffer at 82 and uncertain conditional setter at 91 stay quiet. Jakarta Servlet distinguishes the cookie object, its flag values and response emission. [Cookie API](https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/http/cookie) · [HttpServletResponse.addCookie](https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/http/HttpServletResponse.html#addCookie(jakarta.servlet.http.Cookie))
- The generic setting diagnostic reports explicit false at 56 and 57, a false Secure assignment later overwritten by true at 63, and the unrelated recorder at 99. A focused extension can preserve configuration and directly proven values while checking the final effective state on the emitted cookie. A constant condition or multiple explicit branch states should come from analyzed control flow. Calls to arbitrary mutators and external response wrappers can leave the effective state unknown.

## Session URL rewriting

The Servlet specification describes URL rewriting as session-ID propagation when enabled and needed. A response encoder may return the input unchanged. A web application can explicitly select its session tracking modes. The older spellings encodeUrl and encodeRedirectUrl appear in Servlet 5.0 as deprecated and are absent from the Servlet 6.0 API. [Jakarta Servlet 6.1 session tracking](https://jakarta.ee/specifications/servlet/6.1/jakarta-servlet-spec-6.1.html#url-rewriting) · [ServletContext mode selection](https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/ServletContext.html#setSessionTrackingModes(java.util.Set)) · [Servlet 5.0 deprecated APIs](https://jakarta.ee/specifications/servlet/5.0/apidocs/deprecated-list) · [Servlet 6.0 response API](https://jakarta.ee/specifications/servlet/6.0/apidocs/jakarta.servlet/jakarta/servlet/http/httpservletresponse)

The candidate positives are SessionLinks.java lines 14 and 21 when the adjacent web application descriptor explicitly includes URL tracking. A descriptor restricted to COOKIE makes the same source inapplicable. With no descriptor, keep tracking unknown. A discarded result at 26, a proven no-session branch at 31 and a local formatter at 40 stay quiet. Separate optional configuration advice can address a selected cookie-only deployment's explicit URL mode without asserting that any specific request rewrites a link.

## Effective CORS response header

HTTP header names are case-insensitive. The Fetch CORS check uses a single serialized origin, the literal lowercase null, or an exact wildcard for requests whose credentials mode permits it. The strings Null and *.example.invalid are ineffective as a raw Access-Control-Allow-Origin value. A framework-level origin pattern can express a different policy when it emits a concrete origin. An intentionally public resource may allow a wildcard for credential-free reads. [Fetch CORS protocol and credentials](https://fetch.spec.whatwg.org/#cors-protocol-and-credentials) · [Fetch CORS check](https://fetch.spec.whatwg.org/#cors-check)

Start with a bound Servlet response and recognized setHeader or addHeader call. Follow same-response aliases and effective values through a bounded straight-line region. Candidate broadened positives are ResponseHeaders.java lines 12 and 16 and the existing line 7. Leave invalid values at 20 and 21, concrete and unknown origins at 25 and 26, an unrelated header at 27, an overwritten wildcard at 31, an effective multiple-value response at 37 and the unrelated recorder at 45 outside an effective broad-origin finding. Header overwrite and commit proofs must stay on the same response. A conflicting or otherwise invalid header can support a distinct correctness diagnostic. [HttpServletResponse.addHeader and setHeader](https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/http/HttpServletResponse.html)

## Java equality semantics

Keep Equality.java line 7 and add stable primitive or reference inequality at lines 11 and 15. The first is always true and the latter two are always false for the bound operands in the controls. The pinned message uses the same truth outcome for both operators. Lines 28 and 32 can test NaN, and 36 uses the explicit library API. The two calls at 40 and updates at 44 evaluate separately. Preserve the upstream exclusions for an assertion at 19 and a literal sentinel at 48. A narrower diagnostic can distinguish actual local or parameter identity from repeated syntax that may read changed state. [Java SE 25 JLS equality operators](https://docs.oracle.com/javase/specs/jls/se25/html/jls-15.html#jls-15.21)

## Exact verification

The full receipt is baseline.json. Each case checks its exact committed synthetic snapshot and records selected native IDs, matched paths and lines, unrelated diagnostics and coverage notes. There were zero coverage skips. An AST match on an upstream example does not establish that the example is a complete compilable application.

From an AutoReview checkout containing this directory:

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 180 -- \
  python3 docs/semgrep-audit/java-servlet-lifecycle/replay.py \
    /workspace/audit-runtime/verified-clis/php-flask-gcp-8c9742e6 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/java-servlet-lifecycle/baseline.json
~~~

## Exact native candidate

The test-built CLI at `bc5020ae6cde9f8eb2d11336122e55d62fe8e986`
replayed all 13 cases with zero analysis coverage skips. The same rule IDs
now report the stable Java equality operands and the three effective
Servlet header declarations described above. Existing Spring wildcard
configuration calls and the cookie policy findings are preserved. The
complete exact receipt is `candidate.json`. Replay with the candidate
commit passed as `--candidate-equality` and add `--candidate-cors`.
