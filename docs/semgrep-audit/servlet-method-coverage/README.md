# Servlet security constraints and effective method coverage

Semgrep rule `java/servlets/security/security-constraint-http-method.yaml#security-constraint-http-method` matches each `http-method` element. The two pinned positives at lines 71 and 73 are in one role-bearing constraint. AutoReview's `java-servlet-uncovered-http-methods` stays quiet on the raw fixture path. The same bytes at `pin/app/src/main/webapp/WEB-INF/web.xml` produce a single finding on the URL pattern at line 69 with related locations at lines 71 and 73. The pin contains no annotated clean case. [Pinned rule and fixture](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/java/servlets/security)

The test-built CLI from `8fa137b4082abc79f752406b7613080dd7752e59` produced 10 exact native findings across 17 authored cases. It also produced 31 unrelated cross-file duplication findings from their shared fixture structure. Raw, canonical and authored runs reported zero analysis coverage skips. The receipt verifies the archived binary digest, exact synthetic base and head commits, and hashes of the pinned rule, fixture and authored sources. No application was built, deployed or executed.

| Authored case | Exact native result | Effective constraint evidence |
| --- | --- | --- |
| `listed-role` | 8, related 9 and 10 | The two listed methods require the reporter role. The selected exact URL pattern leaves other methods uncovered. |
| `omitted-method` | 8, related 9 | The empty authorization constraint denies the methods it covers. OPTIONS falls outside the constraint. |
| `deny-uncovered` | Quiet | The application denies uncovered methods. |
| `complete-listed-and-omitted`, `all-methods` | Quiet | Explicit and complementary coverage combine for the exact pattern, or one constraint covers all methods. |
| `intentional-public-method` | Quiet | The protected complement and intentionally public OPTIONS declaration cover all methods. |
| `broader-pattern` | 8, related 9 and 10 | An all-method constraint for `/*` does not replace the narrower exact match at `/reports/export`. |
| `transport-only` | 8, related 9 | The only listed method requires confidential transport. An authorization-role requirement is unnecessary for a meaningful coverage difference. |
| `no-protection` | 8, related 9 | The named method has no authorization or transport requirement. The structural finding has no proven difference in effective protection. |
| `documentary` | 8, related 9 and 10 | The sample's suffix matches the detector, but the document is outside a selected web application. |
| `foreign-namespace`, `mixed-invalid` | Quiet | The namespace does not identify a Servlet descriptor, or the same collection mixes mutually exclusive method declaration forms. |
| `annotation-shadowed` | 8, related 9 and 10 | An all-method class annotation is present. The descriptor declares a constraint for the exact mapped pattern, so the annotation cannot fill it. |
| `annotation-only` | Quiet | The Servlet annotation restricts GET and has no nondefault method-independent constraint. This registration has uncovered methods and lies outside the XML detector. |
| `included-fragment` | 8, related 9 and 10 | The WAR depends on a local JAR whose selected named fragment covers the complement. The current descriptor-only result misses the merged coverage. |
| `excluded-fragment`, `metadata-complete` | 8, related 9 and 10 each | Each WAR depends on a local JAR with complementary coverage. An empty absolute ordering excludes the fragment in the first case. Complete main metadata excludes it in the second even though the ordering names it. |

For an effective coverage finding, first bind the descriptor to the selected application. Preserve coverage calculation by exact pattern and combine only sources selected by deployment metadata. An independent narrow improvement can distinguish a real authorization or transport requirement from a structural coverage notice and distinguish a selected WAR descriptor from a documentary suffix match. A bounded fragment extension can resolve a direct local dependency, controlled fragment ordering and complete metadata before adopting complement coverage. Leave external JARs, overlays and unknown container defaults contextual. Any annotation extension needs stock Servlet namespace, a proven mapping and descriptor precedence. A missing method constraint alone does not establish application reachability or runtime access. [Servlet 6.0 specification, §§8.2 and 13.4.1](https://jakarta.ee/specifications/servlet/6.0/jakarta-servlet-spec-6.0) · [Servlet 6.0 uncovered methods, §13.8.4](https://jakarta.ee/specifications/servlet/6.0/jakarta-servlet-spec-6.0#uncovered-http-protocol-methods)

## Narrowed native candidate

The candidate requires an effectively protected method in the exact descriptor constraint. A named authorization role or explicit empty authorization constraint can provide that protection, as can INTEGRAL or CONFIDENTIAL transport. All declarations still contribute to method coverage. If another constraint permits unauthenticated or cleartext access for the same methods, that dimension of protection is relaxed. An explicit denial retains precedence over a permissive declaration.

The candidate replay expects nine exact authored findings. It removes only `no-protection:8` from the archived receipt and preserves the canonical anchor at 69 with related method lines 71 and 73. The analyzer still accepts the established `WEB-INF/web.xml` suffix because no available project helper can prove Servlet descriptor selection while preserving the canonical fixture. The documentary and included-fragment findings therefore remain. Effective fragment ordering, annotation-only constraints and container overrides still require application binding.

## Replay

Replay the archived baseline from a checkout containing this directory:

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 45 -- \
  python3 docs/semgrep-audit/servlet-method-coverage/replay.py \
    /workspace/audit-runtime/verified-clis/express-ai-scala-8fa137b4 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/servlet-method-coverage/baseline.json
~~~

To verify the native candidate, pass the test-built CLI in place of the archived CLI, pass its source SHA using `--candidate-commit`, and emit a separate receipt.
