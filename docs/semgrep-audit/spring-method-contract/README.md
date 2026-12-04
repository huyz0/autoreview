# Spring MVC method contracts for database writes

The Semgrep rule `java/spring/security/unrestricted-request-mapping.yaml#unrestricted-request-mapping` identifies method-level `@RequestMapping` annotations that omit a method list. The byte-exact positives are at lines 7 and 13. Clean annotations at 23 and 34 specify GET and POST. The positive bodies contain only comments describing state changes. An import-bound replay adds three stock Spring imports and preserves the bodies, so those mappings still lack executable mutation evidence. [Pinned rule and fixture](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/java/spring/security)

The recorded test-built CLI comes from `cf0ef153b2969573f8a5dec3d0dafcab19bda86e`. It produced no exact findings for the raw fixture, the bound fixture or the 17 authored controls under the adjacent IDs `java-spring-csrf-disabled`, `java-sql-injection-taint`, `java-sql-string-concat` and `java-sql-runtime-text`. The receipt records unrelated duplication findings and zero analysis coverage skips. The fixture project uses the Spring Boot 3.4.0 web and JDBC starters, a dummy H2 table and fixed SQL. The application and database were used as source evidence only.

## Effective method and mutation evidence

The Spring MVC implementation uses the nonempty method condition when only one declaration supplies it. With two nonempty conditions it combines their union. Two empty conditions admit GET. Spring MVC handles ordinary OPTIONS separately from this empty handler condition, so an unrestricted declaration does not establish the behavior of every HTTP method. The stock `JdbcTemplate.update(String, Object...)` overload executes a SQL update with bound arguments. The `execute(String)` overload executes the supplied statement. The two candidate fixtures call those stock methods with literal DML on a bound controller field. [Spring MVC mapping documentation](https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-requestmapping.html) · [Spring Framework 6.2.0 method-condition implementation](https://github.com/spring-projects/spring-framework/blob/v6.2.0/spring-webmvc/src/main/java/org/springframework/web/servlet/mvc/condition/RequestMethodsRequestCondition.java) · [JdbcTemplate 6.2.0](https://docs.spring.io/spring-framework/docs/6.2.0/javadoc-api/org/springframework/jdbc/core/JdbcTemplate.html)

| Authored control | Anchor | Bounded expectation |
| --- | --- | --- |
| `ReportMappings` implicit method list | 21, DML at 23 | An unconditional stock `update` issues a literal INSERT. Both the type and method omit HTTP methods. |
| `ReportMappings` explicit empty list | 26, DML at 28 | An unconditional stock `execute` issues a literal UPDATE. The empty array has the same method-condition semantics as omission. |
| `ReportMappings` read-only and ephemeral state | 31 and 36 | The JDBC query reads the dummy table count. The local counter cannot change shared state. |
| `ReportMappings` runtime method guard | 42, DML at 47 | A stock servlet request method check throws before the direct DML unless the method is POST. The stock mapping by itself is unrestricted. |
| `ReportMappings` explicit POST and composed POST | 50 and 55 | Both declare the write method. |
| `ReportMappings` explicit GET and helper call | 60 and 65 | The explicit-GET defect lies outside this pin's narrow mapping scope. The helper-wrapped update lies outside direct mutation proof. |
| `ReportMappings` stock read-only execute and application lookalike | 74 and 79 | The same stock `execute(String)` overload runs a SELECT. The application's `update` method returns the text length of a literal SQL preview. |
| `TypeScopedMappings` inherited method condition | 20 | The enclosing type supplies POST, so the handler's empty declaration inherits it. |
| `TypeScopedMappings` two nonempty conditions | 32 | Type GET plus method POST yields GET and POST under the stock implementation. This explicit combined mapping is outside the initial detector contract. |
| `TypeScopedMappings` application composition | 49 | The locally declared meta-annotation explicitly supplies POST. |
| `TypeScopedMappings` conditional and unregistered classes | 62 and 72 | A runtime property controls registration of one component. The other class lacks the stock controller stereotype. |
| `UnboundMappings` homonym | 21 | An application annotation has the same simple name and does not register a Spring route. |

The proposed `java-spring-unrestricted-mutating-request-mapping` contract is a source-level correctness check. Resolve the stock controller and handler annotations, method-condition inheritance, and the directly bound JDBC operation before reporting. Keep unresolved request guards, runtime registration, custom conditions and indirect effects contextual. A deployed CSRF conclusion separately needs effective authentication, browser credentials, security filter behavior and deployment reachability. [Spring MVC custom registration and conditions](https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-requestmapping.html#custom-annotations) · [Spring Security request forgery protection](https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html)

## Replay

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 45 -- \
  python3 docs/semgrep-audit/spring-method-contract/replay.py \
    /workspace/audit-runtime/verified-clis/c-csharp-cloud-sql-focused-cf0ef153 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/spring-method-contract/baseline.json
~~~

Pass a test-built candidate CLI and `--candidate-commit <full SHA>` to enforce the two expected candidate anchors and emit a separate receipt.
