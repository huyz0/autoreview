# Review Spring changes

Enable the Java and Kotlin rule pack for source checks. Enable Spring configuration analysis to compare local Boot settings. Add a revision-pinned CI artifact for checks that depend on resolved Spring behavior.

## Enable source rules

Register the `packs/spring` directory from an AutoReview checkout. For a pilot, set `trust: shadow` in `.autoreview/rulepacks.yaml` so findings appear as suppressed in the JSON report. Run the same diff with full trust in an isolated trial to assess surfaced findings.

```yaml
packs:
  - id: spring
    source:
      kind: local
      path: ../autoreview/packs/spring
    trust: shadow
```

The pack covers scheduled method parameters, scalar async return types, simple JPA modifying queries, explicit AOP self-invocation, and detached subscriptions in a narrow request-handler shape. The separate `packs/spring-web-security-policy` pack flags literal catch-all public access. Enable it for applications whose policy requires review of that setting. Both packs need ast-grep. Typed transactional findings also cover supported implicit calls.

Set `spring.modules` to repository-relative module directories. Use `"."` for the root application. These two packs resolve only when the review touches Java or Kotlin in scope, and their patterns share the regular ast-grep scan. Spring's existing built-in rules follow the ordinary analyzer settings. [Pack registration and trust](autoreview-directory-layout.md#rulepacksyaml)

## Review Boot configuration

Set `spring.enabled: true` in `.autoreview/config.yaml` to compare affected modules at the merge base and head. This example declares two application profiles and enforces explicit Actuator and client policy.

```yaml
spring:
  enabled: true
  modules: [services/orders]
  profiles: [[prod], [staging]]
  allowedActuatorEndpoints: [health, info]
  clientDeadlines:
    orders.billing.deadline: {minMs: 100, maxMs: 3000}
```

The analyzer reads tracked `src/main/resources/application*.yml`, `.yaml`, and `.properties` files, their `config/` variants, and supported relative or `classpath:` imports. It follows the declared profile order, local overrides, and supported multi-document activation. Supply effective profiles as separate lists. Omitting `profiles` reviews the default profile. Read limits apply per run, and unchanged parsed content is reused between snapshots and profiles.

Duplicate properties are evaluated within one document. The Actuator check compares configured exposure against the allowlist and accounts for exclusions. It describes configuration exposure. Authorization and deployed reachability require separate evidence. Deadline checks accept integer milliseconds or `ms`, `s`, `m`, `h`, and `d` values for policy-mapped keys. Set `closedConfigInputs: true` only when the declared inputs are complete. Supply additional non-secret inputs by name under `configInputs`. Remote imports, unsupported YAML features, and dynamic profile loading produce partial coverage. Finding locations omit configuration values.

Run `autoreview diff --static-only --changed-lines --base BASE --head HEAD` for deterministic findings on changed behavior. A removed production override can appear as old-side related evidence when the affected setting is unchanged on the head side.

Use `spring.families` to select configuration and CI checks independently. Supported names are `configuration`, `jvm`, `dependencies`, `reactive`, `persistence`, `messaging`, `contracts`, `architecture`, and `sarif`. Omitting the list enables every family that has input. Pack and specialist activation use their own registration.

## Add resolved CI evidence

Set `spring.evidenceFile` to a repository-relative JSON path in the review checkout. Generate or download the file in CI after determining the full merge-base and head object IDs. The artifact is a CI input and can live in an ignored directory. AutoReview rejects an artifact for a different revision pair and reports incomplete coverage.

For Java, `packaging/spring/ExportSpringJvmFacts.java` uses JDK 17 or later, the application's resolved compile classpath, and a UTF-8 file listing the module's Java sources relative to the repository root. Run it on each revision with that revision's sources and classes. The advice argument declares which proxy-based features are active for the specified profile. Use `transaction`, `method-security`, or `transaction,method-security`. This adapter resolves supported self-calls on Spring components and explicit MVC path variables. It also suppresses chain-wide claims by reporting an incomplete chain inventory. Kotlin semantic facts and facts from live contexts, brokers, and databases can come from CI producers using the same contract.

```sh
java ExportSpringJvmFacts.java /path/to/pinned-checkout services/orders prod "$CLASSPATH" transaction sources.txt > orders-scope.json
```

Pass `none` when the application has neither kind of proxy advice. Pass `--parameter-names` when the application compiles with `-parameters` to resolve implicit Java `@PathVariable` names. If a custom handler mapping registers controller classes by annotation, add `--controller-annotation=fully.qualified.Annotation`. Supply this option for each marker the application registers.

After producing `orders-before.json` and `orders-after.json` in the same shape, bundle them from the directory containing the pack scripts.

```sh
python bundle-evidence.py \
  --base "$MERGE_BASE" --head "$REVIEW_HEAD" --producer orders-ci \
  --before orders-before.json --after orders-after.json \
  > spring-evidence.json
```

Use repeated `--before` and `--after` arguments for multiple module/profile pairs. The assembler accepts repeated `--sarif MODULE PROFILE FILE` arguments for existing tools. Place the resulting file at the configured `spring.evidenceFile` before running `autoreview diff`. Normal review reads the resulting facts. Build execution and classpath resolution belong to CI.

### Evidence contract

`version` is `1`. Each item in `before` and `after` is a unique `module` and `profile` pair with optional `jvm` and `ecosystem` objects. A `site` has a stable `id`, `at: {path, line}`, and optional `related: [{path, line}]`. Use repository-relative paths with forward slashes and one-based lines. Include a related source location when a property, registration, or dependency change can affect a declaration in another file. Keep both snapshots comparable and omit sections whose inputs you cannot establish. A supplied empty collection means the producer checked that collection and found no entries. The reviewer compares a collection only when both revisions supply it.

| Input | Required coverage |
| --- | --- |
| `jvm.methods` and `jvm.invocations` | Method identity, bean, advice, interception mode, call dispatch and source locations. Attribute calls using resolved types. |
| `jvm.routes` | Resolved path templates, HTTP methods, required bindings, and policy classification. For chain checks, supply a complete ordered chain inventory for both revisions, including applicable defaults. The supported predicate kinds are `any`, `exact`, `prefix`, and `custom`. Mark unknown matcher semantics as `custom`. |
| `jvm.writes` and `jvm.injectionSites` | Effective transaction and intended store manager, or resolved bean candidates after qualifiers and scope. Supply only the contexts the producer examined. |
| `ecosystem.build` | Resolved Boot minor line and Cloud train with the train's allowed Boot lines from a versioned reference. |
| `ecosystem.reactive`, `clients`, and `queries` | Resolved scheduler and subscription ownership, effective client deadlines, or parsed named queries with repository bindings and fetch details. |
| `ecosystem.reactiveRetries` | A stable site for the resolved Reactor retry and external write. Set `resubscribesWrite` and `mayRetryAfterEffect` from the exact retry boundary and failure behavior. Set `replaySafety` to `idempotent`, `non-idempotent`, or `unknown` from the write contract. Include the write or policy location in `site.related` when it can change the finding. |
| `ecosystem.repositoryOrigins` | Stable site for the internal coordinate and Gradle configuration, `component` with the resolved group, artifact and version, `configuration`, actual repository `origin`, and `approvedOrigins`. Use stable, non-secret repository identifiers. Compare the same policy and selected component on both sides. Add the repository declaration or content filter to `site.related`. |
| `ecosystem.archiveBudgets` | Stable site for one declared aggregate byte limit, the positive `limitBytes`, the measured `acceptedExpandedBytes` across its full scope, and `withinPerEntryLimits` for the same extraction. Only count output the extractor accepted. The fixture must specify which nested archives share the budget. |
| `ecosystem.jdbcBatches` | Stable site for one batch and its effective driver. Supply the `driver`, `driverVersion`, `successNoInfoObserved`, `reportsExecutionFailure`, and `requiresExactCounts` from the same operation and settings. The last field represents an explicit exact-count policy. |
| `ecosystem.kafka` and `batch` | Listener acknowledgment policy and proven write ordering, or a step's requirement and support for restart state. |
| `ecosystem.migrations` and `openapi` | Comparable complete lists with stable IDs, release provenance and checksums, or operation identity and request/response contract facts. |
| `ecosystem.graphql` and `modulith` | Required resolver coverage, or module membership and dependency policy. |
| `sarif` | Head-revision SARIF result embedded as `{module, profile, document}`. Use repository-relative result URIs. AutoReview retains results on changed files in scope and attaches producer and revision metadata. |

The [Rust contract and rule implementations](../crates/core/src/analyzers/spring/evidence.rs) establish exact field names and enum values. The [evidence fixtures](../crates/core/src/analyzers/spring/evidence/tests.rs) show comparable inputs and negative controls. Keep the producer and its tests in trusted CI. Base/head values identify the artifact's input revisions.

## Enable the optional model specialist

Copy `packs/spring-specialist/skill.yaml` and `instructions.md` to `.autoreview/skills/spring-review/`. Adjust the manifest globs to the security and application files in the Spring modules under review. Select it with `--aspects spring-review` to run that specialist and retain Spring correctness and security findings from deterministic analyzers. The implementation plan records the candidate order and rollout checks. [Spring implementation plan](spring-implementation-plan.md)
