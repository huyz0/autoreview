# Apex governor-metered operations inside loops

The [platform-call replay](replay_platform_calls.py) verifies current native
Apex dispatch against all four original fixtures and independent loop
controls. It finds all 32 pinned DML sites, all eight SOQL sites and all eight
SOSL sites, including the four dynamic `Search.query` calls. It also finds
all 16 pinned email and async submissions and the 12 actual approval calls.
The four pinned approval request allocations stay quiet because only the
subsequent calls consume the governor budget. This difference remains in the
conditional ledger.

The native checks use repeatable loop regions, known API names and arities,
lexical shadowing and sibling Apex type names. Tests cover outside-loop
execution, local objects shadowing platform names and the qualified
`System.Search` receiver. Wrappers and inherited or externally defined
receiver types require wider resolution.

## Apex platform configuration

The [platform configuration replay](replay_platform_contracts.py) verifies
all eight fixed key and IV declarations from the pinned Crypto fixture
and their clean cases. It also checks the executable and constant
Salesforce instance URLs and the plaintext `HttpRequest` configuration.
Comments, unrelated custom-object fields, and unconsumed endpoint
strings stay quiet. Those differences keep the two URL mappings partial.

The authored controls verify qualified platform names, local assignments,
reassigned keys and endpoints, named credentials, HTTPS, loopback,
shadowed platform types, and Apex test annotations. The exact replay also
checks that findings redact configuration literals. A changed-lines case
reports the call when only the endpoint declaration changes.

## Historical baseline

The four definitions are pinned at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The source and archived CLI checkpoint are both `0de360f4d1dfd4944232a13b7468ef44e3efd4df`; the archive is `schedule-batch-django-mail-0de360f4` with SHA-256 `2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60`. The exact static replay stages the four original `.cls` fixtures unchanged, four focused Apex classes and one Apex trigger, and a language-dispatch calibration. It verifies raw pin hashes, both Git target commits, exact native IDs, and source anchors. Each run used disabled Git automatic maintenance and auto GC. The six archive cases took 7.977 seconds, reported zero coverage issues, and produced no additional persistent zombies. No Apex code was executed.

| Upstream definition in `apex/lang/performance/ncino/operationsInLoops` | Exact ID | Raw positive sites | Scope of the pin |
| --- | --- | --- | --- |
| `AvoidNativeDmlInLoops.yaml` | `avoid-native-dml-in-loops` | 32 | Native insert, update, upsert, and delete statements, plus the written single-argument `Database` call patterns, inside braced loops. |
| `AvoidOperationsWithLimitsInLoops.yaml` | `avoid-operations-with-limits-in-loops` | 20 | Mail submission, queueing, scheduling and batch scheduling. Also matches construction of `Approval.ProcessSubmitRequest`, which does not itself submit an approval. |
| `AvoidSoqlInLoops.yaml` | `avoid-soql-in-loops` | 8 | Bracket SOQL assignment patterns inside braced loops. The YAML pattern does not separately model dynamic `Database.query` or loop evaluation positions. |
| `AvoidSoslInLoops.yaml` | `avoid-sosl-in-loops` | 8 | Written assignment patterns for `Search.query` or bracketed SOSL inside braced loops. |

All four definitions use Semgrep's generic language mode. Their raw fixtures contain no explicit clean annotations. The receipt records the exact annotated source lines and the independently authored clean controls. No semantic Apex finding appeared with all native rules or for any of the four upstream ID selectors. The only findings on Apex paths had exact ID `duplicate-code-block`. The independent `java-weak-hash` matched `controls/DispatchCalibration.java:5` in each case, confirming that the static route did run supported language checks.

## Native parser constraint

AutoReview at the archive checkpoint has no Apex grammar or source dispatch. The source language enum and extension matcher lack Apex, `.cls`, and `.trigger`. The multi-language symbol index also has no Apex dispatch. The installed ast-grep 0.51.3 exits 2 and explicitly rejects `--lang apex`. Dispatch skips unsupported extensions without reporting an individual coverage issue. Salesforce CLI, PMD, and Semgrep executables are absent from the replay PATH. The archived evidence establishes an external analyzer dependency for all four rules. [AutoReview language dispatch](../../../crates/langsupport/src/lib.rs) [AutoReview symbol dispatch](../../../crates/symindex/src/extract/mod.rs)

## Standalone PMD replay

The official PMD 7.29.0 binary ZIP has SHA-256 `d27177c185b837fa57f097e482d1253468aa035379c5eb2671fa0a279109b179`. GitHub lists the 128 MB binary and a detached PGP signature. This run verified the ZIP digest and compared the extracted launcher and bundled JARs byte for byte with the archive. PMD publishes a BSD-style license with redistribution conditions and includes dependency licenses. It uses the ANTLR Apex parser and Summit AST. The CLI requires Java 8 or later. The tested runtime was Debian OpenJDK 21.0.13 with PMD build `47b3135b2cdd4afa0b4447da91786497b58bc10b`. [Release assets](https://github.com/pmd/pmd/releases/expanded_assets/pmd_releases/7.29.0) [License](https://github.com/pmd/pmd/blob/pmd_releases%2F7.29.0/LICENSE) [Apex language support](https://docs.pmd-code.org/pmd-doc-7.29.0/pmd_languages_apex.html) [CLI requirements](https://docs.pmd-code.org/pmd-doc-7.29.0/pmd_userdocs_installation.html)

The isolated static run used only `category/apex/performance.xml/OperationWithLimitsInLoop`, one analyzer worker, a two-processor JVM cap, and no cache. Apex multi-file mode was disabled. PMD confirmed processing all nine supplied Apex files at Apex 67, including the trigger, and exited 4 with 91 findings. It reported zero parse or processing errors, configuration errors, suppressed findings, or skipped inputs. The supervised replay took 5.818 seconds, including ZIP and JAR verification. It sampled a peak of 155 tasks, adopted zero child processes, and measured 41 preexisting zombies both before and after. The run required no Salesforce connection and executed no Apex. [Rule source](https://github.com/pmd/pmd/blob/pmd_releases%2F7.29.0/pmd-apex/src/main/java/net/sourceforge/pmd/lang/apex/rule/performance/OperationWithLimitsInLoopRule.java) [CLI exit statuses](https://docs.pmd-code.org/pmd-doc-7.29.0/pmd_userdocs_cli_reference.html#exit-status)

| Raw pin | Exact-line hits | Observed difference |
| --- | ---: | --- |
| Native DML | 32/32 | No extra lines in this raw fixture. |
| Metered operations | 16/20 | Approval request constructors at lines 37, 48, 59, and 70 stayed quiet. PMD reported the actual approval calls at lines 39–41, 50–52, 61–63, and 72–74. |
| SOQL | 8/8 | No extra lines in this raw fixture. |
| SOSL | 4/8 | PMD reported all four bracket queries at lines 9, 20, 31, and 42. Dynamic `Search.query` at lines 5, 16, 27, and 38 stayed quiet. |

PMD reported 15 of the 16 intended contextual positives. `SearchesInLoops.cls:13` was the sole miss, a bound dynamic SOSL call. Eight of 12 clean controls stayed quiet. The four reported clean controls were fixed at-most-once DML at `DmlContexts.cls:31`, DML followed by an immediate return at `DmlContexts.cls:35`, a local object shadowing `Messaging` at `MeteredOperations.cls:55`, and the once-only for-loop initializer at `QueriesInLoops.cls:44`. PMD found the trigger DML at `AccountAuditProbe.trigger:4`. The single PMD rule ID combines DML, SOQL, SOSL, and other metered operations. Its results are external evidence for the four mappings, with the exact differences above.

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 58 -- \
  python3 docs/semgrep-audit/apex-governor-loops/replay_pmd.py \
  /workspace/audit-runtime/pmd-apex-7.29.0/pmd-dist-7.29.0-bin.zip \
  /workspace/semgrep-rules --receipt "$PMD_RECEIPT"
```

## Context required for a mapping

The shared question is whether the operation can consume the same transaction budget repeatedly. A written loop is insufficient. The outermost SOQL-for iterable and a normal for-loop initializer evaluate once, while a query in a repeatedly evaluated condition or an iterator inside an outer loop can run more than once. An at-most-once inner loop can still run repeatedly when its parent repeats. The controls also distinguish collecting data during iteration from a bulk DML call after it. A recognized multi-argument Database overload can still consume the DML budget per invocation. Small finite repetition alone establishes neither a violation nor adequate remaining transaction budget. [Salesforce governor limits](https://developer.salesforce.com/docs/platform/apex-dev/references/apex-dev/apex-gov-limits.html) [Salesforce bulk Apex patterns](https://developer.salesforce.com/docs/platform/apex-dev/references/apex-dev/apex-limits-tips.html) [Salesforce SOQL-for loop behavior](https://developer.salesforce.com/docs/platform/apex-dev/references/apex-dev/langcon-apex-loops-for-soql.html)

Resolve the actual Salesforce call before associating a counter. The controls separate executing a static or dynamic query from merely storing the query text, and resolve a local object named `Search` or `Messaging` separately from the platform class. They distinguish approval request construction from execution through `Approval.process`. Repeated queue or scheduling submissions happen in the caller's transaction even though the work can run asynchronously later. The trigger control includes repeated DML in the same trigger invocation. Exact locations for the 16 proposed positives and 12 clean controls are under `controls` in the receipt. They record expected behavior for a future Apex-capable analyzer. Runtime governor-limit failures depend on the actual transaction. [Salesforce approval API](https://developer.salesforce.com/docs/platform/apex-ref/references/apex-ref/apex-methods-system-approval.html) [Apex trigger bulk design](https://developer.salesforce.com/docs/platform/apex-dev/references/apex-dev/apex-triggers-bestpract.html)

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 58 -- \
  python3 docs/semgrep-audit/apex-governor-loops/replay_apex.py \
  /workspace/audit-runtime/verified-clis/schedule-batch-django-mail-0de360f4 \
  /workspace/semgrep-rules "$CHECKPOINT_WORKTREE" \
  --checkpoint "$CHECKPOINT_SHA" --receipt "$RECEIPT"
```
