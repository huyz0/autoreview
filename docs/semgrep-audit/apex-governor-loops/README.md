# Apex governor-metered operations inside loops

The four definitions are pinned at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The source and archived CLI checkpoint are both `0de360f4d1dfd4944232a13b7468ef44e3efd4df`; the archive is `schedule-batch-django-mail-0de360f4` with SHA-256 `2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60`. The exact static replay stages the four original `.cls` fixtures unchanged, four focused Apex classes and one Apex trigger, and a language-dispatch calibration. It verifies raw pin hashes, both Git target commits, exact native IDs, and source anchors. Each run used disabled Git automatic maintenance and auto GC. The six archive cases took 7.977 seconds, reported zero coverage issues, and produced no additional persistent zombies. No Apex code was executed.

| Upstream definition in `apex/lang/performance/ncino/operationsInLoops` | Exact ID | Raw positive sites | Scope of the pin |
| --- | --- | --- | --- |
| `AvoidNativeDmlInLoops.yaml` | `avoid-native-dml-in-loops` | 32 | Native insert, update, upsert, and delete statements, plus the written single-argument `Database` call patterns, inside braced loops. |
| `AvoidOperationsWithLimitsInLoops.yaml` | `avoid-operations-with-limits-in-loops` | 20 | Mail submission, queueing, scheduling and batch scheduling. Also matches construction of `Approval.ProcessSubmitRequest`, which does not itself submit an approval. |
| `AvoidSoqlInLoops.yaml` | `avoid-soql-in-loops` | 8 | Bracket SOQL assignment patterns inside braced loops. The YAML pattern does not separately model dynamic `Database.query` or loop evaluation positions. |
| `AvoidSoslInLoops.yaml` | `avoid-sosl-in-loops` | 8 | Written assignment patterns for `Search.query` or bracketed SOSL inside braced loops. |

All four definitions use Semgrep's generic language mode. Their raw fixtures contain no explicit clean annotations. The receipt records the exact annotated source lines and the independently authored clean controls. No semantic Apex finding appeared with all native rules or for any of the four upstream ID selectors. The only findings on Apex paths had exact ID `duplicate-code-block`. The independent `java-weak-hash` matched `controls/DispatchCalibration.java:5` in each case, confirming that the static route did run supported language checks.

## Precise external constraint

AutoReview at the archive checkpoint has no Apex grammar or source dispatch. The source language enum and extension matcher lack Apex, `.cls`, and `.trigger`. The multi-language symbol index also has no Apex dispatch. The installed ast-grep 0.51.3 exits 2 and explicitly rejects `--lang apex`. Dispatch skips unsupported extensions without reporting an individual coverage issue. Salesforce CLI, PMD, and Semgrep executables are absent from the replay PATH. The archived evidence establishes an external analyzer dependency for all four rules. [AutoReview language dispatch](../../../crates/langsupport/src/lib.rs) [AutoReview symbol dispatch](../../../crates/symindex/src/extract/mod.rs)

Salesforce Code Analyzer exposes an Apex-capable PMD engine. The external PMD rule `category/apex/performance.xml/OperationWithLimitsInLoop` addresses these operation families in one Apex-aware rule. Its exact behavior on these controls still needs replay with a trusted, available Apex analyzer. The current receipt contains no external checker results. [Salesforce Code Analyzer PMD engine](https://developer.salesforce.com/docs/platform/salesforce-code-analyzer/guide/engine-pmd.html) [PMD Apex performance rules](https://pmd.github.io/pmd/pmd_rules_apex_performance.html#operationwithlimitsinloop)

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
