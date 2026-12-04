# Scala index boundaries and compiler diagnostics

The fixture replay uses the archived AutoReview executable for 0de360f4d1dfd4944232a13b7468ef44e3efd4df and the immutable Semgrep sources at a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2. The empty mapped ID lists in the receipt reflect the absence of a native rule for either pin. AutoReview has a bounded HOCON checker for Scala Play configuration at this checkpoint. Its language-support dispatch has no Scala or sbt grammar.

| Upstream definition | Exact pinned source anchors | Archived result |
| --- | --- | --- |
| scala/lang/correctness/positive-number-index-of.yaml | positive 6 and 14, clean 23 and 31 | No mapped finding. |
| scala/lang/security/audit/scalac-debug.yaml | positive setting 20 containing the switch at 24, positive 38, clean 15 and 32 | No mapped finding. |

The authored replay selects scala-play-session-cookie-secure-disabled and scala-play-csrf-bypass-header-without-content-type-protection by exact ID. Only the HOCON calibration at typed/play/conf/application.conf:1 matches. The only incidental result is duplicate-code-block at typed/index/src/main/scala/audit/orders/Lookup.scala:64. The two archived replays are byte-for-byte identical across the two raw pins and 35 authored anchors. They completed in 4.742 seconds with zero coverage skips and zero supervisor adoptions. PID 1's zombie count stayed at 41. Scala, sbt and applications are never run.

## Stock index and membership contracts

For a stock Scala sequence, indexOf returns the zero-based matching index or -1, and contains promises true if any element matches. Comparisons >= 0 and > -1 admit a match in the first slot. A comparison > 0 can intentionally require that the first occurrence follow a header. An explicit positive start index already narrows the search. A custom indexOf method can also expose a one-based domain-specific contract. Method names or threshold literals alone provide insufficient intent evidence. [Scala 2.13.8 SeqOps source](https://raw.githubusercontent.com/scala/scala/v2.13.8/src/library/scala/collection/Seq.scala)

| Lookup.scala line | Exact authored contract |
| ---: | --- |
| 7, 10, 13, 16 | Whole-sequence membership at zero, the equivalent > -1 check, the absent sentinel, and an intentional first-position check. |
| 19, 22, 25 | The position of the first match is the result of interest. The last case also excludes zero by starting the search at index one. |
| 28, 48 | A suggestive method name and an excluded literal first entry leave business intent unresolved. |
| 32 | A bound stock String containing three UTF-16 code units cannot return an index above two for a non-empty one-unit needle. The condition is always false. |
| 36, 39, 42 | A match at the last character remains valid. An empty needle can match at length. An astral character occupies two UTF-16 code units. |
| 45 | A stock two-element immutable List cannot return index two. The condition is always false. |
| 51 | Stock contains gives the correct full membership check. |
| 60, 69 | Explicit stock Seq.contains overrides bind the same Vector used by apply, iterator and length. The first incorrectly excludes a first-position match. The second respects the contract. |
| 76 | The project-owned method deliberately uses a different sentinel and ordinal convention. |

The raw Scala source marks the literal List case at line 6, which excludes its first item, and the String case at line 14, whose upper bound is impossible irrespective of intent. A bounded first native diagnostic can prove a stock immutable literal receiver, its length and a constant threshold that its valid indices cannot satisfy. The Seq.contains override is a stronger membership proof for an otherwise legitimate threshold and needs exact method override and backing sequence identity. Shared Scala syntax and binding support should distinguish the stock collection operations, Java String overloads and project-defined homonyms. String lengths and indices use UTF-16 code units. [JDK String indexed operations](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/String.html)

## Compiler and deployment roles

Scala 2.13.8 defines -Ydebug as an abbreviation of -Vdebug. The option enables compiler diagnostic behavior, including a compiler statistics hook. The pinned configuration establishes compiler flags. It supplies no evidence that the deployed application runs a debug mode or that emitted compiler diagnostics reach an external recipient. Debug symbols from -g are a separate compiler output setting, and run / javaOptions configures the forked application's JVM. [Scala 2.13.8 compiler settings source](https://raw.githubusercontent.com/scala/scala/v2.13.8/src/compiler/scala/tools/nsc/settings/ScalaSettings.scala) · [Scala compiler option reference](https://docs.scala-lang.org/overviews/compiler-options/index.html) · [sbt forked application settings](https://www.scala-sbt.org/1.x/docs/Forking.html)

| Authored build.sbt case | Effective interpretation under the declared sbt/Scala versions |
| --- | --- |
| compile-alias and compile-canonical at 3 | The bound compile scope adds an enabling diagnostic option. |
| test-only at 3 | Test compilation consumes the option. The production compile scope lacks an upward delegation from Test. |
| later-remove at 3–4 | Exact same-scope removal cancels the literal addition. |
| alias-remains at 3–4 | Removing the canonical spelling leaves its alias in the argument sequence. Line 3 supplies the surviving option. |
| later-replace and delegated-local at 3–4 | The direct compile setting is replaced with a plain sequence. A different consumer can still use an unscoped option. |
| environment at 4 | The option depends on a build-time environment value. The static snapshot cannot establish its effective presence. |
| runtime-role at 4–6 | Application JVM settings, symbol generation and a detached string are distinct from compiler diagnostics. |
| scala3 at 3 | The Scala 2 flag alias proof does not establish the selected Scala 3 option semantics. |
| project-role at 5 | The flag affects a separate aggregated project's compiler. Its deployment or publication role needs separate evidence. |
| comment at 3 | String spelling in a comment has no setting effect. |

A useful narrow rule could support an opt-in compiler diagnostic policy for verified compile scopes with an exact Scala version and a final literal setting sequence. Scope delegation, environment expressions, plugins, source variants and release logging require more evidence. A deployed information-exposure finding requires independent proof that production or published CI diagnostics reach the intended external boundary. [sbt scoped setting keys](https://www.scala-sbt.org/1.x/docs/Scopes.html) · [sbt scope delegation](https://www.scala-sbt.org/1.x/docs/Scope-Delegation.html) · [sbt build definitions](https://www.scala-sbt.org/1.x/docs/Basic-Def.html)

~~~bash
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 100 -- \
  python3 docs/semgrep-audit/scala-index-and-scalac/replay.py \
    /workspace/audit-runtime/verified-clis/schedule-batch-django-mail-0de360f4 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/scala-index-and-scalac/baseline.json
~~~
