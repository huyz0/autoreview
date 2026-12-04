# C memory lifetime and evaluated operands

Two static runs used the archived AutoReview CLI from `734771a886cc141dc84ccac5d4f0ee25d8a58fad`, SHA-256 `20d66ef59d95c131200976986149938207db5389d39d69b4114673f6fde78552`, and the upstream Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The unfiltered and exact `AUTOREVIEW_FIXTURE_RULE_IDS` runs had identical results for the two lifetime IDs. The replay took 1.284 seconds with zero coverage issues, zero adopted children, and 41 existing zombies before and after. All C source was analyzed statically.

| Definition in `c/lang/security` | Exact native ID | Raw positive anchors hit | Raw positive anchors missed |
| --- | --- | --- | --- |
| `double-free.yaml` | `c-local-pointer-double-free` | 7 | None |
| `use-after-free.yaml` | `c-local-pointer-use-after-free` | 16, 36, 61, 164 | 106, 134, 185 |
| `function-use-after-free.yaml` | `c-local-pointer-use-after-free` | None | 19, 21, 23, 25, 35, 37, 39 |

Every annotated raw clean site stayed quiet for both lifetime IDs. The replay records the exact primary and related release locations. The native implementation requires a direct local allocation proof and three contiguous top-level statements. It recognizes a second same-binding release and selected evaluated expressions such as a direct field access or a single scalar argument to a visible function. [Native C lifetime analyzer](../../../crates/core/src/analyzers/framework_checks/c_checks/lifetime.rs)

The authored controls show each positive condition independently. `controls/lifetime.c:15` reports the second release and relates line 13. The direct member read at line 22 relates the release at line 20. The dereference passed as one typed, evaluated scalar argument at line 29 relates line 27.

Four further authored positives stayed quiet. A pure intervening declaration between releases at line 37 and a null-return guard between allocation and release at line 48 both break the current three-statement window. The typed dereference in the second argument at line 55 breaks the single-argument restriction. The path at line 67 requires a reachability proof for a conditional release. A bounded next step could extend the shared lifetime proof across demonstrably inert sibling statements and check each evaluated argument when no sibling changes the lifetime. Proving conditional releases requires separate branch analysis so the terminating-release clean control stays quiet.

The raw use-after-free misses include evaluation of a member from a released containing object as an argument to `free` at line 106 and release of an object reached through a nested member at line 134. Line 185 redeclares the local destination in the same scope. In the raw function-use pin, some sites pass only the pointer value, and other sites use wider or malformed expressions and fall beyond the adjacency proof. The authored typed call deliberately avoids those confounders. A bare stale pointer passed to an opaque callee remains unresolved for the native dereference predicate.

The bounded candidate keeps the same allocation, release, and evaluated-operand proofs. It skips up to four adjacent automatic `int` declarations with simple identifiers and either no initializer or a portable integer literal. It treats additional qualifiers such as `volatile`, attributes, macro homonyms, assignments, calls, branch nodes, and pointer aliases as boundaries. The candidate replay expects one new hit at `controls/lifetime.c:37` related to the first release at line 34. Guards, conditional releases, and multiargument evaluation still need separate proof.

Fresh allocation, null reset, and a branch that returns immediately after releasing the object are clean controls. Scalar `sizeof` and the controlling expression of `_Generic` are unevaluated here. A same-spelling release macro stays outside the standard `free` model. These controls establish compile-time and binding distinctions. Runtime allocator behavior and actual callers of opaque functions were not exercised. [C working draft](https://www.open-std.org/jtc1/sc22/wg14/www/docs/n3096.pdf) [SEI CERT MEM30-C](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/memory-management-mem/mem30-c/)

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/c-memory-lifetime/replay.py \
  /workspace/audit-runtime/verified-clis/apex-jsp-734771a8 \
  /workspace/semgrep-rules --receipt "$RECEIPT"
```

Pass the candidate binary and append `--candidate-sha "$CLI_SHA256"` to check the expected new finding and preserved raw and clean results.

Use `--candidate-multiple-arguments` for the evaluated-argument extension.
It expects `controls/lifetime.c:55` with release evidence at line 53 when the
other operand is a literal. The opaque sibling call and unevaluated `sizeof`
controls stay quiet. The proof stops when another argument might have side
effects, so argument ordering remains irrelevant to the reported case.

Use `--candidate-allocation-guard` for the early-return extension. It covers
a same-pointer null condition followed by a return, with no alternative
branch. That check keeps the allocation proof on the continued path.
Conditional reassignment and conditional release still need their own
lifetime analysis.
