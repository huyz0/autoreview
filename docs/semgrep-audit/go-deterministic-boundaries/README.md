# Go deterministic branch and path boundaries

This replay uses Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` and archived AutoReview `aa5562c4d3af099f89951b751400adec3de25458`. It verifies each source and definition hash, the CLI digest and the exact Git snapshot. The archived CLI reproduced five raw findings and nine findings on 27 authored controls across the five selected native IDs. All application fixtures were analyzed as source.

| Pinned rule | Exact archived native lines | Remaining difference |
| --- | --- | --- |
| `eqeq-is-bad` | `go-no-self-comparison` at 8 and 10 | The raw clean at 10 is `assert(y == y)`. The YAML separately excludes `1 == 1`. The native rule reports repeated syntax for `==` and has no `!=` branch. |
| `hardcoded-eq-true-or-false` | `go-literal-boolean-condition` at 13 | The native rule preserves the distinction between a predeclared boolean and a locally bound identifier with the same spelling. |
| `useless-if-conditional` | `go-redundant-else-if-condition` at 16 | The pinned marker names the whole if at 14. Native locates the repeated condition and excludes both initializer forms. |
| `useless-if-body` | `go-identical-if-branches` at 24 | The pinned marker names the whole if at 21. Native locates the matching alternative statement and emits guidance to preserve condition evaluation. |
| `use-filepath-join` | No raw `go-filesystem-path-join-windows-semantics` hit | The pin marks 17 and 32. Its abbreviated fixture imports unresolved `filepath` and omits filesystem consumer evidence. Native requires a stock filesystem consumer and proof of Windows volume semantics. |

The authored baseline records an unrelated skipped typed Go error rule because no error type source was configured. The raw replay also records a `golangci-lint` package failure caused by the pinned `filepath` import. Neither coverage entry reduced the five selected raw findings or the nine selected authored findings. The receipt preserves the unrelated lint output and skips.

## Branch and equality contracts

The existing repeated branch reports at `conditions.go:6`. The candidate at 15 has an outer initializer and no initializer on the else-if. In Go the outer declaration's implicit block encloses both alternatives. After the first test has returned false, the second test reads the same binding with no intervening write or call. The lookalike at 24 introduces a new binding and reevaluates the initializer. The two calls at 33 can also return different results. This narrow extension adds only the repeated condition at 15. [Go implicit blocks and scope](https://go.dev/ref/spec#Blocks) · [Go if statements](https://go.dev/ref/spec#If_statements)

At 43 the native rule reports identical single statements despite the possible effect of evaluating their condition. Identical sequences at 52 stay quiet under the current one-statement matcher. The different call orders at 62 are a separate control. A future structural sequence check can preserve order and the condition or initializer effects. The literal condition at 68 reports. The parameter named `false` at 74 binds a runtime boolean and stays quiet.

The equality fixture reports at 6, 22, 26, 30 and 34. A repeated integer comparison at 6 has fixed semantics. Calls at 22 and receives at 26 evaluate independently. An interface comparison at 30 depends on the dynamic type and may panic when that type is incomparable. The authored literal sentinel at 34 demonstrates the separate upstream YAML exclusion. Stable integer self-inequality at 10 offers a prospective type-based check. Floating-point self-inequality at 14 can test for NaN, and the explicit `math.IsNaN` at 18 remains quiet. AST equality alone does not establish a fixed Go comparison outcome. [Go comparison operators](https://go.dev/ref/spec#Comparison_operators) · [Go receive expressions](https://go.dev/ref/spec#Receive_operator)

## Windows path contract

`paths.go:13` reports the nested Windows case. The otherwise identical filesystem call at 22 runs after an immediately preceding guard returns on non-Windows systems. At `paths_alias.go:15`, the same proof comes from a terminating else block after an aliased stock `runtime.GOOS` check. The inverse guard at `paths.go:29`, the nonterminating branch at 36, the goto bypass at 55 and the outer conditional at 64 stay quiet. The `filepath.Join` call, the URL path operation, and the `_linux.go` file remain quiet. The stock `path.Join` cleans away repeated slashes and can remove the leading double slash of the UNC input, while Windows `filepath.Join` preserves the volume in the same shape. [Go path.Join and path.Clean](https://pkg.go.dev/path#Join) · [Go filepath.Join](https://pkg.go.dev/path/filepath#Join) · [Go build filename constraints](https://pkg.go.dev/cmd/go#hdr-Build_constraints)

## Replay

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/go-deterministic-boundaries/replay.py \
    /workspace/audit-runtime/verified-clis/main-reconciliation-focused-aa5562c4 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/go-deterministic-boundaries/baseline.json
~~~

With a candidate CLI, pass its full source SHA using `--candidate-commit` and select `--improvement outer-initializer`, `--improvement windows-early-return`, or both. The runner asserts the selected addition and all preexisting findings. No candidate build or engine changes are part of this fixture commit.
