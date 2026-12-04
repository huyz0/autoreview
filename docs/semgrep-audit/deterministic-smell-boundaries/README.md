# Deterministic smell mapping boundaries

This audit compares the new rule family from protected main `d978e22782d32313a2e9c6dd1c481ff89444f123` with three neighboring definitions at Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The selected pins already have native mappings. None of them gains a mapping to a new rule in this family. The replay verifies the rule-family source hash directly from Git alongside each definition, each fixture and the archived detector binary. [PR #260 rule family](https://github.com/huyz0/autoreview/blob/d978e22782d32313a2e9c6dd1c481ff89444f123/crates/core/rule-families/design-and-reliability.yml)

| Neighboring pinned definition | Exact archived native anchors | Boundary of the new rule |
| --- | --- | --- |
| `java/lang/correctness/eqeq.yaml#eqeq` | `java-self-comparison` at 8 and 13 | The pin checks self-equality and self-inequality, including the floating example at 19. The new `java-repeated-logical-operand` matches repeated identifiers across short-circuit AND and OR. These expressions retain the operand's boolean value, while self-comparison determines equality. |
| `python/lang/correctness/test-is-missing-assert.yaml#test-is-missing-assert` | `python-test-discarded-equality` at 7 and 10 | The pin checks a discarded comparison and expressly excludes assert statements. The new `python-constant-success-assertion` requires an actual `assert True` statement. |
| `python/correctness/suppressed-exception-handling-finally-break.yaml#suppressed-exception-handling-finally-break` | `python-control-flow-exits-finally` at 10 and 24 | The pin covers Python break, continue and return. PR #260 adds a return check for JavaScript, TypeScript and PHP, plus Ruby ensure. The existing Python detector already handles valid Python returns crossing the finally scope. The raw pin's return examples use return outside a function. |

The regex-in-loop family checks construction of the same literal pattern on each iteration in Rust or C#. The inspected C# RegEx pins check infinite or missing match timeouts and potentially costly matching. Hoisting construction does not establish the match timeout. The pin search found no equivalent loop-construction rule to map here. [C# pinned regular-expression rules](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/csharp/lang/security/regular-expression-dos)

## Authored source controls

The archived CLI reports three controls. `BooleanChoices.java:11` compares one stable value with itself, `test_assertion_boundaries.py:4` discards an equality, and `cleanup_boundaries.py:5` exits an enclosing Python finally. The repeated Java calls, meaningful Python assertion and nested cleanup returns remain quiet. [Java equality and conditional operators](https://docs.oracle.com/javase/specs/jls/se25/html/jls-15.html#jls-15.21) · [Python assert statement](https://docs.python.org/3/reference/simple_stmts.html#the-assert-statement) · [Python finally semantics](https://docs.python.org/3/reference/compound_stmts.html#the-try-statement)

The future integrated CLI is expected to add exactly five authored anchors under four IDs. The rule patterns matched these same anchors in a direct static replay with ast-grep 0.51.3. That parser check leaves AutoReview integration verification pending.

| New native ID | Expected authored anchor |
| --- | --- |
| `java-repeated-logical-operand` | `BooleanChoices.java:3` and `:7` |
| `python-constant-success-assertion` | `test_assertion_boundaries.py:8` |
| `javascript-return-in-finally` | `cleanup_boundaries.js:5` |
| `ruby-return-in-ensure` | `cleanup_boundaries.rb:4` |

## Replay

The archived CLI at `50f9793d0d629b342869e298e402bf75359d7376` produces six exact raw hits and three exact authored controls, with zero coverage skips. The runner records unrelated findings, including Python's return-outside-function diagnostics on the raw cleanup pin. It reads the pinned source and PR rule-family objects from Git. No fixture body is executed.

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 45 -- \
  python3 docs/semgrep-audit/deterministic-smell-boundaries/replay.py \
    /workspace/audit-runtime/verified-clis/root-semgrep-ignore-focused-50f9793d \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/deterministic-smell-boundaries/baseline.json
~~~

To check integration, pass the integrated test-built CLI and its full commit SHA using `--integrated-commit`. The runner asserts the unchanged raw findings and the complete authored set, then emits a separate receipt.
