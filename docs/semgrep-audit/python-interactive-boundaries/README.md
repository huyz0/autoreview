# Python interactive entry points

The archived CLI `apex-jsp-734771a8` comes from `734771a886cc141dc84ccac5d4f0ee25d8a58fad`. The replay stages the exact definitions and source at Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The replay verifies the archive digest, fixture Git commits, exact native IDs, and primary and related lines. No fixture was executed and no debugger was entered.

| Pinned path and ID | Raw markers | Published result |
| --- | --- | --- |
| `python/lang/correctness/exit.yaml` · `use-sys-exit` | Positive :9 and :14, clean :5, :18, :22 | No `python-interactive-exit-in-program` finding. The raw module includes a bare `from sys import exit` under `if False`. |
| `python/lang/correctness/pdb.yaml` · `pdb-remove` | Positive :6, :14, :16, clean :8, :10, :12 | No `python-debugger-entrypoint` finding in the raw file or its byte-identical renamed copy. Local assignments make the first use unbound and the later receivers strings. |
| `python/lang/best-practice/pdb.yaml` · `python-debugger-found` | Positive :2 and :5, clean :10 | Raw `pdb.py` is quiet. The same bytes under a neutral name yield the exact debugger call at :5 with the import at :2 as related evidence. The import has no finding of its own. |

## Execution and stock ownership

`controls/exits.py:6,9` proves the native accepts a bare builtin interactive exit and the explicit builtin module call. A direct `sys.exit`, aliased `sys.exit`, and parameter-controlled exit are quiet. The file with a literal-false module import has two unreported places that still resolve to the site-installed builtin in ordinary execution, `controls/unreachable_module_import.py:7,10`. The same literal-false import within a function at `controls/exits.py:26` still makes the name local under Python's compile-time symbol-table rules. Its use at :27 raises `UnboundLocalError` and properly stays quiet. A runtime-conditional module import remains ambiguous. [Python site constants](https://docs.python.org/3/library/constants.html#constants-added-by-the-site-module) · [Python name binding](https://docs.python.org/3/reference/executionmodel.html#binding-of-names)

`controls/debugging.py:6,9,12` shows coverage for the module method, imported function, and inline stock instance. The same bound instance assigned to a local or a stable local alias at :16 and :21 is quiet. A custom parameter and a replaced instance method are quiet. The unbound class call at :24 reports even though it supplies no required instance. The explicit stock instance at :27 is valid and reports. A narrower instance proof can reuse the existing local call origin, validate the specific method form, and preserve member-write and import shadowing guards. The sibling `pdb.py` case, construction only, and import only stay quiet. An import by itself does not demonstrate handoff to an interactive debugger. [Python debugger API](https://docs.python.org/3/library/pdb.html)

The baseline also reports literal-false statements at `controls/guarded_probe.py:8,9` and `controls/debugging.py:45`. The runtime configuration gate at `controls/guarded_probe.py:5` reports because the source cannot establish its effective setting. Start with a shared definite-unreachable suite proof for literal conditions, retaining function-local symbol binding and conservatively handling module imports with unknown conditions. This can recover the reachable raw exit calls and keep two native diagnostics quiet in literal-false branches. Runtime configuration, custom debugger hooks, and arbitrary receiver factories require additional evidence.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/python-interactive-boundaries/replay.py \
  /workspace/audit-runtime/verified-clis/apex-jsp-734771a8 /workspace/semgrep-rules \
  --expected docs/semgrep-audit/python-interactive-boundaries/baseline.json
```

## Pdb instance candidate

Pass `--candidate-pdb-instance` and the test-built CLI to verify the bounded instance changes with the archived reachability expectations. The runner expects instance calls at `controls/debugging.py:16,21`, removes the missing-instance class call at :24, and preserves the explicit instance at :27 with an additional constructor import location. The candidate-only control covers an alias to the class method, an alias to the class, and an explicit `self` keyword. It expects unknown classes, unknown explicit receivers, omitted instances, and instances escaping to arbitrary code to stay quiet.

Pass `--candidate-reachability` to check literal branch reachability with the same CLI. The two raw `use-sys-exit` positives and two authored module-global cases are expected after ignoring imports in provably unreachable module suites. Function-local import bindings remain in scope under Python's compile-time name rules. The replay also checks literal `if` and `elif` fallthrough, a `while False` body, and debugger calls behind an unknown setting. Both candidate flags can be used together. Use `--candidate-commit` to record the exact executable's source checkpoint.
