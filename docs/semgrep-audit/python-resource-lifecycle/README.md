# Python stock resource lifecycle

The archived AutoReview CLI is `apex-jsp-734771a8` from `734771a886cc141dc84ccac5d4f0ee25d8a58fad`. The replay reads the Semgrep patterns and exact source bytes at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. It enables only the two native IDs, verifies the staged Git base and head, and compares primary and related lines with the committed receipt. No socket, worker process, or fixture ran.

| Definition | Pinned markers | Published observation |
| --- | --- | --- |
| `python/lang/correctness/concurrent.yaml` · `uncaught-executor-exceptions` | Positive :7, clean :11 and :16 | Zero findings in the original fixture or the line-preserving Python 3 example. The only adaptation is adding parentheses to the final Python 2 print statement. |
| `python/correctness/socket-shutdown-close.yaml` · `socket-shutdown-close` | Positive :8, :30, :53. Eight clean markers. | Zero findings in either the original or the version with `import socket` prepended. The original fixture omits the import and presents a module-level sequence with a later cleanup, while the native rule checks function-local tail ownership. |

## Executor iterator ownership

`python-executor-map-result-discarded` reports bare uses at `controls/executors.py:7,13,24`, with the stock import and either the assignment or context declaration in related locations. The first is an assigned thread pool, the second is a stock thread-pool context, and the third is a process-pool context. It misses `controls/executors.py:17`, where the first of two sequential stock contexts names its receiver `pool`. The later context consumes all results at :19. Parameter shadowing and rebinding inside the context stay quiet. The stable one-context positive and repeated-name variant isolate a per-site receiver provenance gap. [Python Executor.map](https://docs.python.org/3/library/concurrent.futures.html#concurrent.futures.Executor.map)

Reuse `Bindings::active_context_binding` to resolve the relevant ancestor context per call while preserving assignment origins and import-shadowing checks. Require a stock, synchronous context and a bare discarded iterator. A returned iterator transfers responsibility. A `next` call retrieves one item, so the remaining results require separate consumption analysis. An assigned but unread iterator needs its own bounded use proof. The upstream exclusion patterns do not establish full consumption or ownership transfer for every control.

## Socket close ownership

`python-socket-close-skipped-after-shutdown-error` reports `controls/sockets.py:9`, related to the skipped close at :10. A stock socket context, a guaranteed `finally` close, and a close after the handler are quiet. A bare socket parameter also stays quiet. Explicit cleanup is the contract: Python also closes the underlying resource at garbage collection, which may occur later. [Python socket.close](https://docs.python.org/3/library/socket.html#socket.socket.close)

A bounded extension can reuse the origin proof for the result of stock `socket.create_connection` at :24. An independent lexical control at :18 uses stock `contextlib.suppress(OSError)` to skip the explicit close, while the custom context at :71 cannot establish its effect. A terminal `return None` after the same swallowed exception at :33 shows another boundary in the current tail-block check. Each candidate needs proof that no later handler or lexical socket manager closes the same resource. [Python socket.create_connection](https://docs.python.org/3/library/socket.html#socket.create_connection) · [Python contextlib.suppress](https://docs.python.org/3/library/contextlib.html#contextlib.suppress)

The archive also reports `project_shadow/job.py:6` with close at :7. That sibling `socket.py` is the imported module when the fixture is directly launched as a script with standard import settings. The shared project shadow check searches sibling modules for allowlisted names and currently omits `socket`. Guard this ownership boundary before expanding matches. External import hooks, unusual search-path configuration, wrapper ownership, and cross-function cleanup remain unresolved.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/python-resource-lifecycle/replay.py \
  /workspace/audit-runtime/verified-clis/apex-jsp-734771a8 /workspace/semgrep-rules \
  --expected docs/semgrep-audit/python-resource-lifecycle/baseline.json
```

## Candidate replay

Run the same command with the test-built CLI and add `--candidate`. It expects two additional executor findings at `controls/executors.py:17` and `adapted/concurrent_python3.py:7`. The latter links to its stock import at :2 and its context at :5. The original Python 2 fixture remains quiet because the current analyzer does not establish a complete Python 3 syntax tree. The candidate socket findings are `controls/sockets.py:18` and `:24`. Add `--socket-shadow-fixed` when the shared module guard is present. That variant also expects the finding at `project_shadow/job.py:6` to disappear.

Add `--executor-assignment` alongside the candidate switches to verify an
executor iterator assigned to an unread local. The replay checks references
after the executor context and preserves quiet results for returned
iterators, object attributes, and functions that inspect their locals.
Partial consumption and opaque executor ownership remain unresolved.
