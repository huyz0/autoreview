# Python POSIX subprocess arguments

The fixture checkout starts at `8df5834b91991efa198ef2e75686dbff2e63fc1e`. The archived CLI `root-semgrep-ignore-focused-50f9793d` comes from `50f9793d0d629b342869e298e402bf75359d7376`. The replay verifies the binary digest, stages the exact pinned definition and source at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, checks the framework catalog, and verifies the exact staged Git commits and native locations. It never executes the fixture source.

The pinned `python/lang/security/audit/subprocess-list-passed-as-string.yaml` definition `subprocess-list-passed-as-string` marks :6 positive and :9 clean. Both calls select `shell=True`. The archive has no native rule for preserving subprocess argument boundaries. The exact replay calibrates the adjacent `python-subprocess-call-status-discarded` ID, which reports only `controls/status.py:5` with related import :1. Both pinned lines and every authored argument control stay quiet. The final replay skips no checks. Exploratory context-manager and keyword-unpacking variants triggered unsupported Python dataflow analysis and were removed from this focused replay.

## Proposed correctness warning

On POSIX with `shell=False`, a single string passed as `args` names one executable. A stock subprocess call receiving an exact space join of `sys.executable` and an additional option asks the OS to run a different filename. It does not pass that option to the known interpreter. The authored positives are `controls/process_args.py:8,14,18`, covering the module alias, a private local argv and command used by the imported `check_output`, and an imported `Popen` constructor. Explicitly passing the original vector preserves each argument. [Python subprocess argument semantics](https://docs.python.org/3/library/subprocess.html#frequently-used-arguments) · [Python sys.executable](https://docs.python.org/3/library/sys.html#sys.executable)

A bounded `python-subprocess-posix-argv-collapsed-to-string` candidate can reuse exact stdlib import resolution and named/positional argument handling. Require the same live branch to prove POSIX and a nonempty `sys.executable`, an exact stock string join of a private list or tuple starting with that executable and containing at least one additional literal argument, and an absent or false shell option. Reject an executable override or ambiguous forwarded options. Report the subprocess site and retain the join, argv declaration, and platform proof as related locations when they are on separate lines. The shell-enabled upstream positive is outside this narrower documented API contract.

| Control | Boundary |
| --- | --- |
| `controls/process_args.py:23,28,32,36` | A sequence retains argument boundaries. A lone executable is a valid string argument on POSIX, including after a one-element join. |
| `controls/process_args.py:40,44,48` | Windows, a platform-neutral branch, and a disjunction that can reach Windows do not prove POSIX semantics. |
| `controls/process_args.py:52,56,60,64,70,74` | Dynamic shell configuration, an executable override, intentional shell use, unknown or escaped argv, and a shadowed subprocess receiver require different evidence. |
| `shadow/tool.py:7` | A sibling `subprocess.py` can own the call in a direct script environment. |

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/python-subprocess-argv/replay.py \
  /workspace/audit-runtime/verified-clis/root-semgrep-ignore-focused-50f9793d /workspace/semgrep-rules \
  --expected docs/semgrep-audit/python-subprocess-argv/baseline.json
```
