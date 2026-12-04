# Python hashing and stable key equality audit

Fixture-only worktree `/workspace/autoreview-python-correctness-extra-fixtures` is detached at `8907ac6244a424b12628b6ee2db5d8cb556243d1`. The archived CLI is `862a464606e63e1b7afa9a7653d0f2882ae0f430`. Its hashability, duplicate detection, and lexical binding modules are unchanged at the audit commit, and its current Python dispatch changes register unrelated rules. The archive SHA-256 and all Semgrep fixture hashes are recorded in `receipt.json`. The replay parsed source and passed it to static review. No fixture code ran.

| Definition at Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` | Pinned positives | Pinned clean | Exact native observations |
| --- | --- | --- | --- |
| `python/lang/best-practice/missing-hash-with-eq.yaml` | 3 | 9 | `python-hashes-unhashable-equality-class` reports neither pinned declaration. The valid direct use at `controls/hashability.py:36` reports with equality at :4. |
| `python/lang/maintainability/useless-literal.yaml` | 2, 6, 12, 15, 18, 21 | 24 | `python-duplicate-literal-dict-key` reports :12, :18 and :21. At :18 it relates the earlier key at :15. |
| `python/lang/maintainability/useless-literal-set.yaml` | 2 | 5 | `python-duplicate-literal-set-element` reports neither malformed builtin call. The valid one-iterable stock constructor variant reports at `controls/keys.py:18`. |

A class can intentionally disable hashing. Defining equality without supplying a hash implicitly disables hashing, and explicitly setting `__hash__ = None` expresses the same capability. The actionable error is a proven instance placed where Python requires a hash. Stock dictionaries and sets need hashable keys or elements. Matching a dictionary value or a list member does not require hashing. Both raw set calls and the raw dict constructor examples pass multiple positional arguments to a stock constructor that accepts at most one iterable or mapping. Native reports the later actual duplicate dict key, which explains the line :15 difference. [Python data model](https://docs.python.org/3/reference/datamodel.html#object.__hash__) · [Mapping and set types](https://docs.python.org/3/library/stdtypes.html#mapping-types-dict)

## Authored observations

- `controls/hashability.py:37–39` exposes unreported ordinary set elements, dict keys and an immutable tuple key with an unhashable member. Lines :44–49 exercise proven direct stock constructors and locally initialized containers. The current rule exclusively reported the direct stock `hash` at :36. Dict values, list membership, a proper hash method, inherited explicit hash, arbitrary values, patched class aliases, custom constructor results, and shadowed builtins stayed quiet.
- `controls/keys.py` verified native value equality for bool/int/float :6, :7 and :15, nested tuple and signed zero :11, and legal stock constructor inputs :17 and :18. Text, integer, bytes, and different full tuple values stay distinct. Duplicate bytes :14, stock `frozenset` :19 and equal stable alias keys :22 currently produce no exact finding. These are separate narrow opportunities if needed, without broadening the runtime-invalid pinned syntax.
- Changing `target = Hashable()` to `target = Token()` at `controls/changed_origin.py:13` introduced a whole-file finding at :14. The report only relates the equality definition at :9. With `--changed-lines` the finding disappeared because both reported locations were unchanged.

## Suggested shared capability

Start by extracting the existing proof in `language_correctness::hash_call` as a bounded stock equality-class instance fact. Carry its `Bindings::call_origin` declarations and the definitive class member locations. Guard class or member writes through aliases, subclass/metaclass assumptions, and custom `__new__`. Use its proof for direct stock `hash`, dictionary display keys and set display elements. Reuse the validated one-iterable input recognition in `duplicates::collection_constructor` to cover direct stock dict or set constructors when the argument and each relevant item are known. Distinguish what is traversed by role, including dict pair keys and tuple children in an actual hash context. Keep mutation methods, comprehensions, dynamic unpacks, unknown factories and external classes outside that initial scope. Preserve the sink and the constructor or alias declaration as related evidence so changed-line reports identify the operation that newly receives the unhashable instance.

A separate improvement can extend the typed literal key helper for exact bytes and bounded immutable aliases. It should preserve Python numeric equality, distinguish bytes from text, and follow only stable source facts. Existing duplicate rules already collapse equal literal numeric types and reject the malformed raw constructor shapes.

## Replay

```bash
source /workspace/audit-runtime/conformance-env.sh
d=/workspace/audit-runtime/python-hashability-fixtures
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 "$d/replay.py" /workspace/audit-runtime/verified-clis/azure-python-mvc-862a4646 \
  /workspace/semgrep-rules --compare-baseline "$d/baseline.json"
```

Two passes matched exact rule IDs, locations, related locations, and coverage. All three comparisons had zero skipped checks. The supervised pair took 9.012 seconds, held at 40 zombies, adopted zero children, and peaked at 167 sampled tasks. The audit worktree was clean.
