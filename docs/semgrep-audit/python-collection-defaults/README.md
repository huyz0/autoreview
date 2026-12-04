# Python collection defaults

This fixture checkout starts at `be46f7225e7b57e8c7392dc5e8d6a630db2afb35`. The archived CLI `s3-flask-spring-focused-f3aaca50` comes from `f3aaca50971b76ea01b8c642a1abfe4b6e5781c8`. The replay stages the exact definition and source at Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, checks the native catalog, and verifies the staged Git commits and exact native locations. The fixture sources are parsed and statically reviewed.

| Definition in `python/lang/best-practice/manual-collections-create.yaml` | Pinned markers |
| --- | --- |
| `manual-defaultdict-dict-create` | :4 and :25 |
| `manual-defaultdict-set-create` | :11 and :30 |
| `manual-defaultdict-list-create` | :18 and :35 |

The archive has no dedicated `defaultdict` or `setdefault` native ID. Exact replay enables the two adjacent catalog rules to calibrate collection inspection. `python-duplicate-literal-dict-key` reports `controls/adjacent_rules.py:2` with a related location on that line. `python-overwritten-local-dict-key` reports :6 with the overwriting write at :7. Neither exact ID reports elsewhere. No checks are skipped.

## Narrow API contract

In the manual membership branch, the empty bucket is constructed only on a miss. With `setdefault(key, [])`, Python evaluates the empty list before the call and discards it when the key is already present. The same applies to empty dictionaries and to a call to stock `set()`. The shared pinned fixture initializes the source to an empty dictionary. In an ordinary stock dictionary's `.items()` traversal each distinct key appears once, so replacing either pinned form does not prove avoided allocation. [Python call evaluation](https://docs.python.org/3/reference/expressions.html#calls) · [Python dict.setdefault](https://docs.python.org/3/library/stdtypes.html#dict.setdefault)

A narrow candidate for `python-redundant-setdefault-default-allocation` can report `controls/grouping.py:5,12,19`. Each stock accumulator starts empty and stays private while a stable literal sequence supplies repeated plain string keys. A single stock list append, set add, or dict update preserves the bucket for the next occurrence. The rule can recommend lazy initialization without changing the returned plain dict. Where an author chooses `defaultdict`, preserve the boundary type by materializing a plain dict before it is returned. A `defaultdict` otherwise inserts a value on missing-key indexing, which differs from the source's `KeyError` behavior. [Python collections.defaultdict](https://docs.python.org/3/library/collections.html#collections.defaultdict)

Keep lazy initializers, distinct or empty inputs, unknown key sequences, shadowed and effectful factories, application-defined mappings, callbacks that may reset or retain the map, explicit removal, and other uses of the map outside this initial proof quiet. The authored boundary case observes the exact mapping type and missing-key behavior. These constraints retain a small allocation improvement while documenting the broader style difference in the pin.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/python-collection-defaults/replay.py \
  /workspace/audit-runtime/verified-clis/s3-flask-spring-focused-f3aaca50 /workspace/semgrep-rules \
  --expected docs/semgrep-audit/python-collection-defaults/baseline.json
```
