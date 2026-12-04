# Django QuerySet length

The fixture checkout uses `049fcd8f350c8c3776f4029f29d98ae2d2c7942f`. The archived CLI `kube-django-c-guard-focused-3d4318cd` is from `3d4318cdbb33d37b2dfc8f23873d6dde050c5e8f`. The replay verifies the CLI digest, the exact pinned definition and source at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, both staged Git commits, and every location for `django-queryset-nonexistent-len-method`. Django, the fixture modules, and the database were never started.

The pinned `python/django/performance/upsell-count.yaml` definition `use-count-method` marks :2, :4, and :6. Its companion does not define `Entry`, so the archive has zero findings. The adaptation prepends only a stock Django model declaration, preserving all existing lines with an offset of five. The native rule detects `adapted/bound_upsell_count.py:7,11`, both with the model at :3 as related evidence. The remaining case at :9 calls `get()`, whose successful result is a model instance. The subsequent `.filter().len()` cannot prove stock queryset behavior. [Django QuerySet.get](https://docs.djangoproject.com/en/5.2/ref/models/querysets/#get)

| Control | Archived native behavior |
| --- | --- |
| `controls/querysets.py:10,13` | Reports on a stable filtered queryset and a direct stock QuerySet constructor, respectively. |
| `reports/queries.py:4` | Reports with the reexported model definition at `reports/models.py:3` as related evidence. |
| `controls/querysets.py:17,20,24,27` and `reports/queries.py:7` | Quiet after `values()`, `values_list()`, grouped annotation, plain annotation, and projection on the same reexported model. |
| `controls/querysets.py:30,33,38,43` | Quiet for an inline fresh no-step slice, stepped slice, cached slice, and slice of a queryset passed to a callback. |
| `controls/querysets.py:46,51,69` | Quiet for builtin length and stock count. |
| `controls/querysets.py:54,57,60,63,66,79,82,85` | Quiet for object/index, dictionary, list, iterator, custom manager or QuerySet, and unknown receiver cases. |

Extend the existing correctness rule first through stock projection and annotation methods. Django returns a QuerySet from `values()` and `values_list()` even when iteration yields dictionaries, tuples, or scalars. `annotate()` also returns a QuerySet, and a preceding projection can change the grouping. Keep the recommendation about result cardinality tied to that query, including grouping and distinct behavior. Leave custom QuerySets and unknown manager returns unresolved. A valid standalone `len(rows)` may deliberately load results for later use, as demonstrated by the builtin controls. The existing receiver resolver also supplies evidence for other native rules. Keep the projection extensions scoped to the correctness check until their other consumers have been verified. [Django projection and annotation](https://docs.djangoproject.com/en/5.2/ref/models/querysets/#methods-that-return-new-querysets) · [Django QuerySet.count](https://docs.djangoproject.com/en/5.2/ref/models/querysets/#count)

Treat slicing as a separate phase. A bounded no-step slice of a directly constructed, unevaluated stock QuerySet can qualify, as at :30. A stepped slice or a slice of an evaluated QuerySet returns a list. Passing a queryset to opaque code can populate its cache before a later slice, so :43 cannot establish the same result type. Preserve these distinctions and never apply a queryset `.count()` suggestion to a sliced Python list. [When Django evaluates QuerySets](https://docs.djangoproject.com/en/5.2/ref/models/querysets/#when-querysets-are-evaluated) · [Django QuerySet slicing](https://docs.djangoproject.com/en/5.2/_modules/django/db/models/query/#QuerySet.__getitem__)

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/django-queryset-length/replay.py \
  /workspace/audit-runtime/verified-clis/kube-django-c-guard-focused-3d4318cd /workspace/semgrep-rules \
  --expected docs/semgrep-audit/django-queryset-length/baseline.json
```
