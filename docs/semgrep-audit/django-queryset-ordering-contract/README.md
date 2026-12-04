# Django QuerySet first-row performance claim

Source and verified CLI archive correspond to `65446c7231c4bd53ec069b71d9d7c46acbc5cefa`. The archived executable SHA-256 is `6ca06edd45b3bb3bc49deaf98442674b084940e013126fb7deb1ead51db8015d`. Static replay used exact `python/django/performance/upsell_earliest_latest.yaml` and companion Python bytes from Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. Neither Django nor a database ran.

The raw `use-earliest-or-latest` positives at :2, :7 and :12 and informal clean controls at :4, :9, :14 and :18 have no equivalent native findings. The extended stock and lookalike controls remain quiet. The exact adjacent rule `django-queryset-nonexistent-len-method` fires only at `controls/comparator.py:8`, with related model definition at :3. This verifies a stock bound QuerySet through `filter().order_by()`. The `count()`, builtin `len()` and non-Django `len()` controls remain quiet.

## Versioned semantics

| Question | Django 3.0 and 5.2 source behavior |
| --- | --- |
| Does integer indexing fetch all rows? | An uncached `queryset[0]` clones the query and sets `set_limits(0, 1)` before fetching. An evaluated QuerySet can return the cached element with no query. The immediate stock `order_by(...)[0]` expressions in the pin work on a clone. |
| Does `earliest()` improve that row limit? | `_earliest` clones, sets `high=1`, replaces the order and calls `get()`. A later generic `get()` limit retains the existing smaller high mark. Both ordinary uncached forms have a one-row main query limit. Other query costs and ancillary queries depend on the actual QuerySet and backend. |
| What happens on an empty result? | Indexing an empty fetched result raises `IndexError`. The convenience APIs raise the model's `DoesNotExist`. Existing callers can depend on that distinction. |
| What ordering must be preserved? | Zero-argument `order_by()` clears ordering. Zero-argument `earliest()` instead uses `Meta.get_latest_by` or raises `ValueError` if it is unset. `latest(*fields)` reverses every sort direction and must preserve tie-breakers, not only the primary sort. |
| What about nulls? | With the same effective terms on the same database, nullable fields by themselves do not change the row between these forms. Neither API implicitly excludes null fields. Backend default NULL ordering can differ, and converting an expression such as `F(...).desc(nulls_last=True)` to a bare field argument loses its null ordering. Filtering out nulls changes the result set. |

[Django 3.0 QuerySet source](https://github.com/django/django/blob/3.0/django/db/models/query.py) · [Django 5.2 QuerySet source](https://github.com/django/django/blob/5.2/django/db/models/query.py) · [Django 5.2 SQL Query limit source](https://github.com/django/django/blob/5.2/django/db/models/sql/query.py#L2004-L2025) · [Django 5.2 earliest/latest and null ordering](https://docs.djangoproject.com/en/5.2/ref/models/querysets/#earliest)

The bound fixture pairs show a unique nonnullable ordering, explicit normalization of the two empty-result outcomes, metadata ordering, preserved or lost null policy, mixed-direction tie breaks, cached lookup, and prior slices. In `controls/ordering.py`, `order_by("-published_at", "pk")[0]` has the same effective bare-field ordering as `latest("published_at", "-pk")`. Replacing it with `latest("published_at", "pk")` changes the tie-breaker. A prior slice allows direct indexing into the sliced range, while the convenience APIs refuse a sliced QuerySet. Django 5.2 also documents that these methods are conveniences for readability.

## Audit disposition

Record a semantic constraint for the upstream performance recommendation. It has no one-row limit advantage on the tested stock implementations, and the omitted-order pin can change the chosen record even when the QuerySet is nonempty. An explicitly selected style policy could prefer the convenience API for a proven fresh QuerySet with copyable literal ordering and an independently handled empty-result contract. A generic automatic rewrite cannot assume those conditions. A future check for genuinely materializing rows before taking one would need separate evidence of full evaluation and unused rows. It would be a different behavior from this pin.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/django-queryset-ordering-contract/replay.py \
  /workspace/audit-runtime/verified-clis/aws-java-node-sdk-65446c72 \
  /workspace/semgrep-rules
```

The runner disables Git auto maintenance for repository setup and static review, and verifies the exact staged fixture commits.
