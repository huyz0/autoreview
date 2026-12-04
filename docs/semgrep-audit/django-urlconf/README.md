# Django URLConf view binding and reverse lookup

This fixture-only tranche compares the four definitions in
`python/django/maintainability/duplicate-path-assignment.yaml` from
Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` with the archived
test-built AutoReview CLI for `bde00596c9f62cf586b4adb3b0cfe13f5bea23df`.
The replay preserves the raw source, isolates each of its 22 annotated
URLConf lists, then repeats each isolation with a real relative import
and two local view modules. It adds 27 synthetic source files for bound,
clean, and unresolved behaviors. The CLI checks exact fixture commits
and native IDs. No fixture runs or requires installing Django.

| Upstream ID | Native rule ID | Bound results at corresponding upstream lines |
| --- | --- | --- |
| `duplicate-path-assignment` | `python-django-duplicate-url-path` | Eight exact locations at 6, 13, 19, 25, 31, 37, 43, and 49. Four additional generic annotations also carry `deepok` and receive the more specific different-names diagnosis. |
| `conflicting-path-assignment` | `python-django-conflicting-url-path` | Six exact locations at 55, 62, 68, 74, 80, and 121. |
| `duplicate-path-assignment-different-names` | `python-django-url-path-with-different-names` | Four exact locations at 87, 94, 102, and 109. |
| `duplicate-name-assignment` | `python-django-duplicate-url-name` | Two exact locations at 115 and 127. |

Both isolated bound clean lists stay quiet. The raw file and all 22
isolated unbound lists have zero mapped findings. The raw fixture repeats
the module-level assignment and leaves `view` and `views` undeclared.
The isolated bound runs change the surrounding binding context while
preserving the original statements. They recover all 20 distinct positive
groups under the corresponding specialized native rule.

## Candidate scope

- **Canonical reexports.** The direct import and module attribute for
  the same local function report a duplicate. Importing that same
  function through a one-hop reexport instead reports a conflict at
  `controls/reexport/urls.py:6` in the archived CLI. The native identity
  is the import's first file and symbol, which differs for a reexport.
  Resolve only unambiguous, unconditional local import chains using the
  existing snapshot reader and `Bindings::exported_import`. Bound hops
  and stop at cycles, ambiguous files, or unresolved endpoints. Do not
  infer distinct views from an unresolved reexport. The separate
  `unbound_import` duplicate documents the existing fallback to equal
  import spelling when no module is present.
- **Known class-based views.** The four cases at
  `controls/class_view/urls.py:5,7,9,11` are quiet today. A recognized
  standard `TemplateView.as_view` with one plain `template_name`
  keyword provides a small common improvement across all four mappings.
  Compare the proved class and its literal configuration. Preserve
  silence for a local factory override or computed configuration. Stock
  Django preserves `view_class` and `view_initkwargs` on the callable.
  [Django 5.2 class-based views](https://docs.djangoproject.com/en/5.2/ref/class-based-views/base/#django.views.generic.base.View.as_view)
- **Effective URLConf assembly.** The existing detector requires a
  direct module list or tuple and rejects a later module reference.
  `list_alias`, `literal_assembly`, and `later_read` illustrate
  distinct recoverable situations. Recover a single stable literal from
  a bound alias first. Extend ordered assembly only for proved contiguous
  literal additions or an independently proved read. Keep the unmodeled
  `populate(urlpatterns)` case quiet.
- **Reverse overlap.** The archived checker compares matching capture
  names and exact stock converter types, and leaves nonempty defaults
  and regex reversal unresolved. Keyword reverse with distinct capture
  keys stays quiet. A literal positional reverse call can fit two routes
  whose capture names differ. A literal integer can fit both stock int
  and str converters. Different default values can disambiguate explicit
  keywords, while omitting those defaults can leave both routes eligible.
  Scope any extension to bound calls with concrete, checkable arguments.
  Request dispatch walks forward, while reversal tests eligible choices
  from a reverse-ordered registration dictionary. Separate namespaces
  and deliberately overloaded names stay valid. [Django URL naming and namespaces](https://docs.djangoproject.com/en/5.2/topics/http/urls/#naming-url-patterns) ·
  [Django 5.2 resolver](https://github.com/django/django/blob/5.2/django/urls/resolvers.py)

`receipt.json` records exact primary and related positions. The only
unrelated findings are duplicate-code findings from the intentionally
repeated fixture shapes. The strict repeat compares the archived CLI
results and fixture hashes. Candidate flags assert the exact expected
reexport classification or the four class-based view locations while
preserving all other mapped results.

```bash
source /workspace/audit-runtime/conformance-env.sh
root=/workspace/audit-runtime/django-url-fixtures
PYTHONDONTWRITEBYTECODE=1 python3 /workspace/audit-runtime/supervise.py --timeout 120 -- \
  python3 "$root/replay.py" /workspace/audit-runtime/verified-clis/aws-flask-decoder-bde00596 \
  /workspace/semgrep-rules --compare-baseline "$root/baseline.json"
```

The exact candidate at  preserves all 20 bound pinned
positives and the clean controls. It corrects the local reexport
classification and adds four exact stock TemplateView findings. The
candidate replay compares  locations to the stock
 and records zero analysis coverage skips.
