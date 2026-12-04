# Django exemptions and trusted output

The audit reads five Python definitions and their unchanged sources from
Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. It uses the
archived test-built AutoReview CLI for `474e7aa0` and an isolated source
worktree at `fab01812`. Fifteen supplemental files define 47 annotated
anchors, real Django 5.2 imports, routed callables, and the settings and
templates needed to establish framework ownership. The fixture bodies do
not execute.

| Upstream ID | Raw positive / clean anchors | Exact stock comparison and applicable scope |
| --- | --- | --- |
| `no-csrf-exempt` | 5, 12 / none | No mapped finding. Both raw decorators resolve syntactically, but neither function proves route registration or ambient credentials. The meaningful application case is a served state-changing view with effective exemption and browser-session authentication. A deliberate callback with independently checked authorization and a proved read-only handler are separate cases. |
| `class-extends-safestring` | 4, 9, 14 / 19 | No mapped finding. The pin declares subclasses without a rendered value. The supplemental consumer distinguishes raw request values in stock SafeString, its SafeText alias, or a usable SafeData mixin from literal, already escaped, and JSON values. |
| `filter-with-is-safe` | 20, 61, 126 / 99, 145, 172 | No mapped finding. A bound Library filter only promotes a previously safe input's result. A template that combines proved SafeData with a new unescaped caller-controlled argument is the applicable case. Ordinary incoming text, an unpromoted filter, a known escaped addition, and an identity filter remain clean. |
| `html-magic-method` | 11 / 18 | No mapped finding. A trusted protocol implementation becomes relevant when a Django renderer consumes it. The bound raw `__html__` result and the escaped or literal method results establish useful distinctions. |
| `html-safe` | 9, 20 / 15 | No mapped finding. The raw decorator and explicit call register literal results. Bound controls exercise both forms with dynamic `__str__` results and document how literal, already escaped, and shadowed providers differ. |

The 11 raw positive and six raw clean anchors have no mapped findings or
findings from the selected adjacent security rules. The raw filter file
has unrelated complexity and overlap findings. The raw fixture also
imports `django.utils.timezone.utc`, removed in Django 5.0. The
release-compatible controls use a Django 5.2 Library and ordinary string
changes. [Django 5.0 removed APIs](https://docs.djangoproject.com/en/5.0/releases/5.0/#features-removed-in-5-0)

## Exact adjacent detectors

- `python-django-mark-safe-dynamic-html` reports the explicit dynamic
  comparator in `controls/native_mark_safe.py:8`. The fixed
  `format_html` comparator at 11 stays quiet for this rule.
- `django-template-post-form-without-csrf-token` reports the
  unprotected form at `controls/templates/csrf_policy.html:5` and leaves
  the form containing `csrf_token` quiet. A Django manager anchors
  the ordinary `.html` template. This result concerns form markup
  independently of view exemption.
- `python-django-request-to-html-response` reports 12 controls,
  including five escaping controls that should stay quiet with
  provenance-aware formatting. Those are
  `controls/native_mark_safe.py:11`, `controls/safe_subclasses.py:32`,
  `controls/html_magic.py:28`, `controls/html_safe.py:49`, and
  `controls/output_shadow.py:17`. The rule models the response sink
  without stock formatting or text-protocol sanitizers. The seven
  remaining reports are raw rendered request-value comparisons.
- The same broad HTML rule records five unsupported-subscript coverage
  items on CSRF controls at `controls/browser_views.py:13,19,33`,
  `controls/csrf_class_view.py:12`, and `controls/csrf_shadow.py:14`.
  These lines assign a session value. They do not verify exemption
  or browser authentication.

## Shared output provenance

A useful shared leaf would classify the exact value entering a proven
Django HTML consumer. Start with constant text, a plain value from the
same bound request, text escaped by bound `escape`, and explicit Django
safe markers. Preserve an unknown state for arbitrary helper results
and ambiguous classes. For stock `format_html` with a fixed format,
its arguments pass through `conditional_escape`. That escapes plain
text but delegates to the `__html__` protocol when present. A blanket
`format_html` sanitizer would also suppress the observed raw trusted
constructor and protocol cases. [Django 5.2 HTML utilities](https://github.com/django/django/blob/5.2/django/utils/html.py)

The shared proof can compare bounded SafeString or SafeText constructor
arguments, a straight-line `__html__` result, and a bound
`html_safe` decorator or call returning marked `__str__` output.
Use only an unambiguous local class, known methods, and a proved HTML
consumer. A SafeData base by itself establishes neither text input nor
actual use. A plain object's treatment may differ between direct
`conditional_escape` and the template renderer's string coercion.
[Django 5.2 safe strings](https://github.com/django/django/blob/5.2/django/utils/safestring.py) ·
[Django 5.2 template renderer](https://github.com/django/django/blob/5.2/django/template/base.py)

The filter case can use the same value categories after resolving the
registered Library callable and its actual template use. The Django
filter evaluator wraps the result in `mark_safe` only when
`is_safe` is true and the original value is SafeData. Do not turn a
decorator flag into an unconditional sanitizer or finding. Defer
unknown filter graphs, renderers and template applications.
[Django custom filters and autoescaping](https://docs.djangoproject.com/en/5.2/howto/custom-template-tags/#filters-and-auto-escaping)

The CSRF decision has a different boundary. The stock exempt wrapper
sets `csrf_exempt` on the callback, and middleware consults that
attribute on the effective served view. To extend the rule, prove the
effective wrapper and a selected ambient-credential state change, keep the
explicitly authenticated integration lane distinguishable, and defer
registration or middleware facts outside the snapshot. Class dispatch
and direct wrapper assignment can share the route identity proof when
their decorators and method roles resolve. [Django 5.2 CSRF decorator](https://github.com/django/django/blob/5.2/django/views/decorators/csrf.py) ·
[Django 5.2 CSRF middleware](https://github.com/django/django/blob/5.2/django/middleware/csrf.py)

The repeat reproduced all exact findings and all five coverage items
in 3.892 seconds, with 39 zombies before and after and no adopted
children.

```bash
source /workspace/audit-runtime/conformance-env.sh
root=/workspace/audit-runtime/django-trust-fixtures
PYTHONDONTWRITEBYTECODE=1 python3 /workspace/audit-runtime/supervise.py --timeout 120 -- \
  python3 "$root/replay.py" /workspace/audit-runtime/verified-clis/framework-perimeter-474e7aa0 \
  /workspace/semgrep-rules --compare-baseline "$root/baseline.json"
```
