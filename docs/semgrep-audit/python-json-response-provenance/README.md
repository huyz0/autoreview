# Python JSON response provenance

The archived CLI `oidc-servlet-sql-rust-e9f44218` comes from `e9f442180a58e6a2d016c138aa1f057f3240bb2f`. The replay stages the exact definitions and sources at Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. It verifies the binary digest, staged Git commits, exact native IDs, and primary and related lines. No framework application, serializer, or request was run.

| Pinned definition | Marker lines | Published exact result |
| --- | --- | --- |
| `python/django/best-practice/json_response.yaml` · `use-json-response` | Positive :6 and :11 | `django-manual-json-response` reports both, related to the `HttpResponse` constructions at :7 and :12. |
| `python/flask/best-practice/use-jsonify.yaml` · `use-jsonify` | Positive :10 and :18. Clean :21 and :25. | `python-flask-json-text-response` reports :10 with route :6. The module also defines the name imported and called at :18, and registers the same endpoint twice. Both clean markers stay quiet. |

## Django response metadata

The stock aliases and literal media type at `controls/django_views.py:6` report, and the specialized `DjangoJSONEncoder` case at :57 reports with the existing instruction to preserve serialization behavior. The equivalent media type supplied through `headers=` is missing from the modernization rule. The three quiet controls put it in an inline dictionary at :10–11, a private local dictionary with explicit `content_type=None` at :14–16, and a private alias chain at :19–21. The native report at :44 is a false positive for a single `HttpResponse`, since providing both a non-None `content_type` and a case-insensitive `Content-Type` header raises `ValueError`. [Django HttpResponse API](https://docs.djangoproject.com/en/5.2/ref/request-response/#httpresponse-objects) · [Django response constructor](https://docs.djangoproject.com/en/5.2/_modules/django/http/response/#HttpResponseBase)

Reuse the existing Django response model's bounded dictionary and media lookup for the constructor, preserving absent, explicit None, unknown, and conflicting options. Restrict reports to an established `application/json` response and a proven serializer. Keep mutated, passed-out, duplicate-case, and unknown header containers quiet. `application/problem+json`, explicit text, and unlabeled response content have different media semantics. Existing encoder, status, headers, charset, and `JsonResponse`'s default dictionary-only contract affect any replacement. A separate byte-level or application contract is needed before suggesting a mechanical rewrite. [Django JsonResponse](https://docs.djangoproject.com/en/5.2/ref/request-response/#jsonresponse-objects)

## Flask serving JSON provider

The archive reports the stdlib serializer returned in a status/header tuple at `controls/flask_views.py:11`, and the bound serving app's stock `app.json.dumps` at :15. It misses Flask's imported `flask.json.dumps` wrapper at :19, the equivalent `current_app.json.dumps` at :24, and the bound default `Response` wrapping the helper at :28. Flask's module helper delegates to the active app's provider inside app context. Reuse the route's serving-app proof, and establish stock provider ownership for these two additional API shapes. Retain explicit JSON or text media, unknown headers, dictionary responses, `jsonify`, ordinary utilities, an unmounted blueprint, and the configured custom provider as controls. [Flask JSON APIs](https://flask.palletsprojects.com/en/stable/api/#flask.json.dumps) · [Flask response conversion](https://flask.palletsprojects.com/en/stable/quickstart/#about-responses)

The shared import check also reports `shadow/django_views.py:5` and `shadow/flask_views.py:8` even though their sibling `json.py` defines the serializer used when the modules are launched as scripts with standard import settings. The shared project shadow check searches sibling modules for allowlisted names, and `json` is missing. Include that stock serializer identity evidence before expanding either rule. Dynamic import hooks, application wrappers, and configured providers outside the analyzed project remain unresolved.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/python-json-response-provenance/replay.py \
  /workspace/audit-runtime/verified-clis/oidc-servlet-sql-rust-e9f44218 /workspace/semgrep-rules \
  --expected docs/semgrep-audit/python-json-response-provenance/baseline.json
```

## Django header candidate

Use a test-built CLI and `--candidate-django-headers` to verify new diagnostics at `controls/django_views.py:10,15,21`, with the conflict at :44 quiet. The replay retains the bound custom encoder at :57 and the typed, mutated, escaped, duplicate-case, and unknown controls. The candidate-only keyword fixture reports :7 where two labels share a local's spelling. It leaves actual value escape, member assignment, and possible loop-carried mutation quiet. Use the independent `--json-shadow-fixed` switch for the shared stock-module fix, which removes the two findings under `shadow/`. Both switches can be combined.

## Flask provider candidate

Pass `--candidate-flask-context` with a test-built CLI to verify `controls/flask_views.py:19,24,28` for `flask.json.dumps`, `current_app.json.dumps`, and the helper inside a stock default response wrapper. Each report includes the app setup and route. The candidate keeps effective explicit media, custom providers, applications or providers handed to other code, uncertain app contexts, and blueprint or multiple-app ownership quiet for these additional APIs. It leaves the earlier Flask forms in the archived replay. The three candidate switches can be used independently or together.

The context-manager control records one coverage skip at `controls/flask_context_overrides.py:9` from the adjacent `python-flask-request-to-html-response` dataflow rule. The JSON response findings are asserted separately against the exact native IDs.
