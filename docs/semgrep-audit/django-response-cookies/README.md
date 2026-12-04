# Scoped Django response cookie checks

The policy selects case-sensitive cookie names in deployment paths.

```yaml
artifactChecks:
  djangoResponseCookies:
    - paths: ["services/web/**/*.py"]
      cookieNames: ["portal_session"]
      checks: ["secure", "httpOnly", "sameSite"]
```

The checks cover bound Django HttpResponse and JsonResponse constructions
and stable local aliases. Overlapping scopes combine the selected flags.
The SameSite check requires Lax or Strict. HttpOnly and Secure are checked
independently. The replay keeps omitted policy, unselected names, local
and test contexts, expired cookies, unknown flags or receiver provenance,
and dynamic argument unpacking quiet.

The pin also includes cookies written to the result of Django render and
other response-producing functions. Factory return ownership and
deployment transport remain separate modeling constraints.
[Django response cookie API](https://docs.djangoproject.com/en/5.2/ref/request-response/#django.http.HttpResponse.set_cookie)

The candidate at `4b8a61f7` passed five policy modes and reports the
17 expected exact path, line and flag triples with no analysis coverage
skips. The receipt is `django-response-cookie-receipt.json`.
