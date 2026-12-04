# Django password validation and defaults

Run the native replay with a built AutoReview CLI and the pinned Semgrep rules
checkout.

```sh
python3 docs/semgrep-audit/django-password-validation/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

The replay scans three raw upstream fixtures and independent controls in a
static diff. It checks two unvalidated password writes, an empty password, and
a missing POST value with an empty fallback. It also checks the related
location for each finding. The controls cover stock Django account creation,
an immediate password update and save, validation that stops on failure,
delegated validation, and deliberately unusable passwords.

The unvalidated input check requires the password field of a typed Django
request to reach a stock User write in a straight-line local flow. A prior
read or handoff of the same request calls for additional analysis. The
upstream positive uses a local test helper and custom user type. The two
empty-password upstream fixtures also depend on custom or unresolved user
and manager behavior. Those mappings remain partial.

[Exact findings and fixture hashes](candidate.json)
