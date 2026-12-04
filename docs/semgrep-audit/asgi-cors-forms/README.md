# ASGI CORS middleware registration

The exact `python-asgi-cors-wildcard-origins` replay retains the raw
FastAPI pin's positive lines 12 and 21 and quiet lines 30 and 38. The
raw fixture uses `allow` where Starlette accepts `allow_headers`. The
normalized fixture uses the documented keyword and preserves the line
anchors. Two authored stock `add_middleware` calls still report.

Bound FastAPI and Starlette constructors now support direct literal
middleware lists and tuples containing stock `Middleware(CORSMiddleware,
...)` entries. A direct `CORSMiddleware` wrapper of a known application
also reports for keyword or positional literal wildcard origins. The
scope includes aliases the existing binding proof can resolve. A finite
origin set, a wildcard in a different field, a local lookalike constructor,
an unproved owner, an unattached declaration, and a computed or reused
constructor collection stay quiet. Regex policies require separate
semantics. This check can offer an advisory even without
credentials because a public origin policy may be intentional. [Starlette global CORS enforcement](https://www.starlette.io/middleware/#corsmiddleware-global-enforcement) · [Starlette 0.46.2 constructor](https://github.com/Kludex/starlette/blob/0.46.2/starlette/middleware/cors.py)

The focused candidate reports five additional exact findings at
`controls/cors/wrappers.py:7–11` in each dependency profile. The tagged
FastAPI 0.115.12 and Starlette 0.46.2 profile and the version-range profile
both have zero coverage skips. The test stages requirements as static
data and does not install packages or run the fixture application.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 docs/semgrep-audit/asgi-cors-forms/replay.py \
  "$test_built_cli" "$semgrep_checkout" --candidate-commit "$detector_commit" \
  --compare-baseline docs/semgrep-audit/asgi-cors-forms/baseline.json > asgi-cors.json
```
