# Flask version-gated legacy APIs and strict JSON parsing

This fixture-only replay uses the archived test-built AutoReview CLI for `5499f7c79e4be074144b8e606739da0668d94b33` and raw fixtures from Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The five exact-release controls declare Flask and Werkzeug in `requirements.txt`. A straddling version range and an undeclared-version repository exercise unresolved version cases. Each profile has its own temporary Git repository and exact inspected head. The receipt retains all observed rule IDs, finding locations, and coverage because neither pinned definition has a relevant native mapping at this checkpoint.

The runtime expectations below come from Pallets changelogs and release-tagged source. The replay ran AutoReview without installing these packages or executing fixture bodies. The results establish stock analyzer behavior independently from API behavior documented in the primary sources.

Both passes reproduced the same findings at the same lines across 165 instances of the 24 supplemental probes. Neither pinned fixture produced a finding. Each supplemental profile produced five cross-file duplicate-code findings from repeated fixture shapes and no version or media-type diagnostic. There were zero coverage skips. The supervised pair took 11.234 seconds, with 31 zombies before and after, zero adoptions, and a sampled peak of 111 tasks.

## Version-dependent API facts

| Object actually bound to Flask | Verified version boundary | Clean and unresolved ownership |
| --- | --- | --- |
| `flask.json_available` or `from flask import json_available` | Flask 1.1.1 documented the deprecated compatibility flag and planned its removal in Flask 2.0.0. Flask 1.1.4 exposes `_DeprecatedBool`; using its truth value triggers the warning. Flask 2.0 removes the exported flag. | A same-named member on a parameter is unproven. A targeted `ImportError` fallback remains executable after removal, although it still uses a deprecated symbol on the older release. [Flask 1.1.1 changelog](https://flask.palletsprojects.com/en/stable/changes/#version-1-1-1), [Flask 1.1.4 compatibility implementation](https://github.com/pallets/flask/blob/1.1.4/src/flask/_compat.py#L108-L134), [Flask 2.0.0 exports](https://github.com/pallets/flask/blob/2.0.0/src/flask/__init__.py) |
| `flask.testing.make_test_environ_builder` or a direct import from `flask.testing` | The Flask 1.1 release deprecated the wrapper. It still exists and warns in 1.1.4. The Flask 2.0.0 tagged module omits it. `flask.testing.EnvironBuilder` remains available after migration. | A `testing` parameter or an unresolved provider is not evidence of Flask ownership. [Flask 1.1.0 changelog](https://flask.palletsprojects.com/en/stable/changes/#version-1-1-0), [Flask 1.1.4 implementation](https://github.com/pallets/flask/blob/1.1.4/src/flask/testing.py#L90-L106), [Flask 2.0.0 testing implementation](https://github.com/pallets/flask/blob/2.0.0/src/flask/testing.py) |
| `Config.from_json`, including `app.config` on a bound Flask app and a `flask.config.Config` instance | Flask 2.0 deprecates this method. The 2.0.3 implementation still warns and loads the file. Flask 2.1 removes it. The replacement `from_file(name, load=json.load)` is available starting in 2.0. | A local class with a `from_json` method or an unbound application parameter is quiet. The valid replacement is omitted from the 1.1 and unresolved profiles. [Flask 2.0.0 changelog](https://flask.palletsprojects.com/en/stable/changes/#version-2-0-0), [Flask 2.0.3 implementation](https://github.com/pallets/flask/blob/2.0.3/src/flask/config.py#L187-L212), [Flask 2.1.0 changelog](https://flask.palletsprojects.com/en/stable/changes/#version-2-1-0) |

`flask-deprecated-apis` has a partial native mapping. The raw 11 upstream markers include a constructor used as context and older symbols outside this subset. No exhaustive claim is made for the other listed Flask APIs. Distinguish a deprecation warning from a removed import or attribute, recognize ownership at the actual use site, and use the deployment or migration version that applies to that code. A range straddling removal supports a conditional statement about the range and supplies no single resolved runtime.

## Strict request JSON parsing

The probe tests `request.json` and `request.get_json()` only when a preceding condition proves `not request.is_json`. Both a GET and a POST registration take the same error path, so the route method itself supplies no proof of a media mismatch. The expected behavior presumes Flask's default request class and error hook. The explicit custom request subclass is a separate control.

| Exact pair | Default behavior on known non-JSON media | Legacy `except BadRequest` on that branch |
| --- | --- | --- |
| Flask 1.1.4 and Werkzeug 1.0.1 | Returns `None` | No exception |
| Flask 2.0.3 and Werkzeug 2.0.3 | Returns `None` | No exception |
| Flask 2.0.3 and Werkzeug 2.1.0 | Raises 400 `BadRequest` | Catches it |
| Flask 2.1.0 and Werkzeug 2.1.0 | Raises 400 `BadRequest` | Catches it |
| Flask 2.3.0 and Werkzeug 2.3.0 | Raises 415 `UnsupportedMediaType` | Does not catch it |
| Straddling or undeclared versions | Unresolved | Unresolved |

Werkzeug implements the parser and its non-JSON branch. Flask 2.0.3 declares `Werkzeug >= 2.0`, inherits the parser, and its failure hook raises `BadRequest` when the newer Werkzeug parser calls it. Flask 2.3 delegates the failure hook to Werkzeug and preserves the unsupported-media error. The Flask version alone cannot establish the behavior in the two Flask 2.0.3 controls. [Werkzeug 1.0.1 JSON parsing](https://github.com/pallets/werkzeug/blob/1.0.1/src/werkzeug/wrappers/json.py#L105-L106), [Werkzeug 2.0.3 request parsing](https://github.com/pallets/werkzeug/blob/2.0.3/src/werkzeug/wrappers/request.py#L526-L527), [Werkzeug 2.1.0 request parsing and error hook](https://github.com/pallets/werkzeug/blob/2.1.0/src/werkzeug/wrappers/request.py#L515-L558), [Werkzeug 2.3.0 error hook](https://github.com/pallets/werkzeug/blob/2.3.0/src/werkzeug/wrappers/request.py#L581-L601), [Flask 2.0.3 dependency declaration](https://github.com/pallets/flask/blob/2.0.3/setup.py#L4-L11), [Flask 2.0.3 request class and error hook](https://github.com/pallets/flask/blob/2.0.3/src/flask/wrappers.py#L15-L25), [Flask 2.0.3 failure hook](https://github.com/pallets/flask/blob/2.0.3/src/flask/wrappers.py#L117-L121), [Flask 2.3.0 failure hook](https://github.com/pallets/flask/blob/2.3.0/src/flask/wrappers.py#L117-L124)

`avoid-accessing-request-in-wrong-handler` has a partial native mapping. The raw `method="GET"` decorator is invalid Flask routing and the raw body accesses do not establish a failing media type. `silent=True` may return `None` on this branch. `force=True` can still fail on invalid JSON, but avoids the wrong-media predicate being audited. A valid JSON media type also does not prove syntactically valid JSON. A shadowed request proxy, a custom request class, and unconstrained media type stay outside this narrow diagnosis. [Flask Request.get_json](https://flask.palletsprojects.com/en/stable/api/#flask.Request.get_json), [Flask Request.is_json](https://flask.palletsprojects.com/en/stable/api/#flask.Request.is_json)

## Exact native candidate

At `c1918cc110646d829bc9299200afed2adaca5809`, the test-built CLI
replayed both raw pins, the same pinned source with declared Flask and
Werkzeug 2.3.0, and 165 supplemental control instances. The three
version-gated API families account for 33 authored findings and three
pinned findings. The strict JSON rule reports seven authored instances
with no analysis coverage skips. Both rules use the nearest exact
requirements.txt declaration. Ranges, multiple declarations,
included files, environment markers and unrecognized release syntax
stay unresolved. The JSON check focuses on direct app routes with proven
non-JSON media and the default request class.

## Reproduce

```bash
source /workspace/audit-runtime/conformance-env.sh
root=/workspace/audit-runtime/flask-version-fixtures
PYTHONDONTWRITEBYTECODE=1 python3 /workspace/audit-runtime/supervise.py --timeout 120 -- \
  python3 "$root/replay.py" /workspace/audit-runtime/verified-clis/nacl-node-azure-5499f7c7 \
  /workspace/semgrep-rules --compare-baseline "$root/receipt.json"
```
