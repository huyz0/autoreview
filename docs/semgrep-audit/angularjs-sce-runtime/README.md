# AngularJS runtime trust parity

The replay scans all six pinned AngularJS runtime trust rule fixtures and
independent controls through the native static CLI.

```sh
python3 docs/semgrep-audit/angularjs-sce-runtime/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/angularjs-sce-runtime.json
```

The native detector identifies injected `$sce` receivers and values from
injected `$location` getters or `$routeParams`, including local variables
with stable initializers. It covers the five context-specific methods and
`trustAs` with a recognized literal or a context constant on the same service.
Findings include the location or route read.

The pinned fixtures contain unproven `$scope` properties and implicit global
assignments. The detector leaves those fixtures quiet. Independent controls
exercise every supported context and preserve clean fixed values, unknown
contexts, shadowed receivers, rewritten services, and explicit URL setters.
Other registrations, indirect receiver wiring, and wider dataflow remain open.

The replay also checks the existing Strict Contextual Escaping provider and
resource allowlist findings. Those run on provider configuration alongside
runtime detection for the separately injected `$sce` service.
[AngularJS Strict Contextual Escaping API](https://docs.angularjs.org/api/ng/service/$sce).
