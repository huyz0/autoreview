# Go HTTP server exposure

Run the native replay with a built AutoReview CLI and the pinned Semgrep rules
checkout.

```sh
python3 docs/semgrep-audit/go-server-exposure/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

The replay analyzes source in a static diff. It verifies the standard
`net/http` file handler at its listener or route registration and the
`CheckOrigin` configuration at the actual Gorilla WebSocket upgrade. It also
checks the configuration location linked to each finding.

The file handler check follows `http.FileServer(http.Dir(...))` into stock HTTP
listeners and route registrations. It supports local handlers and an inline
`http.StripPrefix` adapter. Custom file systems and unknown handler wrappers
require additional evidence.

The WebSocket check proves that a local Gorilla upgrader uses an inline
callback that always accepts the origin. The pinned fixture uses shared
upgrader state and considers the presence of a callback sufficient. Go's
Gorilla upgrader applies a same-origin check by default when the request sends
an Origin header. Modeling later writes to shared upgrader configuration
remains open.

The receipt records two diagnostics from checks outside these mappings. The
standalone fixtures have no module for the Gorilla dependency, and typed Go
error checking is unavailable in this replay. Exact native locations and clean
cases are still checked.

[Exact findings and fixture hashes](candidate.json)
