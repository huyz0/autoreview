# Visualforce CSP policy

Select Visualforce page paths that require a Content Security Policy header in
`.autoreview/config.yaml`.

```yaml
artifactChecks:
  visualforceCspPaths:
    - 'force-app/main/default/pages/**'
```

The analyzer pairs a selected `.page` file with its matching `.page-meta.xml`.
It reports metadata below API version 55.0. At supported versions, it reports
a missing or false `cspHeader` attribute on the page root. Dynamic values,
deprecated pages, and unresolved deployment configuration have separate
evidence requirements.

```sh
python3 docs/semgrep-audit/visualforce-csp-policy/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/visualforce-csp-policy.json
```

The replay retains the pinned fixture bytes and records coverage on the raw
concatenated inputs. Each pinned fragment also runs as a separate deployable
page or metadata document with a generated companion file. The receipt links
every fragment finding or clean case to its line in the original fixture.
Disabled, excluded-path, and companion-only changes verify activation and
page-to-metadata lookup.
