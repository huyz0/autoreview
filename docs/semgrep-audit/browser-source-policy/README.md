# Browser source policies

Configure the browser dialog, JSX prop, HTML indexing, and integrity policies independently in
`.autoreview/config.yaml`. Use repository-relative globs for the surfaces with
these requirements.

```yaml
artifactChecks:
  browserNoNativeDialogPaths:
    - 'src/browser/**'
  jsxNoPropSpreadPaths:
    - 'src/ui/**'
  htmlIndexablePaths:
    - 'public/guides/**'
  htmlSubresourceIntegrity:
    - paths:
        - 'public/**'
      exemptHosts:
        - 'assets.example.invalid'
```

`browser-native-dialog-disallowed` reports bound `alert`, `confirm`, and
`prompt` calls. Direct browser references and supported browser global aliases
are resolved before reporting. Findings identify the dialog API and leave its
arguments out of the snippet. Indirect wrappers and runtime replacement
remain unverified.

`jsx-prop-spread-disallowed` reports the operand of a spread attribute on
opening or self-closing elements. Object expressions inside ordinary props
and array expressions in JSX children stay clean.

`html-noindex-on-indexable-page` reports literal `noindex` and `none`
directives addressed to robots in the HTML document head. Set the paths to
pages intended for indexing. Response headers and deployment crawler settings
require separate evidence.

`html-remote-subresource-integrity-required` reports missing or empty
integrity metadata on scripts and stylesheets with literal remote URLs.
Host exemptions apply to the exact host in a matching scope. Where scopes
overlap, every matching scope must exempt the host. Digest syntax, the bytes
served, and deployment origin remain outside this check's evidence.

```sh
python3 docs/semgrep-audit/browser-source-policy/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/browser-source-policy.json
```

The replay scans five exact pinned fixture files and independent controls.
It verifies 25 policy findings when all scopes are enabled, plus the existing
automatic debugger finding. The disabled and individually enabled states and
the out-of-scope copies verify independent activation. The malformed
integrity fixture retains its HTML parse coverage record, and its five
well-formed positive tags still report.
