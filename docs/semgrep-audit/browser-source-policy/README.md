# Browser source policies

Configure the browser dialog, JSX prop, and HTML indexing policies independently in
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

```sh
python3 docs/semgrep-audit/browser-source-policy/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/browser-source-policy.json
```

The replay scans four exact pinned fixture files and independent controls.
It verifies 16 policy findings when all scopes are enabled, plus the existing
automatic debugger finding. The disabled and individually enabled states and
the out-of-scope copies verify independent activation.
