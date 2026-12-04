# Browser source policies

Configure the browser dialog and JSX prop policies independently in
`.autoreview/config.yaml`. Use repository-relative globs for the surfaces with
these requirements.

```yaml
artifactChecks:
  browserNoNativeDialogPaths:
    - 'src/browser/**'
  jsxNoPropSpreadPaths:
    - 'src/ui/**'
```

`browser-native-dialog-disallowed` reports bound `alert`, `confirm`, and
`prompt` calls. Direct browser references and supported browser global aliases
are resolved before reporting. Findings identify the dialog API and leave its
arguments out of the snippet. Indirect wrappers and runtime replacement
remain unverified.

`jsx-prop-spread-disallowed` reports the operand of a spread attribute on
opening or self-closing elements. Object expressions inside ordinary props
and array expressions in JSX children stay clean.

```sh
python3 docs/semgrep-audit/browser-source-policy/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/browser-source-policy.json
```

The replay scans the exact three pinned fixture files and independent
controls. It verifies 13 policy findings when both scopes are enabled, plus
the existing automatic debugger finding. The disabled and individually
enabled states and the out-of-scope copies verify independent activation.
