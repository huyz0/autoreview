# Scoped npm exact dependency versions

Use `artifactChecks.npmExactDependencyVersions` to select `package.json`
paths and the blocks that require exact registry dependency versions.

```yaml
artifactChecks:
  npmExactDependencyVersions:
    - paths:
        - packages/application/package.json
      groups:
        - dependencies
        - optionalDependencies
```

The policy checks effective manifest entries, including registry aliases.
It reports version ranges, partial versions, and registry tags in selected
blocks. Exact prerelease versions satisfy the policy. Local packages,
workspaces, Git sources, and URL dependencies use different resolution rules.

The replay retains the unchanged upstream fixture. The adapted fixture uses
the canonical manifest filename, blanks marker comments, and removes one
trailing comma while preserving line numbers. It checks ten positive markers,
six clean markers, four independent controls, and both policy states.

```sh
python3 docs/semgrep-audit/npm-exact-versions/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/npm-exact-versions.json
```
