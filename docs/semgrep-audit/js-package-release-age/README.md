# Scoped pnpm and Yarn release ages

Set explicit minimum release ages in whole days through the repository policy.

```yaml
artifactChecks:
  dependencyReleaseAge:
    pnpmMinimumDays: 7
    yarnMinimumDays: 7
```

AutoReview checks `minimumReleaseAge` in a local `pnpm-workspace.yaml`
with a supported pnpm project pin. It checks `npmMinimalAgeGate` in the
root `.yarnrc.yml` with a supported Yarn project pin. The Yarn policy
accepts the documented duration units and treats bare numbers as minutes.

A configured project floor requires an explicit value. Existing automatic
zero-gate findings continue to apply where the tool version qualifies.
Included pnpm configuration, Yarn executable overrides, unresolved setting
values and external configuration can affect the effective release gate.

The native replay runs the pinned YAML documents individually in workspaces
with supported package-manager pins. It records each selected property
location and each Yarn document that uses a local executable override.
Independent controls cover version limits, inherited configuration, runtime
substitution, numeric minutes, exact boundaries and fractional durations.

```sh
python3 docs/semgrep-audit/js-package-release-age/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/js-package-release-age.json
```
