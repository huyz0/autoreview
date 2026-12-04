# Private Python chmod facts draft

Source commit `70158d84e45bf6e0875cc5233948a47347dee1f8` adds only `python/file_permission_facts.rs`. The `chmod(&file, call)` interface returns `ChmodFacts { site, destination, mode, related }`. The leaf emits facts regardless of mode bits. The caller applies the opt-in `artifactChecks.pythonPrivatePathPermissions` source and destination glob policy and selects group or other bits for the `python-private-path-permissions` diagnostic.

Facts require a genuine bound `os.chmod`, or a bound stock `pathlib.Path` or `PosixPath` instance and its `chmod` method. The leaf follows bounded local or direct module literal initializers without rebinding. A single absolute POSIX path is normalized lexically, removing interior redundant separators and dot components. Paths with parent traversal, double initial slash, or terminal directory syntax are unresolved. It retains exact integer mode literals, without deducing effective mode or ownership. Descriptor targets, mode expressions, directory-descriptor options, custom symlink options, creation modes, and known non-POSIX branches remain outside the proof.

## Candidate verifier

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 90 -- \
  python3 /workspace/audit-runtime/python-chmod-facts/replay.py \
  /absolute/test-built-cli /workspace/semgrep-rules
```

The policy-on control expects only `scripts/manage.py:10,14,15,17`, including imported aliases, normalized paths, positional and keyword binding, hex, low numeric modes with group or other bits, and Path receivers. The fixture requires related locations from path and mode initializers and standard-library imports. Policy off and config-only runs expect zero. The changed-line run retains `scripts/boundary.py:8,11` via changed path :4 and mode :5. The pinned raw fixture remains outside the allowlist and uses relative paths. Public and shared destinations, owner-only modes, excluded source paths, local module shadowing, explicit symlink or descriptor semantics, and mode computation are quiet.

The archived baseline at `474e7aa0` passed with `--baseline` in 0.708 seconds. There were no analysis skips, zombie counts were 39 before and after, the peak was 115 tasks, and the supervisor adopted no children. The candidate verification requires the integrated test-built CLI. Fixture source is parsed and staged for static review. Its code is never executed.
