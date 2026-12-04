# AI SDK import inventory

Run the inventory against a Git revision to list known SDK imports in Python,
JavaScript, TypeScript, TSX, and Go and declared dependencies in npm and PEP 621
manifests.

```sh
autoreview inventory ai-sdks --ref HEAD
```

The JSON output includes the resolved commit, detector ID, SDK family, exact
package identity, imported module, source path, and line for each observation.
Python absolute imports, web module imports and re-exports, literal dynamic
imports, unshadowed CommonJS imports, and Go import specs supply the
evidence. Vercel SDK adapters retain their package names within the Vercel
family. The inventory also records files it could not read or parse.

Source imports and manifest declarations appear in distinct arrays. The
`ai-sdk-dependency-inventory` detector records exact SDK package identities from
npm dependency groups and PEP 621 direct and optional dependencies. The package
line and dependency group identify the declaration. URL, path, workspace, and
registry alias references remain outside the verified declaration shapes.

Installed versions, API calls, provider endpoints, and runtime activity require
separate evidence. Other manifest forms and call resolution remain open.

```sh
python3 docs/semgrep-audit/ai-sdk-inventory/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/ai-sdk-inventory.json
```

The replay verifies 16 unchanged pinned files and independent controls.
The malformed TypeScript and npm files contribute coverage records. The
manifest controls verify ordinary declarations and keep local URLs, paths,
and unknown package names quiet. Relative and lookalike imports, a locally
bound CommonJS loader, an unknown compatibility module, and working-tree edits
stay outside the observed source evidence.
The receipt records the remaining upstream call markers and the exact
locations of recognized imports.
