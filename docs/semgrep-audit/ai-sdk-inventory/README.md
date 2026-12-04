# AI SDK inventory

Run the inventory against a Git revision to list known SDK imports in Python,
JavaScript, TypeScript, TSX, Go, C#, Kotlin, Dart, and Swift.

```sh
autoreview inventory ai-sdks --ref HEAD
```

The JSON output includes the resolved commit, detector ID, SDK family, exact
package identity, imported module, source path, and line for each observation.
Python absolute imports, web module imports and re-exports, literal dynamic
imports, unshadowed CommonJS imports, Go import specs, and SDK-specific C#,
Kotlin, Dart, and Swift imports supply the evidence. Vercel SDK adapters retain
their package names within the Vercel family. The inventory also records files
it could not read or parse.

Source imports and manifest declarations appear in distinct arrays. The
`ai-sdk-dependency-inventory` detector records exact SDK package identities from
npm dependency groups and PEP 621 direct and optional dependencies. The package
line and dependency group identify the declaration. URL, path, workspace, and
registry alias references remain outside the verified declaration shapes.

The `frameworkUses` array records Swift Core ML, Vision, and Gemini constructor
spelling when the file imports the corresponding module or symbol and contains
no recognized competing declaration. Build linkage and type resolution require
additional evidence.

The `endpoints` array reports the OpenAI hostname and chat completions path
independently for URL-like strings in the first argument of a JavaScript,
TypeScript, or TSX call. A template with a computed host can still supply a
fixed path. The output includes only the source location and which indicators
matched. The actual host, request implementation, installed dependency
versions, and runtime activity require separate evidence.

```sh
python3 docs/semgrep-audit/ai-sdk-inventory/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/ai-sdk-inventory.json
```

The replay verifies 22 unchanged pinned files and independent controls.
The malformed TypeScript and npm files contribute coverage records. The
manifest controls verify ordinary declarations and keep local URLs, paths,
and unknown package names quiet. Relative and lookalike imports, a locally
bound CommonJS loader, an unknown compatibility module, and working-tree edits
stay outside the observed source evidence. Additional controls cover exact
namespaces, conditional Dart imports, a shadowed Swift type, lookalike
destinations, and redacted endpoint output. The Kotlin fixture uses app-local
imports and a constructor without provider ownership. The receipt records the
remaining upstream markers and the exact native observation locations.
