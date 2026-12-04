# Dockerfile local tar extraction policy

The pinned `dockerfile/best-practice/prefer-copy-over-add.yaml` definition selects `ADD` sources whose spelling starts with a URL scheme or ends in `.gz`, `.bz2`, `.zip` or `.tar`. Its raw positives are lines 4, 7, 10 and 13. The exact archived CLI maps the two HTTP(S) sources to `dockerfile-remote-add-without-checksum`. It emits no mapped finding for the two suffix-only local examples, which have no corresponding repository assets in the pinned fixture. [Pinned definition](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/dockerfile/best-practice/prefer-copy-over-add.yaml) [Pinned fixture](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/dockerfile/best-practice/prefer-copy-over-add.dockerfile)

The CLI from `50f9793d0d629b342869e298e402bf75359d7376` has SHA-256 `228f63ee692e21ae5636249c6a501c9420f1f215c83035d6382c48e7a5e8a328`. Four static runs crossed existing all-native and exact-ID dispatch with the proposed policy keys absent and present. Every run found the two raw remote source anchors and the authored unchecked HTTPS control at `app/Dockerfile:17`. The checksum-pinned HTTPS control at line 18 stayed quiet. The archived CLI has no local policy finding. The untagged image diagnostic at raw line 1 is a separate finding. The replay reported zero coverage skips, took 3.236 seconds and recorded 41 zombies before and after, with zero adopted children.

```sh
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/docker-local-tar/replay.py \
  /workspace/audit-runtime/verified-clis/root-semgrep-ignore-focused-50f9793d \
  /workspace/semgrep-rules --receipt /tmp/docker-local-tar-baseline.json
```

Provide `--candidate-sha256 <binary-sha256>` and the exact newer binary to assert policy-on anchors, related context source paths and the policy-off comparison. The replay constructs one inert USTAR header and payload using the Python standard library and checks the unsigned header checksum with its eight checksum bytes treated as spaces. It changes one filename byte for the corrupt control and records content hashes. All tested archives and relevant ignore files are unchanged Git base members. The fixture exercises static inspection only. [USTAR layout](https://man.freebsd.org/cgi/man.cgi?query=tar&sektion=5) [Go tar header checksum](https://go.dev/src/archive/tar/format.go)

## Selected application

Docker resolves local `ADD` sources relative to the build context and uses file contents to recognize supported tar formats. Local tar archives unpack by default, including uncompressed ones; plain files with archive-looking names can be copied as files. Docker also supports explicit `ADD --unpack=false` to copy a local archive without unpacking it. `COPY` expresses a direct copy. Teams that depend on deliberate extraction can enable the proposed `artifactChecks.dockerfileLocalArchiveAdds` with `[{paths: ["app/Dockerfile"], context: "build-context"}]` and use `dockerfile-local-tar-add-policy`. The policy requires a unique repository-relative build context for the Dockerfile and a directly written source that resolves to a regular in-context file with a valid plain USTAR header. The finding anchors the source operand and relates the actual context asset. [Dockerfile ADD](https://docs.docker.com/reference/dockerfile/#add) [Local tar semantics](https://docs.docker.com/reference/dockerfile/#adding-local-tar-archives) [Explicit unpack behavior](https://docs.docker.com/reference/dockerfile/#add---unpack)

| Authored control | Expected result with the proposed policy |
| --- | --- |
| `app/Dockerfile:3` | Report extensionless USTAR. Its source is `build-context/content/extensionless`, in the selected context separate from the Dockerfile's directory. |
| `app/Dockerfile:4` | Report directly expressed JSON-form `ADD` of `build-context/content/package.tar`. |
| `empty/Dockerfile:2`, `commented/Dockerfile:2` | Report valid context sources with an empty or comment-only root `.dockerignore`. |
| `app/Dockerfile:5–7` | Plain bytes with `.tar` suffix and a bad header checksum stay quiet. Compressed input remains unresolved in this scope. |
| `app/Dockerfile:9–16` | Variable and wildcard forms, symlink sources and symlink path components, parent navigation, directory and missing files, and explicit `COPY` stay quiet. |
| `app/Dockerfile:19,21` | Explicit no-unpack and cross-stage COPY stay quiet. |
| `ignored/Dockerfile:2`, `ignored-specific/Dockerfile:2` | Remain unresolved with active patterns in the root or Dockerfile-specific ignore file. |
| `ambiguous/Dockerfile:2`, `unselected/Dockerfile:2` | Remain quiet without one selected build context, even where candidate context directories contain a valid archive. |

Dockerfile-specific ignore files take precedence over the context's root `.dockerignore`. A finite initial resolver can handle missing, empty and comment-only applicable files, then defer active patterns and any unresolved precedence. Leave named, external and conflicting context assignments unresolved. Treat contained, anchored path traversal and symlink components conservatively. The analysis proves a local archive source and implicit extraction semantics, independently of whether the full Docker build could succeed. The pin's suffix heuristic and the provider's supported compressed formats remain semantic differences. [Build context and ignore precedence](https://docs.docker.com/build/concepts/context/#dockerignore-files)
