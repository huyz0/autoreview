# Direct root Semgrepignore exclusions

The pinned `generic/ci/audit/changed-semgrepignore.yaml#changed-semgrepignore` rule selects `.semgrepignore` and matches line text, with exclusions for comments and empty content. Its YAML defines no Git merge-base comparison or pattern classification. The pinned directory contains the definition and no companion fixture. This replay uses synthetic committed snapshots and the test-built AutoReview CLI from `f3aaca50971b76ea01b8c642a1abfe4b6e5781c8`. [Pinned definition](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/generic/ci/audit/changed-semgrepignore.yaml)

Semgrepignore v2 uses Gitignore pattern syntax. Empty lines and comments do not exclude paths. An unescaped leading `!` negates a pattern. A backslash lets a leading hash, bang or colon participate in a literal pattern. Unescaped trailing spaces are ignored. A `:include` directive loads another file, so the directive itself is distinct from a direct path pattern. Version 2 consults nested project ignore files. Version 1 reads the file in its working directory and does not support negation. File selection also depends on the working directory, defaults and other targeting inputs. [Semgrepignore v2 reference](https://docs.semgrep.dev/semgrepignore-v2-reference) · [Semgrep ignore syntax and directives](https://docs.semgrep.dev/ignoring-files-folders-code#define-ignored-files-and-folders-in-semgrepignore) · [Gitignore pattern format](https://git-scm.com/docs/gitignore#_pattern_format)

## Candidate contract

The proposed `semgrep-ignore-exclusion-added` rule reports the first occurrence of each newly declared direct exclusion at the exact tracked repository root path `.semgrepignore`. Compare normalized direct declarations at the Git merge base and reviewed head, preserving the head line number. The rule describes declaration changes. Effective Semgrep target selection would require evaluating order, negations, inheritance, defaults, includes, scan roots and CLI options.

| Commit pair | Expected candidate anchors | Control |
| --- | --- | --- |
| `root_delta` | 9, 10, 12, 13, 14 and 15 | New direct literal, glob, escaped leading hash, bang and colon, and a literal hash inside a path. |
| `root_delta` remaining changes | Quiet | Comments, blank lines, whitespace, a negation, an include directive, preexisting patterns, deleted patterns and a duplicate of line 9. The included file itself also changes. |
| `new_root` | 2 and 3 | The merge base has no root file. The head adds a tracked CRLF file with two direct declarations. |
| `only_moved` | Quiet | Reordering an exclusion and its negation can change actual targeting while leaving the set of direct declarations unchanged. |
| `deleted_entry`, `deleted_root` | Quiet | Removing a direct entry or its entire root file adds no declaration. |
| `off_root_only` | Quiet | The root stays unchanged. The feature changes an included file, adds a nested ignore file and updates unrelated paths. The root-only audit has a narrower boundary than Semgrepignore v2 targeting. |
| `diverged_target` | 2 | Both branches contain the same addition. The runner computes the earlier common ancestor and passes that exact base to AutoReview. |

All seven archived runs produced zero findings and zero coverage skips with the exact proposed selector. The receipt contains the merge base, target tip, reviewed head and root blob digest for every case. It verifies the committed diff against the archived CLI without running a Semgrep target-selection probe.

## Replay

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/semgrepignore-root-diff/replay.py \
    /workspace/audit-runtime/verified-clis/s3-flask-spring-focused-f3aaca50 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/semgrepignore-root-diff/baseline.json
~~~

Pass a test-built candidate CLI and its full source SHA using `--candidate-commit` to assert the nine expected findings and emit a separate receipt.
