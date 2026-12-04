# Python temporary path and permission ownership audit

The detached worktree is at `76d02c6b687af9d86355f464978c8b7f3fc35bd3`. The static CLI is the archived build of `474e7aa0d627b446f0cfdad49def653c3e177052`, with SHA-256 `f7c2d2f49c4a3e52ad741d419e592dd31880f1d8da54313ae043c6cac6f3b5d2`. Replay used exact Semgrep bytes from `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` and 42 annotated supplemental source controls. The fixture bodies were only parsed and analyzed. No application code or fixture file operations ran.

| Upstream definition | Pinned positive lines | Pinned clean lines | Native mapping verdict |
| --- | --- | --- | --- |
| `python/lang/best-practice/hardcoded-tmp-path.yaml` | 3, 9, 27 | 15, 21, 32 | Gap. No equivalent native Python ID. |
| `python/lang/security/audit/insecure-file-permissions.yaml` | 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 37, 39, 49, 57, 62, 68 | 43, 45, 53, 72, 74, 76, 78 | Gap. No equivalent native Python ID. |

The temporary-path pin recognizes literal text beginning with `/tmp`. The prefix can also occur in a different path component. The pin reports reads and does not establish intended ownership. The permission pin includes a numerical threshold and selected `stat` constants or OR-expression shapes. The owner-only control at `0o600` is useful, while `0o644` can be deliberate for a published status file and inappropriate under an explicitly private path policy. `0o606` reaches other users despite falling below the pin’s numerical threshold. The pinned `os.fchmod` call passes a stream object where the API expects a file descriptor. The pinned expression combining a mode bit with `print(...)` is preserved as source evidence and cannot produce an integer mode. `lchmod` has symlink and platform semantics.

## Exact replays

All paths are relative to the staged fixtures. Ranges and related locations appear in `receipt.json`.

| Rule | Policy off | Policy on |
| --- | --- | --- |
| `python-tempfile-mktemp` | `controls/python/comparators.py:5`, import :2 | Same |
| `python-reads-unflushed-named-tempfile` | `controls/python/comparators.py:11`, write :10 | Same |
| `python-open-text-encoding-required` | No hits | `controls/python/comparators.py:25`, `pinned/hardcoded-tmp-path.py:3,9,15,21,27,32`, and `pinned/insecure-file-permissions.py:35` |
| `go-private-path-permissions` | No hits | `controls/go/compare.go:6,18`, for private chmod and creation |
| `java-posix-file-other-write-permission` | `controls/java/OwnerModes.java:14`, JDK imports :2–4 | Same |
| `python-write-to-read-only-file` | No hits | No hits |

The pinned paths have no semantically equivalent native findings. These encoding findings concern text decoding. Java’s automatic rule checks other-user write access for a known script or configuration extension. Public read and group write solely are quiet. Go’s scope requires both source and destination matches. Private owner-only chmod, public chmod, a noncreating descriptor open, and calls outside source scope are all quiet. A config-only policy transition with unchanged existing source had no exact native hits.

The whole-file boundary fixture reported Go at `controls/go/boundary.go:8,16,27` with empty related locations and Python at `controls/python/boundary.py:3,7` with the respective opener at :2 or :6. With `--changed-lines`, Go retained only :27 where the numeric mode changed. The destination-only and creation-flags-only edits were dropped. Python retained :3 because the changed opener contributed the related location. The old issue at :7 was dropped.

## Candidate common proof

1. Record a stable stock filesystem operation, its target, and its effective role as a read, write, creation attempt, permission mutation, or an unresolved operation. Track imported aliases with shadow checks, literal path components and stable joins, and exact local file-descriptor ownership where a tracked `os.open` or stream `fileno` provides it. Limit joins and origins to those that can be proved without guessing user-defined helpers or runtime state.
2. Carry the exact target literal or local origin, mode expression, creation flags, directory or descriptor origin, and import locations that actually contribute. The Go replay shows why anchoring to a mode alone can miss an introducing change in a different argument. Treat runtime ownership, aliases and rebinding conservatively. For example, `mkdir(exist_ok=True)` does not prove the owner or mode of a directory that might have existed before the run.
3. Treat a predictable temporary leaf as a contextual diagnostic. The smallest automatic subset is a bound write or nonexclusive creation at an exact shared-system-temp leaf where the repository establishes the directory role, with per-run owner-only tempfile directories, deliberate public handoffs and reads, other prefixes, and unresolved roots as controls. Recognize `TemporaryDirectory` and `mkstemp` as owned origins. Deliberate exclusive public creation remains a separate contract. [Python tempfile documentation](https://docs.python.org/3.12/library/tempfile.html#tempfile.mkstemp)
4. Require an explicit repository policy for private POSIX paths. Check known group and other bits using the actual mode, including stock `stat` combinations. For `os.open`, mode is used only with creation flags, requested bits are subject to umask or default ACL, and plain `O_CREAT` may open an existing file. Start with explicit bound chmod, and describe any proven creating open as requested mode. Keep unknown path or descriptor ownership, possible existing objects, POSIX-inapplicable branches, and platform-specific symlink operations as explicit controls. [Python os documentation](https://docs.python.org/3.12/library/os.html#os.open) [Linux open(2)](https://man7.org/linux/man-pages/man2/open.2.html) [Linux umask(2)](https://man7.org/linux/man-pages/man2/umask.2.html)

## Verification record

`replay.py` runs five modes with `AUTOREVIEW_FIXTURE_RULE_IDS`, static review, exact requested and reported commits, and checked fixture hashes. A second run matched the first run’s exact IDs, locations, related locations, and analysis coverage. General runs also recorded three unrelated duplicate-code findings. Go-bearing static runs recorded unavailable Golangci-lint and the optional typed source for `go-project-error-result-unobserved`. The config-only comparison had no skipped checks. The Rust-native exact rules above still ran. The final two-pass replay took 7.422 seconds, with 39 zombies before and after, zero child adoptions and a sampled peak of 141 tasks. The worktree had no staged or unstaged changes.
