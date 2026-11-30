# Fix and replay two Go correctness rules

## Copy into a newly declared nil slice

[`go-copy-into-nil-slice`](../crates/core/rules-builtin/go/correctness/go-copy-into-nil-slice.yml)
flags a slice declaration without an initializer when the next statement
copies into that slice. The destination has length zero, so `copy` copies
zero elements. If this function is meant to return a copy of the source,
allocate the destination at the source's length before calling `copy`.
When preserving the distinction between a nil and an empty slice matters,
use `slices.Clone` on Go 1.21 or later.

```diff
-var dst []byte
+dst := make([]byte, len(src))
 copy(dst, src)
 return dst
```

## Check the filepath.Walk callback error

[`go-walk-ignored-callback-error`](../crates/core/rules-builtin/go/correctness/go-walk-ignored-callback-error.yml)
flags an inline `filepath.Walk` callback when a top-level `if` calls a
`FileInfo` method before referencing the callback error or guarding
`FileInfo` against nil. `filepath.Walk` can supply nil `FileInfo` on an error.
Handle the callback error before accessing the file metadata. Returning that
error stops the walk and propagates the failure to the caller.

```go
return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
	if err != nil {
		return err
	}
	if info.IsDir() && path != root {
		return filepath.SkipDir
	}
	return nil
})
```

Both checks ship as built-in ast-grep rules. See the
[rule settings guide](rule-settings.md) for pack trust, pattern settings, and
the scope of per-project overrides.

## Historical cases

The replay used complete files from each pinned Git revision. Each rule found
both pre-fix positives and cleared after both fixes. Both revisions of each
independent control stayed clear.

| Rule | Case | Before | After | File | Expected lines before / after |
| --- | --- | --- | --- | --- | --- |
| Slice copy | Kubernetes #6197, discovery | [base](https://github.com/kubernetes/kubernetes/commit/acd67ebea0bd189bb6d12fa8342eabaaf19c9ab9) | [head](https://github.com/kubernetes/kubernetes/commit/9ed87612d07f75143ac96ad90ff1ff68f13a2c67) | `pkg/kubelet/dockertools/fake_docker_client.go` | 74 / none |
| Slice copy | DumboDB #209, independent positive | [base](https://github.com/dolthub/dumbodb/commit/cf5b44fa03ac0d7507ff21675dc7b46c122b986b) | [head](https://github.com/dolthub/dumbodb/commit/4775e746b5a7b0e6241077d0a2555c75461fb2d9) | `internal/backends/dolt/merge_conflict.go` | 701 / none |
| Slice copy | go-cron #497, allocated destination | [base](https://github.com/netresearch/go-cron/commit/327fd12a038f752578fb7cd7088408f2f23cada7) | [head](https://github.com/netresearch/go-cron/commit/26c6c7b60356e6b449efdbf4352242ba888fbfba) | `cron.go` | none / none |
| Walk callback | Kubernetes #30402, discovery | [base](https://github.com/kubernetes/kubernetes/commit/b159e29da2fbd9b578597fb9306971ec3ce965ad) | [head](https://github.com/kubernetes/kubernetes/commit/342aac2ffdcafbea1a10e524d8a83dcc8b32cef8) | `pkg/util/procfs/procfs.go` | 67 / none |
| Walk callback | Argo pkg #689, independent positive | [base](https://github.com/argoproj/pkg/commit/88bae100fbf679fa6a18e73c348ba223bf44dbb6) | [head](https://github.com/argoproj/pkg/commit/42ec18a0638911de9d98b8faaabf2decfdf883cd) | `s3/s3.go` | 255 / none |
| Walk callback | Innominatus AI SDK #54, callback with an early error check | [base](https://github.com/philipsahli/innominatus-ai-sdk/commit/185ae5e62e9393040e54aacba6f0aeab71e70dd7) | [head](https://github.com/philipsahli/innominatus-ai-sdk/commit/3b11b6c6e3870fe9c604a96be2cd7aabb397ff5b) | `pkg/platformai/codemapping/analyzer.go` | none / none |

To repeat the replay, build AutoReview with these rules and put ast-grep on
`PATH`. In a checkout containing the pinned commits, label the file and lines
for that repository in a [replay suite](autoreview-directory-layout.md#replayyaml).
Run `autoreview rules replay --suite PATH_TO_SUITE` from the checkout root.
