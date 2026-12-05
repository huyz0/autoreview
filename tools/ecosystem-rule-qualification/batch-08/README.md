# Batch 08 qualification

Run with Go 1.27.4 and golangci-lint 2.15.0 in an independent scratch directory.
The dependencies and their checksums are pinned in the module fixture.

Start Redis 7.4.5 on a temporary loopback port and set `REDIS_ADDRESS` to its
host and port. The verified image is
`redis:7.4.5-alpine@sha256:bb186d083732f669da90be8b0f975a37812b15e913465bb14d845db72a4e3e08`.
Set `KUBEBUILDER_ASSETS` to the unpacked Kubernetes 1.32.0 envtest binaries.
Verify the archive hash against the release index. The fixture owns and closes
the local Kubernetes control plane. The S3 and SQS probes use loopback servers
with deterministic AWS protocol responses.

[Kubernetes envtest release index](https://github.com/kubernetes-sigs/controller-tools/blob/HEAD/envtest-releases.yaml) · [Kubernetes 1.32.0 binaries](https://github.com/kubernetes-sigs/controller-tools/releases/tag/envtest-v1.32.0)

```sh
cp "$FIXTURES/go.mod.fixture" go.mod
cp "$FIXTURES/go.sum.fixture" go.sum
for fixture in "$FIXTURES"/*_test.go.fixture; do
  cp "$fixture" "$(basename "$fixture" .fixture)"
done
GIN_MODE=release go test -mod=readonly -count=1 -v ./...
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...
```
