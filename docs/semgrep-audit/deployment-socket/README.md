# Docker socket declarations and deployment bindings

The exact baseline used AutoReview archive `oidc-servlet-sql-rust-e9f44218` from `e9f442180a58e6a2d016c138aa1f057f3240bb2f`, SHA-256 `8fe0a5730e45eb12fcc421e8b260cc801b003a16584349984473c89980050ea1`. Three raw fixtures and definitions came byte-for-byte from `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The raw Compose file was staged under a recognized `compose.yaml` filename. Both scans completed statically in 2.128 seconds, with no coverage issues or adopted children and 41 existing zombies before and after. Images, manifests, and container commands were never executed.

| Pinned definition | Exact archived behavior |
| --- | --- |
| `yaml/kubernetes/security/exposing-docker-socket-hostpath.yaml` | Zero raw hits on its one positive. The pinned Pod does have a container mount joined by name to its source. The source declares `hostPath.type: File` at line 16. Changing just that value to `Socket` produced `kubernetes-host-docker-socket` at mount line 10, with related mount name, volume name, type, and path at lines 11, 13, 16, and 17. |
| `yaml/docker-compose/security/exposing-docker-socket-volume.yaml` | `docker-compose-host-docker-socket` reported 16 of 41 marked services, at source lines 14, 19, 26, 33, 38, 45, 52, 57, 64, 71, 76, 83, 246, 256, 261, and 266. All three annotated clean services stayed quiet. The other marked blocks are target-only declarations or omit explicit long-syntax bind type or target evidence. |
| `dockerfile/security/dockerd-socket-mount.yaml` | Zero socket findings on the raw `VOLUME` at line 6 and its clean control. `dockerfile-base-image-latest-tag` at line 1 confirms the raw Dockerfile was analyzed. |

The native Kubernetes check correctly recognizes the typed Deployment container at `controls/kube/workloads.yaml:20` and the nested CronJob init container using the conventional rootless socket at line 45. The unmounted socket, unrelated volume using a socket-looking destination, wrong `File` type, and unrecognized API group stay quiet. The Kubernetes documentation distinguishes `File` from `Socket` and defines a mount's `subPath` relative to its sourced volume. A socket selected as a direct subpath of a host directory is a separate path derivation the archive does not make. [Kubernetes volumes](https://kubernetes.io/docs/concepts/storage/volumes/#hostpath) [Kubernetes subPath](https://kubernetes.io/docs/concepts/storage/volumes/#using-subpath) [Docker rootless socket path](https://docs.docker.com/engine/security/rootless/tips/)

Candidate replay expects `kubernetes-host-docker-socket` on the typed Job mount at `controls/kube/socket-subpath.yaml:18`, with mount-name, subpath, and host-source evidence at lines 16, 19, and 40. It also expects a Pod finding at `controls/kube/workloads.yaml:101` with the corresponding evidence at lines 99, 102, and 106. Each positive joins the literal `docker.sock` to a `Directory` hostPath at `/run` or `/var/run`. A different filename or parent directory, a `File` or `Socket` source type used with the projection, a directory-only mount, and an environment-derived `subPathExpr` remain quiet. The expanded packet passed the archived replay in 2.227 seconds with the same archived findings and no coverage issues or adopted children.

The two authored Compose host binds report at `controls/compose/compose.yaml:6` and `:12`. Target-only, ordinary named or unrelated sources, and interpolated paths stay quiet. A Dockerfile can designate container-side volume mount points and cannot establish a host source. An actual bind must be proved from deployment configuration. [Compose volumes](https://docs.docker.com/reference/compose-file/services/#volumes) [Dockerfile VOLUME](https://docs.docker.com/reference/dockerfile/#volume)

Kubernetes and Compose socket findings are automatic. Toggling the independent read-only-root policy leaves their findings unchanged. The policy-on scan reports `kubernetes-read-only-root-filesystem-policy` only at `controls/policy-on/workload.yaml:11`. Policy-off and the identical file outside the selected path stay quiet for that policy.

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 58 -- \
  python3 docs/semgrep-audit/deployment-socket/replay.py \
  /workspace/audit-runtime/verified-clis/oidc-servlet-sql-rust-e9f44218 \
  /workspace/semgrep-rules --receipt "$RECEIPT"
```

Supply a candidate CLI and append `--candidate-sha "$CLI_SHA256"` to require the two projected-socket findings and their source anchors.
