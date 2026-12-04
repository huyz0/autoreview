# GKE default-pool policy applicability

The pinned GKE metadata-server positive at line 3 still reports the exact
`terraform-gcp-gke-operations-policy` ID with `metadataServer` selected.
The clean resources at lines 21, 45, and 69 stay quiet. The secure-boot pin
leaves removal of the default pool unresolved. Its separate provider-shaped
controls cover applicable retained Standard pools under `secureBoot`.

For Standard releases from `1.36.4-gke.1469000`, GKE permits omitting both
pool blocks along with an omitted or zero initial node count. Both scoped
checks now leave those declarations quiet. A positive count establishes a
retained pool when the removal flag is absent or false. An unresolved count
without either pool block stays quiet at a proved modern minimum. A later
release control exercises numeric version comparison. Autopilot, deliberate
pool removal, separate pools, policy-off and excluded scope exercise the
same shared applicability boundary. An unspecified launch version retains
the historical Standard default-pool assumption. [GKE node pool settings](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/configuration-overview#node_pool_settings_standard_clusters_only) · [Google provider cluster schema](https://github.com/hashicorp/terraform-provider-google/blob/main/website/docs/r/container_cluster.html.markdown)

Explicit `GCE_METADATA` still reports through the unconditional Compute
metadata detector and through a selected metadata policy. An unchanged
owner and missing mode on a separate pool still need deployment history
to distinguish a newly created pool from an existing pool. The older
Compute Engine v0.1 and v1beta1 endpoints were shut down in September 2020.
The raw legacy endpoint fixture's line 3 also matches the *separate* scoped
Workload Identity check. That match supplies no evidence about the retired
endpoint. [GKE Workload Identity Federation](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/workload-identity) · [Metadata endpoint retirement](https://docs.cloud.google.com/compute/docs/deprecations/v0.1-v1beta1-metadata-server) · [Provider v4 metadata compatibility](https://github.com/hashicorp/terraform-provider-google/blob/main/website/docs/guides/version_4_upgrade.html.markdown#node_configworkload_metadata_confignode_metadata-is-now-removed)

Replay four byte-identical pinned definitions and 43 authored control files
over ten static reviews. Candidate mode expects four fewer retained-pool
findings under each selected policy and checks all remaining exact results.
The replay validates the candidate checkout and stores the test-built CLI
digest, pinned hashes, fixture commits and exact locations in its receipt.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 docs/semgrep-audit/gke-default-pool/replay.py \
  "$test_built_cli" "$semgrep_checkout" "$detector_checkout" \
  --candidate "$detector_commit" --no-default-fixed --receipt gke-default-pool.json
```
