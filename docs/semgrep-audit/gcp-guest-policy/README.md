# Google Compute Engine guest policy fixture audit

The detached source and verified test-built CLI are both `d325497e81517c9d2446851ac2e6eb6a63c921e4`. The binary SHA-256 is `1c8d2d646e9fee3aa6c42fd5c2c00a0adae58e714eb85bbd44c9541ef5cf50b3`. Four pinned definitions at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` supplied five positive and seven clean resource anchors. The receipt retains both pinned content hashes and exact native locations.

| Upstream ID | Positives / clean markers | Exact current behavior | Suggested verdict |
| --- | --- | --- | --- |
| `gcp-compute-shielded-vm` | 3, 12 / 23 | `terraform-gcp-shielded-integrity-monitoring-disabled` reports field line 18 inside the second positive. The first positive omits the block and remains quiet. Supported images have vTPM and integrity monitoring on by default. Secure Boot is a separate option with a different default. | Partial. The lexical positive for omission remains uncovered. Treat current compatible-image defaults as clean and document older or unresolved images. |
| `gcp-compute-template-shielded-vm` | 3 / 14, 23 | Same native ID at field line 9. Empty and partial blocks stay quiet. The YAML matches an explicit `enable_integrity_monitoring = false` and does not require extra Shielded VM settings. The current detector also handles regional templates. | Covered for the authored declaration after reviewing the pinned and modern exact results. |
| `gcp-compute-os-login` | 3 / 14, 25 | `terraform-gcp-instance-disables-os-login` reports metadata line 9. Native likewise reports an explicit canonical `"FALSE"` override in a modern VM. Inherited project metadata remains silent in this rule. Its direct-override report also fires for explicit false on an unsupported Windows guest, which establishes its declaration scope. | Covered for the authored instance declaration. Windows support, project inheritance, and organization enforcement constrain effective-state claims. |
| `gcp-compute-serial-ports` | 3 / 14, 22 | `terraform-gcp-instance-enables-serial-console` reports metadata line 9. The modern explicit canonical `"TRUE"` control is reported. Explicit false, interactive setting missing, logging-only metadata, and computed values stay quiet. | Covered for the authored instance declaration. Project inheritance and a serial-port organization restriction are separate effective-state checks. |

The shipped policy `gcpComputeRequirements.projectOsLogin` independently reports explicit `false` in a matching project metadata map or item. It also reports a full project metadata map missing the OS Login key, including otherwise relevant serial-only maps. The current policy emits nothing when off, scoped to another path, or limited to instances. This check supplies project-declaration evidence without attributing guest inheritance. The exact-head sibling scan leaves the project metadata file unchanged and adds the instance only. It confirms the current native scope remains silent. All baseline reports have zero analysis coverage issues. The unrelated duplicate-code findings reflect mirrored input modules and repeated raw fixture shapes.

## Candidate scopes

Separate opt-in repository requirements can extend the existing scoped native ID `terraform-gcp-compute-requirements` without making the literal detector depend on unknown cloud state.

- `shieldedSecureBoot` covers current Compute instances, global templates and regional templates with proven Shielded-compatible images. The source fixture uses known Debian 12. Explicit false and compatible-image omission warn under an opt-in Secure Boot mandate. Keep computed boot settings and image family compatibility unresolved. VM creation from a template requires separate source-template merge and image proof. Unsigned drivers and other guest software can make Secure Boot unsuitable.
- `shieldedVtpm` covers an explicit vTPM opt-out on a proven compatible resource. Google disables integrity monitoring when vTPM is disabled. Treat explicit integrity opt-out already reported by the unscoped rule as separate, and avoid a second overlapping message when both settings express the same problem. Omitted vTPM and supported service defaults stay quiet.
- `inheritedOsLogin` checks same-module matching project metadata with explicit `FALSE` and no instance override for an OS Login-capable guest. Preserve canonical string and typed boolean controls. Skip Windows, SQL Server, unsupported Linux distributions, missing remote project facts, different or unresolved project identity, computed metadata, and changes masked by special override files. Project `TRUE` and instance `TRUE` stay quiet. Google can reject attempted opt-outs when `compute.requireOsLogin` is enforced.
- `inheritedSerialConsole` checks same-module explicit project `TRUE` with no instance override. Keep explicit instance `FALSE`, noninteractive port logging, another project, and computed settings quiet. The `compute.disableSerialPortAccess` organization policy can disable interactive access despite enabled metadata. Treat an unobserved organization policy as external.

Reuse the typed Terraform scope and metadata parsing and use `module_context::Siblings` for direct project identity and unchanged module inputs. Keep project state outside the snapshot unresolved. Show the selected instance location with related file evidence for the project declaration where support exists. The candidate replay asserts off/on behavior, path and kind filters, inferred kinds, and unchanged sibling lookup. Candidate mode remains unrun pending implementation.

[Shielded VM defaults](https://docs.cloud.google.com/compute/shielded-vm/docs/modifying-shielded-vm) · [Compute image support](https://docs.cloud.google.com/compute/docs/images/os-details) · [Compute instance from template](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_instance_from_template) · [OS Login support](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin) · [OS Login organization policy](https://docs.cloud.google.com/compute/docs/oslogin/manage-oslogin-in-an-org) · [Interactive serial console policy](https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-using-the-serial-console)

```sh
. /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 110 -- \
  python3 /workspace/audit-runtime/gcp-guest-policy-fixtures/replay.py \
  /workspace/audit-runtime/verified-clis/ruby-java-d325497e \
  /workspace/semgrep-rules \
  /workspace/autoreview-gcp-guest-policy-fixtures \
  --receipt /workspace/audit-runtime/gcp-guest-policy-fixtures/baseline.json
```
