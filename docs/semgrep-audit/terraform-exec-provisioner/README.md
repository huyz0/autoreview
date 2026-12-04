# Terraform exec provisioner policy

The pinned definition `terraform/aws/security/aws-provisioner-exec.yaml` matches a `local-exec` or `remote-exec` provisioner in an `aws_instance`, regardless of its command. This is the only provisioner definition found in the pinned Terraform rule set. Its raw positive is a remote provisioner at line 9. Replay verified the raw hashes at Semgrep commit `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, then replaced only the two original command literals at lines 11 and 12 with inert markers before staging the line-preserving derivative. This retains the exact provisioner anchor and the other configuration, including the duplicate raw resource addresses. The original command bytes were never staged. Terraform and all provisioner commands were left unexecuted, and no fixture hosts were contacted.

## Exact archived behavior

The archived CLI was `apex-jsp-734771a8`, from `734771a886cc141dc84ccac5d4f0ee25d8a58fad` with SHA-256 `20d66ef59d95c131200976986149938207db5389d39d69b4114673f6fde78552`. It reported zero exec-provisioner findings when all opt-in policies were disabled and when the unrelated supported RDS policy was enabled. The two successful reports had zero coverage issues. The archive rejects `artifactChecks.terraformPolicies.execProvisioners` as an unknown field before writing a report, so it cannot supply an enabled-policy result for this mapping. The full run took 1.180 seconds, with zero adopted processes and 41 zombies both before and after.

The archived `terraform-aws-ec2-optional-imds-token` reported the metadata settings at `pinned/structural.tf:32` and `:64` in both supported configurations. The exact `terraform-aws-rds-multi-az-required` calibration reported `controls/selected/root/calibration.tf:8` only when its existing policy selected that path. These findings establish independent native AWS and policy execution.

## Proposed applicability

The proposed `terraform-exec-provisioner-disallowed` check would use `artifactChecks.terraformPolicies.execProvisioners` with `paths`, `resourceTypes`, and `checks` per scope. For this mapping, the test selects the managed `aws_instance` type and the known `localExec` and/or `remoteExec` kinds. Detection would anchor each selected direct provisioner block on the resource declared in that file. The command text is irrelevant to the repository policy. The `local-exec` provisioner runs where Terraform is invoked, and `remote-exec` runs on a connected resource. Default creation, destroy-time execution, and an on-failure setting affect execution, while the control still declares an exec provisioner. [Terraform provisioners](https://developer.hashicorp.com/terraform/language/provisioners) [Terraform managed resources](https://developer.hashicorp.com/terraform/language/resources/syntax)

| HCL replay path | Expected opt-in findings | Clean controls |
| --- | --- | --- |
| `pinned/structural.tf` | 9, command-sanitized remote provisioner | The companion resource has no provisioner. |
| `controls/selected/root/main.tf` | 10 local, 15 remote, 45 destroy-time local | 25 file transfer kind, 56 unselected `terraform_data`, 72 output object. Local module calls and their input values also stay quiet. |
| `controls/selected/local-only/main.tf` | 10 local | 15 remote kind outside this scope. |
| `controls/modules/enforced/main.tf` | 17 local | The declaration is selected by its own source path. |
| `controls/modules/approved/main.tf` | None | 17 uses the same inert command and resource type in a reviewed path excluded from the scope, even though a selected root calls the module. |

The Terraform JSON fixture includes the documented ordered array of single-label provisioner objects. Its local, file, and remote entries are at lines 8, 9, and 10. JSON is excluded from the draft HCL-only scope and is available for a separate selected replay when the parser proves each label and source span. Alternate hosting resources can be selected explicitly. This fixture audit did not run Terraform validation or establish deployed behavior. [Terraform JSON block labels](https://developer.hashicorp.com/terraform/language/syntax/json#nested-block-mapping) [Terraform data resource](https://developer.hashicorp.com/terraform/language/resources/terraform-data)

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 58 -- \
  python3 docs/semgrep-audit/terraform-exec-provisioner/replay.py \
  /workspace/audit-runtime/verified-clis/apex-jsp-734771a8 \
  /workspace/semgrep-rules --receipt "$RECEIPT"
```

Pass a candidate binary and append `--candidate-sha "$CLI_SHA256"` to assert the six exact HCL finding locations under the proposed configuration.
