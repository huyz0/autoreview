# Terraform S3 Object Lock ownership

This fixture-only tranche covers `terraform/aws/best-practice/aws-s3-object-lock-not-enabled.yaml` at pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The raw fixture has positives at lines 23 and 32, clean declarations at 3 and 12, and an unannotated default at 43. The source base is `ab903af73dfac592379701712589822641fc90e0`. The replay uses the archived test-built CLI `sdk-credential-focused-50b0036d` at `50b0036dbfa8da238c50aed650d98705dc0b58ab`, with SHA-256 `8addae111c2005515bb9e1d068fa4ae5513fb940b1ad6e314da27bf03ce12c37`. The source comparison shows unchanged S3 versioning behavior between those commits.

Seven static archive cases replay the exact pinned fixture and 146 current-schema HCL/JSON controls without coverage skips. The native archive has no Object Lock requirement and reports no finding for the pin. The independent `terraform-aws-s3-bucket-versioning-not-enabled` reports the intentionally suspended versioning controls at `prod/versioning-calibration/versioning.tf:4` and `dev/versioning-calibration/versioning.tf:4` only when its separate boolean policy is on. The replay took 5.584 seconds. The supervisor reaped 13 children and persistent zombies stayed at 41. No Terraform plan, apply, cloud deployment, or service access occurred.

## Schema and service boundaries

Current `aws_s3_bucket` exposes an optional, computed top-level Boolean `object_lock_enabled`. It accepts `true` and `false`. The AWS provider will enable Object Lock without replacement where supported. Reversing an enabled configuration requires replacing the physical bucket because AWS does not allow disabling Object Lock on an existing locked bucket. Bucket creation with Object Lock enables versioning automatically. Omission and null can reflect imported state or another writer, and provide no static proof of disabled Object Lock. [AWS provider bucket schema](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket) [Provider implementation](https://github.com/hashicorp/terraform-provider-aws/blob/main/internal/service/s3/bucket.go) [AWS Object Lock configuration](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html)

The deprecated `object_lock_configuration` block owns the full Object Lock configuration when used, with a documented inline `object_lock_enabled` enum of only `Enabled`. The upstream fixture uses `Disabled` in a block and an object attribute. Those legacy syntax cases cannot prove a supported modern disablement. The standalone `aws_s3_bucket_object_lock_configuration` also accepts only `Enabled` and defaults to it. The standalone resource can enable Object Lock on an existing general-purpose bucket after versioning is enabled. The explicit `depends_on` in those controls orders versioning before the lock request. Top-level bucket `true` can coexist with the standalone resource that supplies default retention. Mixing the deprecated inline configuration owner with a standalone configuration causes overlapping ownership. [Provider legacy inline guidance](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket#object_lock_configuration) [Provider standalone configuration](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_object_lock_configuration)

Object Lock capability, bucket default retention, and retention or legal hold on a particular object version are separate assertions. A standalone resource without a `rule` can enable Object Lock without proving default retention. A bucket default protects qualifying object versions placed after it is configured, and object-level retention can use different settings. The proposed rule says no more than the selected declaration explicitly disables the capability. AWS does not support Object Lock for directory buckets. [AWS object retention](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) [Directory-bucket API restriction](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLockConfiguration.html) [AWS provider directory bucket](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_directory_bucket)

## Proposed scoped check

Use `terraform-aws-s3-bucket-object-lock-required` with `artifactChecks.terraformPolicies.awsS3ObjectLock` to select relevant `aws_s3_bucket` declarations by owner path and kind. Report only explicit typed `false` on a uniquely declared singleton bucket with no competing Object Lock declaration. Point at the Boolean field and relate the bucket declaration. Direct sibling references through `aws_s3_bucket.<label>.id` and `.bucket` and Terraform JSON interpolation need owner resolution across changed and unchanged files. Exact literal names require separately known scope and identity. An unproven Terraform alias, external or computed target, possible or actual same-owner writer, duplicate declaration or ownership, overriding file, or delegated lifecycle keeps the first proof quiet. A definitely unrelated writer for another bucket in the same module stays independent. An identically named Terraform label in a different module also stays independent.

| Policy-selected control | Expected exact location | Expected bucket evidence |
| --- | --- | --- |
| `prod/explicit-false/bucket.tf` | 3 | 1 |
| `prod/explicit-false-json/bucket.tf.json` | 6 | 4 |
| `prod/explicit-false-versioning-enabled/bucket.tf` | 3 | 1 |
| `prod/explicit-false-different-owner/bucket.tf` | 3 | 1 |
| `prod/explicit-false-other-module/bucket.tf` | 3 | 1 |
| `prod/explicit-false-tags-delegated/bucket.tf` | 3 | 1 |

An unchanged definite HCL or JSON writer suppresses the finding when the bucket changes. An unchanged computed writer or override also suppresses it. The same bucket change still reports at `bucket.tf:3` when the unchanged writer definitely targets a different account-owned bucket. Policy off, excluded owner kinds or paths, and selecting only the standalone path stay quiet. An approved provider region, retention rule, destructive replacement behavior, or established live state requires separate evidence for a deployment.

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 58 -- \
  python3 docs/semgrep-audit/s3-object-lock/replay_lock.py \
  /workspace/audit-runtime/verified-clis/sdk-credential-focused-50b0036d \
  /workspace/semgrep-rules "$CHECKPOINT_WORKTREE" \
  --checkpoint "$CHECKPOINT_SHA" --receipt "$RECEIPT"
```

Use the exact test-built integrated CLI with `--candidate` to verify the proposed findings and related bucket evidence.
