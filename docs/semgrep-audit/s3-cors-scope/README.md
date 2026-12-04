# S3 wildcard CORS origin policy

The pinned `all-origins-allowed` definition at `terraform/lang/security/s3-cors-all-origins.yaml` matches a lexical `allowed_origins = ["*"]` inside a `cors_rule` block. Its raw positive is at line 23 and the clean control is at line 9. Both raw rules use wildcard request headers and identical PUT and POST methods. The raw inputs were replayed byte-for-byte from Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`.

## Exact archived baseline

The fixture checkout is based on `7caccda446f9b0ee4ffdc66176bff89306ab1809`. The archived CLI is `c-csharp-cloud-sql-focused-cf0ef153` from `cf0ef153b2969573f8a5dec3d0dafcab19bda86e` with SHA-256 `4d7ed5a33a092d856559b7a2f068dd358729f081874681abeac6cba7d23e5998`. Neither the no-policy run nor the unrelated-policy run emitted a CORS finding. The Object Lock calibration emitted `terraform-aws-s3-bucket-object-lock-required` at `controls/calibration/owner.tf:3` only when selected. The archived CLI rejected the proposed `s3RestrictedCorsOrigins` enum before writing a report. Both supported runs reported zero coverage issues. The final supervised three-case replay took 5.228 seconds with zero adopted processes and 41 zombies before and after. All checks were static.

## Candidate boundary

The proposed `s3RestrictedCorsOrigins` check in `artifactChecks.terraformPolicies.awsServiceRequirements` applies to selected `aws_s3_bucket` and `aws_s3_bucket_cors_configuration` declarations. Select the declaration's own file and resource type. Anchor the first `allowed_origins` declaration with an exact literal `*` list entry per resource, including a mixed literal list. A computed bucket target can still have a proven wildcard CORS declaration. Computed origin lists remain unresolved. Explicit approval is represented by excluding the declaration from the configured paths.

| Expected candidate finding | Evidence |
| --- | --- |
| `pinned/legacy.tf:23` | Raw inline rule. |
| `controls/selected/inline.tf:8` | Legacy inline wildcard on GET. |
| `controls/selected/standalone.tf:22` | First wildcard in a multi-rule standalone resource, in a list with a restricted literal. The later wildcard at line 29 has the same declaration owner. |
| `controls/selected/standalone.tf:39` | Literal wildcard under a selected standalone declaration with a computed target bucket. |
| `controls/selected/writer.tf.json:9` | JSON representation of a standalone wildcard rule. |

Wildcard headers, allowed methods, metadata tags, and a partial origin wildcard like `https://*.example.invalid` leave this predicate quiet. The selected writer at line 22 is applicable despite its owner's file being excluded. The approved standalone writer stays quiet because its own file is excluded even though its bucket owner's file is selected. The bucket-only scope excludes the standalone writer type in `controls/selected/bucket-only.tf`.

AWS applies CORS origin, method, and header matching independently of bucket authorization. S3 can accept a partial origin wildcard and still restrict the matching domains. The provider distinguishes legacy inline rules from the current standalone resource and documents a single CORS configuration per bucket. This policy detects declared origin behavior. Terraform state, competing writers, deployed ACLs and policies, preflight rule ordering, authorization, and public reachability require separate evidence. [AWS CORS rules](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManageCorsUsing.html) [AWS CORS and authorization](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cors.html) [Legacy inline provider schema](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket#cors_rule) [Standalone provider schema](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_cors_configuration)

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 58 -- \
  python3 docs/semgrep-audit/s3-cors-scope/replay.py \
  /workspace/audit-runtime/verified-clis/c-csharp-cloud-sql-focused-cf0ef153 \
  /workspace/semgrep-rules --receipt "$RECEIPT"
```

Supply the candidate CLI instead of the archive and append `--candidate-sha "$CLI_SHA256"` to assert the five exact `terraform-aws-service-requirements` findings.
