# AWS CDK bucket encryption and CodeBuild badge policies

Run the static replay with a built AutoReview CLI and the pinned Semgrep rules checkout.

```sh
python3 docs/semgrep-audit/aws-cdk-property-policy/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

The replay uses one CLI with both policies disabled and with
`artifactChecks.awsCdkBucketExplicitEncryptionPaths` and
`artifactChecks.awsCdkCodebuildNoBadgePaths` selecting the fixtures. It checks
the exact findings in the pinned fixtures and independent CDK v2 controls,
including an out-of-scope copy of the selected controls. The receipt records
when typed-promise verification is unavailable. That check is independent of
the two CDK property rules.

The S3 policy identifies bound `Bucket` constructors with no explicit
encryption mode or key and constructors that select the stock
`BucketEncryption.UNENCRYPTED` member. It verifies the three omitted-option
upstream positives. Three upstream positives reference `UNMANAGED`, which
is absent from the stock enum. The receipt preserves those unmapped lines.
Unresolved options and deployed bucket state are outside the static check.
[CDK v1 bucket encryption enum](https://github.com/aws/aws-cdk/blob/v1.204.0/packages/@aws-cdk/aws-s3/lib/bucket.ts#L2178)

The CodeBuild policy identifies `badge: true` on bound projects. It checks
the three pinned badge positives and leaves the pinned clean cases quiet.
The existing build visibility check remains separately applicable. Values
that cannot be proven from the effective options remain unresolved.

[Exact findings and fixture hashes](candidate.json)
