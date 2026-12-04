# Terraform IAM sensitive action declarations

This fixture packet covers two Semgrep definitions at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. Both can reuse a predicate for selected identity policy declarations containing an unconditional Allow, a configured literal action, and a literal all-resources component. The replay constructs no effective policy and makes no AWS requests.

| Pinned definition and ID | Raw positive anchors | Proposed first verified action |
| --- | --- | --- |
| `terraform/lang/security/iam/no-iam-creds-exposure.yaml`, `no-iam-creds-exposure` | 42, 62, 93 | `ec2:GetPasswordData` at line 62 |
| `terraform/lang/security/iam/no-iam-data-exfiltration.yaml`, `no-iam-data-exfiltration` | 46, 57 | `secretsmanager:GetSecretValue` at line 46 |

The raw Terraform and YAML bytes come directly from the pinned Git commit. Some raw samples repeat Terraform policy names or use illustrative resource text. The authored controls use independent actions and explicit appropriately shaped identity-policy declarations. [Credential definition](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/terraform/lang/security/iam/no-iam-creds-exposure.yaml) [Data-read definition](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/terraform/lang/security/iam/no-iam-data-exfiltration.yaml)

## Static baseline

The CLI from `1ee5973ce1f1e25e0c1a858b6a289de76ea7bf9b` has SHA-256 `caae90a35b578397c342d951550b3f213ec55a5431af0380c5248c5849bb714b`. All-native and exact-selected policy-off runs reported zero mapped findings and zero coverage skips. Existing IDs `terraform-aws-iam-unrestricted-allow`, `terraform-aws-iam-wildcard-action` and `terraform-aws-iam-passrole-wildcard-resource` each fired on their independent calibration at lines 4, 12 and 20 respectively. Some raw fixtures also produced duplicate-code findings. Both archived policy-on attempts rejected the proposed new config field during validation, before producing a report. The supervised matrix took 1.924 seconds and observed 41 zombies before and after, with zero adopted children.

```sh
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/aws-iam-sensitive-actions/replay.py \
  /workspace/audit-runtime/verified-clis/openapi-operation-focused-1ee5973c \
  /workspace/semgrep-rules --receipt /tmp/aws-iam-sensitive-actions-baseline.json
```

Provide `--candidate-sha256 <binary-sha256>` and the exact newer binary to assert policy-off silence and policy-on anchors under `terraform-aws-iam-sensitive-action-unrestricted`. The on mode selects `artifactChecks.terraformPolicies.awsIamSensitiveActions` with `paths: ["policies/**"]` and `actions: ["ec2:GetPasswordData", "secretsmanager:GetSecretValue"]`. An identical set of authored controls lives at unselected `approved/`.

The [candidate receipt](candidate.json) records seven exact findings with their declaration references in both policy-on runs, zero mapped findings in both policy-off runs, and zero skipped checks across the matrix.

## Scope and semantic boundaries

The AWS Service Authorization Reference lists instance-level resource support for `ec2:GetPasswordData` and secret-level support for `secretsmanager:GetSecretValue`. Both can be restricted to a resource ARN. AWS action matching is case-insensitive, so the authored role-policy fixture uses mixed case to test normalization. A resource-anchored policy or a condition may bound the declaration and stays quiet in this initial unconditional check. Resource policies require different semantics. Their attached resource can define scope even when their serialized Resource spelling is `*`. [EC2 authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html) [Secrets Manager authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_secretsmanager.html) [IAM Action element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html) [Secrets Manager resource policies](https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_resource-policies.html)

| Authored control | Expected candidate behavior |
| --- | --- |
| `identity.tf:20` | Report the mixed-case action in a complete inline role-policy document. |
| `identity.tf:29,37` | Report the directly authored provider document on line 29 once. Its linked same-module consumer on line 37 adds no second finding. |
| `identity.tf:45,46` | Report the unattached managed policy's Allow on line 45. The sibling Deny stays quiet as a declaration. |
| `identity.tf:54` | Report the standalone selected provider document even without an attachment. |
| `clean.tf:19–29` | Preserve scoped ARNs, present Condition, Deny, different exact actions, service wildcard, computed fields and complementary selector forms as quiet. |
| `clean.tf:39,47` | Preserve an override-bearing document and an external policy reference as unresolved. |
| `clean.tf:55` | Report the complete inline declaration despite a computed attachment. Whether that identity receives the policy remains unresolved. |
| `clean.tf:66,75` | Preserve the Secrets Manager resource policy and a provider document containing a principal as non-applicable to the identity policy check. |
| `literal.tf.json:6` | Preserve a static serialized JSON string as unresolved until the reader can prove duplicate keys and Condition handling. |

An effective permission conclusion would require the applicable identity and resource policies, attachment scope, permission boundaries, organizational controls and other evaluation inputs. An explicit Deny can override the authored Allow. A provider policy document can merge later inputs or replace statements by SID, which keeps external overrides outside this predicate. [AWS evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) [Terraform policy document composition](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document)

The raw `sts:GetSessionToken` marker is outside this predicate. AWS says the operation requires no permissions and authentication operations cannot be controlled by an IAM policy. The raw `chime:CreateApiKey` marker refers to the Amazon Chime account SCIM operation, whose authorization table has no resource type. AWS ended support for Amazon Chime on February 20, 2026; the Chime SDK is a separate service. Other actions, such as `ecr:GetAuthorizationToken`, still legitimately require a wildcard Resource because they have no resource-level support. The raw `ssm:*` marker needs a service-wildcard policy rather than an exact action match. The three unselected `no-iam-*` privilege and resource-policy families have different action and scope requirements. [STS authentication operation](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html) [Chime authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonchime.html) [Amazon Chime end of support](https://docs.aws.amazon.com/chime/latest/ag/what-is-chime.html) [ECR authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecr.html) [IAM Resource element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html)
