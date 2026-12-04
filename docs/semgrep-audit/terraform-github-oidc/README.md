# Terraform GitHub OIDC trust policy

The upstream definition and fixture are pinned to `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The annotated statement at line 24 has no subject condition. The statement at line 3 limits subjects to one repository. The archived `8fa137b4` CLI reports neither with a mapped native ID. Its existing wildcard-principal detector reports the independent AWS-principal calibration at line 7.

`terraform-aws-github-oidc-unrestricted-subject` checks a typed `aws_iam_policy_document` statement giving the GitHub Actions OIDC provider `sts:AssumeRoleWithWebIdentity`. It recognizes an explicit account number or a standard `aws_caller_identity` account reference. It distinguishes an STS audience from a repository restriction and considers repeated subject conditions together. The findings describe the local statement. Current IAM creation and update requirements, deployed policy attachments and the effect of separate statements are outside the source proof.

Authored fixtures cover an absent subject, an audience-only statement, an unrestricted subject pattern and JSON policy syntax. Fixed-repository and organization-specific subjects, a second restricting subject, independent conditions, other actions and providers, dynamic conditions, and source or override documents exercise the conservative boundary. The replay runs static review only and makes no IAM or provider calls.

```sh
python3 docs/semgrep-audit/terraform-github-oidc/replay.py "$CLI" "$SEMGREP_CHECKOUT" \
  --candidate-sha "$CHECKPOINT"
```
