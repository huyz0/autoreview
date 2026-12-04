# AWS Auto Scaling group tag policy

The pinned `missing-aws-autoscaling-tags` rule reports the group at line 52 and exempts groups with an explicit `tag` block or a `tags = concat(...)` expression. The archived `734771a8` CLI has no corresponding native finding. The checked policy selects `foo` for the pinned path, `Owner` for the production fixtures, and `CostCenter` for the overlapping JSON scope.

The candidate checks exact tag keys in selected group declarations. An explicit tag key can satisfy the policy with a computed value. Literal legacy `tags` lists are understood. Dynamic blocks, computed keys, and computed legacy lists leave absence unresolved. The repository chooses which paths and keys to require. Launch template tags and instance propagation address separate resources or lifecycle behavior.

The authored static controls include missing and complete groups, a dynamic tag declaration, legacy literal tags, a JSON group with a partially satisfied overlapping policy, a launch template, and an unselected group. The runner compares the policy disabled and enabled with no Terraform provider or plan execution.

```sh
python3 docs/semgrep-audit/terraform-autoscaling-tags/replay.py "$CLI" "$SEMGREP_CHECKOUT" \
  --candidate-sha "$CHECKPOINT"
```
