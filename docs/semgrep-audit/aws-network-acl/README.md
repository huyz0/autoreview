# AWS Terraform network ACL replay

The isolated comparison source and archived test-built CLI both use `e74c388fd1a334bb4be7911f298009635ac1d2d9`. The CLI SHA-256 is `1ede733adc76b6428b531ff33f13b06edf89b4e23f27faf4906e25587278f583`. The fixtures are Terraform source only. The replay never provisions resources.

## Current behavior

`aws-network-acl-allows-all-ports` has 27 positive and five clean upstream annotations. It matches inline and standalone literal all-protocol allow declarations in either direction. It does not require a public CIDR, a subnet association, or a contributing priority. `aws-network-acl-allows-public-ingress` has 63 positive and 65 clean annotations. It matches ingress allow declarations using a public IPv4 CIDR heuristic, with no port restriction or association requirement. The exact anchors and pinned YAML and Terraform file hashes are in `baseline.json`.

The shipped `terraform-aws-security-group-world-sensitive-ingress` reports only the intentional mirrored SG controls. The shipped `terraform-aws-network-requirements` is quiet with policy absent and with only ACL kinds in an explicit scope. When the shipped subnet check is enabled for matching resources, only the production synthetic subnet triggers. No relevant native finding appears on any raw NACL positive, raw clean, or supplemental NACL control. The all-native replay also includes unrelated duplicate-code notices. The snapshot test changes only the standalone rule and leaves its module's association and subnet in the earlier commit. It also stays quiet on the shipped rule. All baseline reports have zero analysis coverage issues.

The current network-requirements dispatch accepts load balancer, instance and launch template, subnet, Transfer, and security group forms. The separate unscoped SG detector accepts only security group ingress forms. Neither evaluates ACL ownership, priority, or association.

## Proposed bounded scope

Use a typed opt-in `awsNetworkAclRequirements` scope for `aws_network_acl`, `aws_default_network_acl`, and `aws_network_acl_rule`. Association and subnet resources provide context for selected findings. Keep them outside the rule's reporting kinds. Separate native IDs allow independent opt-ins and avoid deduplication when a single ingress entry satisfies both checks.

| Check | Native ID | Bounded goal and remaining pin difference |
| --- | --- | --- |
| `noEffectiveAllProtocols` | `terraform-aws-network-acl-effective-all-protocols` | Find a world-prefix all-protocol ingress or egress allow that is effective in a statically bound NACL for the corresponding direction and IP family. Leave private prefixes and unbound, unknown, or shadowed entries quiet. Upstream also matches private or unapplied declarations. Mark partial after verification. |
| `noWorldSensitiveIngress` | `terraform-aws-network-acl-effective-world-sensitive-ingress` | Find an effective world-prefix (`0.0.0.0/0` or `::/0`) allow for sensitive TCP ports. Restrict to ingress and support canonical named or numeric protocol forms. The upstream IPv4 regex covers many narrower public ranges and all ports, while the bounded check also supports IPv6. Mark partial after verification. |

Reuse `terraform/module_context.rs::direct_reference` and `Siblings`, using `aws_s3_versioning.rs::Module` as a precedent for changed selections and unchanged sibling context. Resolve only direct same-module singleton resources and clear subnet association from `subnet_ids` or `aws_network_acl_association`. Gather all relevant declarations in the module before sorting numeric priority. Earlier rules of other direction, IP family, protocol, or nonoverlapping port range do not shadow a candidate. An earlier matching allow also shadows a redundant later exact match. When overlaps are ambiguous, defer until there is proof of a contributing packet set. Exact bounded ACL findings point to the selected allow CIDR and can relate the relevant binding or earlier priority evidence. Use independent evaluation by direction and family. ACL permission conveys neither routes nor successful return traffic.

Respect the provider restrictions on mixing inline and standalone ACL rules and managing the same subnet through multiple association declarations. Defer on dynamic blocks, computed ordering or binding, duplicate priorities, and conflicting resource addresses. For Terraform overrides, reuse the existing fail-closed sibling guard. Terraform processes special filenames in lexicographic order and replaces same-typed nested blocks as groups. The bounded fixture tests an HCL nested-block replacement and a JSON standalone action replacement. An ordinary filename has its own positive control. Full override handling, cumulative CIDR coverage, and partially shadowed world space remain separate future work.

## Fixture controls

`matrix.py` stages normal modules with IPv4/IPv6, all-protocol ingress and egress, actual same-module subnet binding, two raw resource forms, one dual-match rule, early deny and late deny, earlier duplicate allow, egress and other-family or protocol or port denies, non-world and private address space, legitimate public HTTPS and ICMP, disabled or unresolved attachments, direct cross-file binding, conflicting ownership and priorities, and override naming. Mirrored `dev/` trees expose path-scope mistakes. Deferred modules include cumulative two-part CIDR shadowing, partial shadowing, and sequential override restoration. Candidate mode keeps deferred examples in the active scope and currently expects silence there. Fixture-only work leaves both ledger entries gaps until a real detector passes.

`replay.py --candidate DETECTOR_COMMIT` exercises exact rule selectors with policy off, matching path and kind, other path, unrelated kind, inferred kinds, and the unchanged sibling case. That mode requires a binary with the proposed policy, and baseline verification did not run it.

[Amazon VPC network ACL semantics](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html) · [AWS provider network ACL](https://registry.terraform.io/providers/hashicorp/aws/6.38.0/docs/resources/network_acl) · [AWS provider ACL rule](https://registry.terraform.io/providers/hashicorp/aws/6.38.0/docs/resources/network_acl_rule) · [Terraform overrides](https://developer.hashicorp.com/terraform/language/files/override)

```sh
. /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 110 -- \
  python3 /workspace/audit-runtime/aws-nacl-fixtures/replay.py \
  /workspace/audit-runtime/aws-nacl-fixtures/autoreview-e74c388f \
  /workspace/semgrep-rules \
  /workspace/autoreview-aws-nacl-fixtures \
  --receipt /workspace/audit-runtime/aws-nacl-fixtures/baseline.json
```

## Candidate replay

The exact `d5e88321` test-built CLI passed 13 replay cases with zero analysis
skips. There were two all-protocol and nine sensitive ingress anchors in the
applicable controls. The standalone snapshot case also found its single
anchor with the unchanged association and subnet. Raw pinned files stayed
quiet with the new policies explicitly enabled on their paths. These files
use schematic references and omit a proven subnet association.
