# Application Gateway WAF proof

The leaf is isolated in commit `3d26e403fe985daf5d0b8811efa15d91d2257013`, based on `bde00596c9f62cf586b4adb3b0cfe13f5bea23df`. It is ready to wire into the per-directory Terraform module reader and the opt-in `azurePerimeterRequirements` check named `applicationGatewayWaf`. Rust formatting and the staged diff check passed. Candidate compilation and exact verification remain with the integration owner.

The proposed rule requires matching literal `sku.tier` and `sku.name`, one named HTTP listener and one Basic route tied to that listener and its frontend and backend declarations. It reports a selected Standard_v2 route without WAF, a WAF_v2 route whose standalone inline configuration explicitly disables WAF, or a WAF_v2 route whose effective same-module linked policy explicitly disables it. An explicit listener policy overrides the gateway policy. Linked findings point at the effective binding and include the disabled policy field, even when that policy is an unchanged sibling. An enabled listener override keeps the gateway finding quiet even when the baseline independent policy detector reports the disabled gateway-level policy. [AzureRM Application Gateway schema](https://github.com/hashicorp/terraform-provider-azurerm/blob/main/website/docs/r/application_gateway.html.markdown) [Azure WAF association precedence](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/policy-overview)

The proof leaves unknown bindings, duplicate names, Terraform resource multiplicity, overlapping inline and linked configurations, implicit WAF_v2 state, path maps, redirects, dynamic blocks and multi-listener configuration unresolved. It evaluates the declared WAF enablement policy without inferring live network reachability or requiring Prevention mode. The legacy `Standard_Small` pin remains raw evidence, while Azure's inline WAF_v2 configuration is still schema-supported and scheduled for retirement on March 15, 2027. [Inline WAF migration and retirement](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/upgrade-ag-waf-policy)

| Proposed exact native finding | Location |
| --- | --- |
| Selected Standard_v2 route, WAF omitted | `prod/current/gateway-no-waf-standard-v2/gateway.tf:1` |
| Explicit inline WAF_v2 disablement | `prod/current/gateway-inline-disabled/gateway.tf:11` |
| Local disabled policy bound to selected gateway | `prod/current/gateway-bound-disabled-policy/gateway.tf:5` with policy field `policy.tf:6` |
| Local disabled listener policy overrides enabled gateway policy | `prod/current/gateway-listener-disabled-override/gateway.tf:38` with policy field `override.tf:6` |
| Changed gateway with unchanged disabled sibling policy | `gateway.tf:5` with related `policy.tf:6` |

The archived baseline CLI at `5499f7c79e4be074144b8e606739da0668d94b33` replayed six pins and 56 controls across seven exact cases in 7.062 seconds. Coverage was complete, there were no gateway parity findings, and the supervisor measured 39 zombies before and after with zero adoptions. The receipt retains exact native anchors for the separate `terraform-azure-waf-policy-disabled` findings.

```sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 100 -- \
  python3 replay.py /path/to/test-built/autoreview \
  /workspace/semgrep-rules /workspace/autoreview-azure-perimeter-fixtures \
  --candidate <exact-cli-commit> --check applicationGatewayWaf \
  --receipt candidate.json
```

The exact candidate at `4b8a61f7` passed 12 static replay cases with no
coverage skips. The receipt is `azure-gateway-waf-receipt.json`. A
listener policy lives in the ordinary `listener-policy.tf` fixture
so Terraform override-file semantics do not change the module.
