# Front Door route-to-domain WAF proof

The isolated leaf is commit `abc8768cf4042e6b31707231a128af8fb788a524` on `bde00596c9f62cf586b4adb3b0cfe13f5bea23df`. The exact ID is `terraform-azure-front-door-waf-association`. The leaf is ready for the per-directory sibling scan and opt-in `azurePerimeterRequirements.frontDoorWafAssociation` selection. Rust formatting and its commit diff check passed. Integration compilation and candidate verification remain pending.

An enabled route and endpoint must resolve to a unique local Standard or Premium Front Door profile. The route's default-domain linkage uses the provider default when omitted. Custom-domain links require direct same-module declarations, with any dedicated custom-domain associations agreeing with the route declaration. A security policy counts only when its same-profile `/*` association includes the exact endpoint or custom domain and references a local firewall policy with compatible SKU and known enabled state. Detection and Prevention both meet the association check. [AzureRM route schema](https://github.com/hashicorp/terraform-provider-azurerm/blob/main/website/docs/r/cdn_frontdoor_route.html.markdown) [Security policy schema](https://github.com/hashicorp/terraform-provider-azurerm/blob/main/website/docs/r/cdn_frontdoor_security_policy.html.markdown) [Firewall policy schema](https://github.com/hashicorp/terraform-provider-azurerm/blob/main/website/docs/r/cdn_frontdoor_firewall_policy.html.markdown) [Custom-domain association schema](https://github.com/hashicorp/terraform-provider-azurerm/blob/main/website/docs/r/cdn_frontdoor_custom_domain_association.html.markdown)

The leaf reports a known domain without a matching declared association or with an explicitly disabled attached firewall. A duplicate, computed, external or partly resolved effective relationship stays quiet. It does not determine whether deployment succeeded, evaluate the firewall's individual rules, or analyze Classic Front Door. The Classic pin remains raw evidence for a legacy schema and Classic service retires March 31, 2027. [Classic retirement](https://learn.microsoft.com/en-us/azure/frontdoor/classic-retirement-faq)

| Exact proposed finding | Primary location |
| --- | --- |
| Default endpoint with no security policy | `prod/current/frontdoor-no-policy/route.tf:22` |
| Security policy bound to another endpoint in the same profile | `prod/current/frontdoor-policy-unrelated-endpoint/route.tf:22` |
| Attached firewall explicitly disabled | `prod/current/frontdoor-policy-explicitly-disabled/route.tf:22` with related `policy.tf:5` |
| Custom-domain-only route with no security policy | `prod/current/frontdoor-custom-domain-missing/route.tf:22` |
| Default domain covered and attached custom domain uncovered | `prod/current/frontdoor-mixed-domain-gap/route.tf:22` |
| Changed route with unchanged disabled associated firewall | `route.tf:1` with related `policy.tf:5` |

The exact candidate should stay quiet for enabled Prevention, enabled Detection, provider-default enabled, computed enabled, external firewall, computed domain, computed custom-domain lists, disabled route or endpoint, a fully covered custom domain, inconsistent custom-domain declarations, and a changed route with an unchanged enabled policy. The production scope tests also cover policy off, excluded paths and kinds, and omitted resource-type filters.

The archived exact test-built CLI at `5499f7c79e4be074144b8e606739da0668d94b33` scanned six pinned rules and 72 controls over seven cases in 9.275 seconds. It produced no native Front Door route association findings and no analysis coverage gaps. The independent disabled firewall ID retained its exact recorded anchors. The process supervisor recorded 39 zombies before and after and zero adopted descendants.

```sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 100 -- \
  python3 replay.py /path/to/test-built/autoreview \
  /workspace/semgrep-rules /workspace/autoreview-azure-perimeter-fixtures \
  --candidate <exact-cli-commit> --check frontDoorWafAssociation \
  --receipt candidate.json
```

Add `--event-grid-private-endpoints` if the same candidate extends the existing private endpoint policy to Event Grid domains. This keeps the baseline private endpoint comparison scoped to the original types while testing Front Door independently.

The exact candidate at  passed all 12 replay cases without
coverage issues. The separate AWS ACL replay also passed all 15 cases,
including rule-specific diagnostics for deliberately invalid path globs.
