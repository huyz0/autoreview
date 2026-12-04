# Spring Boot Actuator configuration lifecycle

This fixture-only replay uses Semgrep pin a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2 and the archived test-built CLI for AutoReview bde00596c9f62cf586b4adb3b0cfe13f5bea23df. The archive SHA-256 is 6f5e81def4a005e131eea24b1d9273b5b60fcdcd9b92ff7a4f01afdcfd5032e0. The Spring pin has no pagination, response-default, or unused-configuration correctness definitions. This tranche selects the four overlapping Actuator config definitions in the Spring tree. The replay performs static review of committed declarations. No Spring application, endpoint or fixture body runs.

## Pinned coverage

All four definitions map to spring-actuator-sensitive-web-exposure. The replay selects that exact rule ID and records the exact synthetic base and head for every case. All raw files remained quiet at their original fixture names. The conventional replays retain the exact pinned bytes while placing them under distinct Spring application resource paths. All four runs reported zero analysis skips.

| Upstream ID | Conventional mapping | Remaining difference |
| --- | --- | --- |
| spring-actuator-fully-enabled | Wildcard at line 4 of application.properties. The upstream clean line 2 stays quiet. | The native checks a Spring application configuration path. It distinguishes selection from runtime availability. |
| spring-actuator-fully-enabled-yaml | Wildcard at line 10 of application.yaml. The base-path at line 7 stays quiet. | A custom base path changes the listener route prefix without narrowing the selected endpoint set. |
| spring-actuator-dangerous-endpoints-enabled | The full file reports the final wildcard at line 8. A separate positive-only prefix reports env and logfile at line 4. | Spring properties use the last assignment to the same key in one document. This upstream rule labels wildcard at line 8 clean because a different upstream rule handles it. |
| spring-actuator-dangerous-endpoints-enabled-yaml | The exposure list at lines 10–13 reports logfile. The base-path at line 7 stays quiet. | Native limits explicit list findings to its sensitive subset. Health and Prometheus do not establish the native sensitive endpoint contract. |

## Verified Actuator version contracts

The archived analyzer treats modern access and legacy enabled flags as simultaneous restrictions. Spring Boot 3.4.13 first resolves endpoint-specific access or the endpoint-specific legacy Boolean. It then falls back to a global modern access or global legacy Boolean and finally the endpoint's stock default. The max access cap applies afterward. The tagged resolver rejects any simultaneous non-null modern and legacy alternative keys at the same scope, even if both values would allow the endpoint. The Boot 3.3.13 implementation resolves a per-endpoint Boolean, then an explicit global Boolean, then the annotation default. [Boot 3.4.13 access resolver](https://github.com/spring-projects/spring-boot/blob/v3.4.13/spring-boot-project/spring-boot-actuator-autoconfigure/src/main/java/org/springframework/boot/actuate/autoconfigure/endpoint/PropertiesEndpointAccessResolver.java#L57-L93) · [Boot 3.3.13 availability condition](https://github.com/spring-projects/spring-boot/blob/v3.3.13/spring-boot-project/spring-boot-actuator-autoconfigure/src/main/java/org/springframework/boot/actuate/autoconfigure/endpoint/condition/OnAvailableEndpointCondition.java)

The modules below have an exact Spring Boot starter-parent version and declared web and Actuator dependencies in the unchanged base snapshot. Maven resolution and actual application startup are outside this replay. The assertions below describe stock framework contract evidence.

| Authored module | Archived exact result | Candidate expectation |
| --- | --- | --- |
| modern-endpoint-over-legacy-default | Quiet | Report env at YAML line 4 under Boot 3.4.13. The explicit modern endpoint opt-in overrides a legacy global deny. |
| legacy-endpoint-over-modern-default | Quiet | Report env at properties line 2. A valid legacy endpoint opt-in overrides an explicit modern global deny. |
| legacy-endpoint-over-modern-read-only-default | Quiet | Report shutdown at properties line 2. The endpoint-specific legacy true resolves to unrestricted, while the global read-only value is a default and no maximum cap is set. |
| modern-default-opt-in-shutdown and legacy-default-opt-in-shutdown | Both quiet | Each reports the explicit include at line 2 when its version-specific unrestricted global setting applies and the project packages a jar. |
| modern-endpoint-read-only | Env at YAML line 4 | Preserve the modern-only override. Preserve silence for modern-shutdown-read-only-cap and modern-env-maximum-none. |
| same-scope-alternative-defaults and same-scope-alternative-endpoint | Wildcard and env at line 1 respectively | The known resolver rejects these conflicting declarations. Effective exposure is unproven. A separate version-bound correctness advisory could flag paired keys as configuration errors. |
| modern-heapdump-default, boot-three-five-heapdump-default and boot-four-heapdump-default | Heapdump at line 1 in each | Preserve the verified Boot 3.4 default. Boot 3.5.0 and 4.0.0 require an access opt-in. Preserve boot-four-heapdump-opt-in at line 1. Allow a global override that actually supplies access. |

Boot 3.5.0 introduced the stock none default for heapdump. Before suppressing selection on that basis, verify the effective Boot version, endpoint implementation and access settings. An unresolved build or custom endpoint of the same ID remains conditional. [Spring Boot 3.5.0 release](https://github.com/spring-projects/spring-boot/releases/tag/v3.5.0) · [Spring Boot 3.5 release notes](https://github.com/spring-projects/spring-boot/wiki/Spring-Boot-3.5-Release-Notes) · [Spring Boot 4.0 endpoint defaults](https://docs.spring.io/spring-boot/4.0/reference/actuator/endpoints.html#actuator.endpoints.controlling-access)

## Config data order and bounds

- Multi-document properties and YAML fixtures establish a first finite merge operation. The current analyzer processes each document independently. It reports env at line 1 even when a later unconditional document supplies an exclusion or a maximum of none. It misses a same-file later env opt-in under a global deny with the effective include at line 2. Merge the selected keys across unconditional documents in order before evaluating access. Keep activation-dependent branches distinct. The conditional prod override changes that profile's list, while the base can still enable env under another profile. [Spring Boot externalized config](https://docs.spring.io/spring-boot/3.4/reference/features/external-config.html)
- In same-location-properties-before-yaml the unchanged properties file overrides the changed YAML list with health, and the archived CLI still reports env on the changed YAML. In profile-inherits-unchanged-disabled-port the archived CLI reports env on the changed prod profile file even though the unchanged base has disabled Actuator HTTP. Respect local resource ownership and supported config-data precedence before claiming either effective result. External properties, module configuration, Config Data imports, profile activation, command-line overrides and environment placeholders can change resolution. [Spring format and profile precedence](https://docs.spring.io/spring-boot/3.4/reference/features/external-config.html) · [Spring Boot management listener](https://docs.spring.io/spring-boot/3.4/reference/actuator/monitoring.html)
- The archived detector follows a local YAML alias and anchors its use at line 2. It keeps an environment-derived include, same-document port -1, JMX-only configuration, intentionally narrow metrics list, test resources, and documentation outside its HTTP reporting. The separate loopback management listener reports declared env selection at line 4. Its address constrains reachability without removing selection. [Spring management listener addresses](https://docs.spring.io/spring-boot/3.4/reference/actuator/monitoring.html)
- Env selection can expose metadata when value display is disabled. The explicit show-values=never control still reports the include at line 1. Permission, listener reachability, endpoint presence and the visibility of any particular value are separate runtime conditions. The wildcard rule reports an open-ended selection in this source even when deployment-specific routing and authentication remain unknown. [Spring Boot endpoint exposure and sanitized values](https://docs.spring.io/spring-boot/3.4/reference/actuator/endpoints.html)

## Exact verification

The canonical baseline includes four pinned definitions, four positive markers, six clean markers and 31 authored modules. In addition to the mapped findings, it records the unrelated analyzer findings and any analysis coverage notes. The repeat compares the full receipt, including file hashes, commit identities, paths, line spans, related locations and messages.

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 150 -- \
  python3 docs/semgrep-audit/spring-actuator-lifecycle/replay.py \
    /workspace/audit-runtime/verified-clis/aws-flask-decoder-bde00596 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/spring-actuator-lifecycle/baseline.json
~~~

The exact candidate  preserved every pinned
locator and checked six added authored findings and six removed
findings. All four replay groups had zero coverage skips. The committed
receipt is . Use  and the baseline
receipt to repeat the focused comparison. Same-location format
precedence and profile inheritance across files remain unresolved.
