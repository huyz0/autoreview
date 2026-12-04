# Android selected pin-set expiration

The archived AutoReview CLI is built from 0de360f4d1dfd4944232a13b7468ef44e3efd4df, which is also the starting revision for these fixtures. The replay pins the executable SHA-256, stages exact upstream bytes and runs static analysis without building or running Android applications.

| Pinned evidence | Exact result |
| --- | --- |
| Definition | java/android/best-practice/network-security-config.yml with ID nsc-pinning-without-expiration at a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2 |
| Unmodified source | pins/raw/network-security-config.xml positive line 122 and clean lines 97 and 108 |
| Raw baseline | The fixture concatenates multiple top-level XML documents. AutoReview emits parse_failed at line 18. |
| Application-bound split | The three pin documents are staged in independent Android modules at their original line offsets, with a real manifest reference and Kotlin DSL minimum API. The single-pin rule reports line 99. |
| Mapping state | Gap for expiration. The two selected adjacent IDs test certificate pin cardinality and manifest cleartext precedence. |

## Expiration and resource selection

Android's Network Security Config is selected from the resource ID in the merged application's manifest. The resource manager chooses the best match among packaged versions. A same-named XML file in a qualifier directory or build-specific source set can change the effective configuration. Use a proved local manifest reference and literal supported API floor before attributing a repository policy violation to a source file. The first pass can reuse the unambiguous main-source-set proof independent of whether a cleartext attribute exists. [Manifest application settings](https://developer.android.com/guide/topics/manifest/application-element#networkSecurityConfig) · [Android resource matching](https://developer.android.com/guide/topics/resources/providing-resources#BestMatch) · [Manifest merging](https://developer.android.com/build/manage-manifests) · [Android 14 manifest config source](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android-14.0.0_r1/core/java/android/security/net/config/ManifestConfigSource.java)

An omitted expiration leaves the pin set in force without a date. A valid explicit expiration stops additional pin enforcement at its effective platform timestamp, with trust-anchor validation still applying. Migration and rotation requirements can make indefinite enforcement intentional. A path-scoped opt-in expresses the project's policy choice. Treat a past explicit date as a separate lifecycle concern. An empty or malformed explicit date also differs from omission. Date parsing details and platform time matter for a rule that evaluates elapsed time, which this replay avoids. [Android pin-set syntax](https://developer.android.com/privacy-and-security/security-config#pin-set) · [Android 14 parser](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android-14.0.0_r1/core/java/android/security/net/config/XmlConfigSource.java) · [Android 14 trust manager](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android-14.0.0_r1/core/java/android/security/net/config/NetworkSecurityTrustManager.java)

Require a single applicable set per domain, one or more proved usable SHA-256 pins, and a missing unqualified expiration attribute. The parser rejects duplicate domain declarations after case folding and duplicate pin sets on one domain. Duplicate XML attributes prevent parsing before semantic analysis starts. A repeated digest still represents one distinct pin. An inherited parent set keeps its own expiration and its declaration is the anchor. A child with its own set is evaluated independently. [Android Network Security Config inheritance](https://developer.android.com/privacy-and-security/security-config#configuration-inheritance) · [Android 14 config parser](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android-14.0.0_r1/core/java/android/security/net/config/XmlConfigSource.java)

## Exact candidate phases

The candidate runner enables android-nsc-pin-expiration-required only for exact paths in artifactChecks.androidPinExpirationPaths. It checks that reported source sites attach the owning AndroidManifest.xml and the literal build.gradle.kts minimum API. Each authored config path below ends with app/src/main/res/xml/network_security_config.xml unless otherwise indicated.

| Phase | Expected exact expiration findings |
| --- | --- |
| Raw fixture | None. The raw XML is structurally unreadable and has no manifest selection. |
| Selected split with matching paths | pins/selected-118/app/src/main/res/xml/network_security_config.xml:122 |
| Authored policy off | None. |
| Authored policy on | cases/required:5, cases/duplicate-pin-value:5, cases/nested:14 |
| Authored restricted to cases/valid | None. |

cases/excluded is selected by its own manifest and has no expiration. The policy-on list leaves its exact path out. The direct required control has no usesCleartextTraffic attribute. The nested positive declares a new set at line 14 after a parent with an explicit expiration and a different child that inherits the parent. The duplicate digest positive keeps a usable pin and provides a separate single-pin diagnostic at line 6.

Explicit future, past, malformed and empty dates stay quiet for the missing-expiration rule. Other controls cover empty or malformed pin contents, comments, duplicate domains, duplicate pin sets, duplicate XML expiration attributes, duplicate manifest applications, another selected XML name, qualified resources, debug and manifest overlays, external package references and an app minimum below API 24. The fixture and receipt record every exact path and line.

The adjacent single-pin rule reports selected, expired, unlinked, and qualified files according to its own XML-local contract. In the authored phase its exact findings are at XML line 6 for duplicate-pin-value, past, both qualified files, unlinked and valid. The manifest precedence comparator reports cases/valid/app/src/main/AndroidManifest.xml:2. The authored duplicate expiration attribute records parse_failed at line 5. The archived replay completed twice byte-for-byte in 6.742 seconds. The supervisor recorded zero adoptions and PID 1's zombie count stayed at 41.

~~~bash
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 120 -- \
  python3 docs/semgrep-audit/android-pin-expiration/replay.py \
    /workspace/audit-runtime/verified-clis/schedule-batch-django-mail-0de360f4 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/android-pin-expiration/baseline.json
~~~

To verify the policy after integration, pass the test-built CLI, the pinned Semgrep checkout, and --candidate with the integrated detector commit. The runner verifies both exact candidate and preserved adjacent results.
