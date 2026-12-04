# Apache Commons Email SMTP session lifecycle

The replay compares the pinned Semgrep definition at a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2 with archived AutoReview e318eefa99192130e02f26bc2d6120dfdc2a0a66. The Java analyzer and built-in Java rule trees are identical between that detector and this worktree's starting commit 9e4a4035a373d37ab64154f3b1f93b6469e7da3a. The two runs matched byte-for-byte in 7.021 seconds total. All three phases reported zero findings and zero coverage skips for the selected nearby rules. The child supervisor recorded zero adoptions and PID 1's zombie count stayed at 40. Replay only analyzes source files in temporary Git repositories.

| Pin evidence | Exact locations |
| --- | --- |
| Definition | java/lang/security/audit/insecure-smtp-connection.yaml, ID insecure-smtp-connection |
| Unmodified fixture | upstream/raw/Cls.java positive send at 15 and unmarked protected send at 29 |
| Typed variant | legacy/src/main/java/audit/bound/Cls.java positive send at 22 and protected send at 36 |
| Typed changes | Seven prefix lines add a package and Commons Email imports. The two original method signatures get the checked EmailException declaration. |
| Native IDs compared | java-tls-verification-disabled, java-jsse-client-obsolete-tls-protocol, java-plain-socket-cleartext-write |
| Mapping state | Gap. None of the existing rules models Commons Email SMTP session consumption. |

The pinned pattern inventories SimpleEmail followed by send and suppresses it after a nearby true identity setter. The certificate check in question compares the server hostname with the peer certificate. Chain validation is a separate control. A useful native diagnostic should resolve the actual Commons Email allocation, active transport and effective identity policy at the send boundary. Existing native TLS callback, JSSE client protocol, and plaintext socket rules use different APIs and evidence. [Apache Commons Email security guidance](https://commons.apache.org/proper/commons-email/userguide.html) · [Jakarta Mail 1.6.7 socket verification source](https://raw.githubusercontent.com/eclipse-ee4j/mail/1.6.7/mail/src/main/java/com/sun/mail/util/SocketFetcher.java)

## Provider behavior

Commons Email 1.6.0 and 2.0.0-M1 Jakarta both copy builder state into the first internally created Session. When constructing it they install the checkserveridentity property only if the builder requests identity checking and either SSL-on-connect or STARTTLS-enabled is active. A false builder flag leaves the inherited Java system property available to the session. Report omission under documented provider defaults, or prove the effective false setting with a local Session and fixed properties. A custom provider, external Session, or deployment override changes that proof. [Commons Email 1.6.0 getMailSession](https://github.com/apache/commons-email/blob/rel/commons-email-1.6.0/src/main/java/org/apache/commons/mail/Email.java#L918) · [Commons Email Jakarta 2.0.0-M1 source](https://github.com/apache/commons-email/blob/rel/commons-email-2.0.0-M1/commons-email2-jakarta/src/main/java/org/apache/commons/mail2/jakarta/Email.java#L744)

Commons Email 1.6.0 uses Jakarta Mail 1.6.7, whose transport attempts STARTTLS when either the enable or require property is true. Thus a required-only transport can enforce TLS while the Commons builder omits the hostname check even after a true setter. When both STARTTLS flags and the identity flag are true, the property reaches the provider. For opportunistic STARTTLS, the remote server determines whether the connection gets upgraded. An SMTP port value alone does not configure implicit TLS. [Commons Email 1.6.0 dependency](https://github.com/apache/commons-email/blob/rel/commons-email-1.6.0/pom.xml#L237) · [Jakarta Mail 1.6.7 STARTTLS path](https://raw.githubusercontent.com/eclipse-ee4j/mail/1.6.7/mail/src/main/java/com/sun/mail/smtp/SMTPTransport.java)

The transport-related setters reject updates after initialization. An uncaught late setter removes the apparent send from the reachable path. buildMimeMessage creates the message and can establish its session. sendMimeMessage then delivers that message. Calling send after buildMimeMessage instead attempts a second build and fails before delivery. An injected Session provides its own effective properties. [Commons Email 1.6.0 send and sendMimeMessage](https://github.com/apache/commons-email/blob/rel/commons-email-1.6.0/src/main/java/org/apache/commons/mail/Email.java#L1183) · [Session installation](https://github.com/apache/commons-email/blob/rel/commons-email-1.6.0/src/main/java/org/apache/commons/mail/Email.java#L1434) · [Jakarta 2.0.0-M1 identity setter](https://commons.apache.org/proper/commons-email/commons-email2-jakarta/apidocs/org/apache/commons/mail2/jakarta/Email.html#setSSLCheckServerIdentity(boolean))

## Exact candidate boundaries

| Legacy Delivery.java line | Interpretation |
| ---: | --- |
| 18, 43, 69, 97 | Active implicit TLS lacks an effective builder check by default. The latter cases cover an explicit reversal, a check on a different builder, and a checked allocation replaced before delivery. |
| 30, 56, 82 | Effective implicit TLS verification is enabled directly, restored by the last setter, and set through a stable alias. |
| 109, 122 | Required STARTTLS without and with effective identity checking, respectively. |
| 134 | For the pinned provider pair, required-only STARTTLS omits the identity property even after a true builder setter. |
| 145, 156, 167 | Opportunistic TLS, plain transport configured by port only, and a prepared message with no delivery remain outside the required encrypted-send scope. |
| 180 | A prepared message is delivered through the verified cached session. |
| 193, 205 | The apparent send is blocked by the uncaught late setter or by attempting a second build. |
| 220, 235 | Fresh explicitly supplied session properties enforce and disable the identity check, respectively, for the stock provider. |
| 246, 257 | An injected session and an unencrypted local relay are outside the proved provider-and-transport scope. |

Legacy anchors are in legacy/src/main/java/audit/delivery/Delivery.java. The Jakarta controls at modern/src/main/java/audit/modern/ModernDelivery.java:16 and :28 test the same implicit TLS boundary through the new package. preview/src/main/java/audit/preview/Preview.java:12 is a local SimpleEmail homonym without any mail provider.

Start with a direct bound allocation and straight-line state confined to one method, literal transport choices and a reachable send on that same object. Preserve the distinction between the builder default warning and a proven explicit false provider property. Session injection and deployment-managed settings require separate evidence. Keep the required-only condition tied to the verified provider pair. The fixture manifest versions and all source hashes are in baseline.json.

~~~bash
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 120 -- \
  python3 docs/semgrep-audit/java-smtp-session/replay.py \
    /workspace/audit-runtime/verified-clis/go-ownership-focused-e318eefa \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/java-smtp-session/baseline.json
~~~
