# Node.js decipher runtime contracts

Audit source `87ac4b1d2ef1252ef701271ac368a082c1ad3ec5` and the verified archive `9e4a4035a373d37ab64154f3b1f93b6469e7da3a` have identical Node security detectors and JavaScript Node call and value binding modules. The archive SHA-256 is `dac33c0cbe0833952b64644870c12e702da538ae16b991f9f64a60bfdbbb852d`. The Semgrep pin is `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. Exact source and definition hashes, staged commit IDs, and locations are recorded in `baseline.json`. The replay is static. It does not execute JavaScript fixtures, invoke crypto operations, or create ciphertext or key material.

| Pinned definition | Positive labels | Clean labels | Exact archive result |
| --- | --- | --- | --- |
| `javascript/node-crypto/security/aead-no-final.yaml` | 7, 20, 33, 46, 58 | 71, 84, 98, 110 | Gap. Native has no equivalently scoped ID. |
| `javascript/node-crypto/security/gcm-no-tag-length.yaml` | 10, 25 | 38, 52, 66, 79 | Gap. Native has no equivalently scoped ID. |
| `javascript/node-crypto/security/create-de-cipher-no-iv.yaml` | 7, 18, 27 | 39, 50 | `node-legacy-cipher-with-derived-iv` reports all three positives and the CommonJS alias at `controls/legacy.cjs:3`. |

The archived exact IDs for AES-ECB encryption and hardcoded HMAC keys had no hits. Node's older `createCipher` and `createDecipher` API contract is distinct from `createDecipheriv`. The legacy mapping remains a regression control.

## Narrow completion proof

For authenticated modes, Node documents that data from `decipher.update()` can precede authentication and that successful `decipher.final()` generally establishes integrity. A direct returned value from an earlier update is the smallest useful output boundary. Prove the stock ESM or CommonJS factory, a recognized supported AEAD algorithm, a function-local decipher origin, and a stable dataflow from update to return without intervening successful finalization on the same receiver. Include the creator, mode, update and plaintext escape in related evidence. [Node.js Decipher reference](https://nodejs.org/api/crypto.html#decipherupdatedata-inputencoding-outputencoding)

- `controls/completion.mjs:11` is the first candidate positive, with creator :8 and update :10. The supported clean case at :19 finishes on the same decoder after update through a stable alias. An absent final should stay distinct from a final that exists on an unrelated, conditional, deferred, or failed path.
- At :29, finalization is conditional. The branch statement alone cannot establish completion. Keep this outside a first straight-line implementation. At :36, a returned closure owns deferred completion. Proof needs caller and escape semantics. At :42 a wrapper gets the decoder. Allowing a possible escape is necessary for stream-owned completion.
- At :50, the returned plaintext requires successful final in the return expression. The catch branch returns a sentinel. At :58 the selected mode is not AEAD. At :64 the factory is parameter-shadowed. At :71 no plaintext is returned.

Reuse `NodeCalls::resolve` for the stock import, `stable_initializer` or `unescaped_const_initializer` for the decoder and immutable aliases, and `BindingWrites` for receiver overwrites and mutation. Reuse the existing local options resolver to recognize constructor options without guessing arbitrary spreads or getters. A sibling function or nested closure is a different execution scope. Require finalization before a proven output boundary, with conservative behavior for callbacks, stream lifetimes, exceptions and branch joins. Some pinned positives omit a tag or valid mode-specific setup, consume a dynamically assigned algorithm, or share unbound state. Model those details only when runtime ownership and reachability are proved.

## Scope for GCM tag length

Omitted constructor options alone do not establish a defect across supported Node versions and application protocols. Node deprecated non-128-bit GCM tags without `authTagLength` in 20.13 and 22, and disallows them from 26. Explicit expected lengths or a dominating exact byte-length check on the same tag value address the length contract. Node requires an explicit constructor tag length for CCM or OCB, and permits the standard ChaCha20-Poly1305 length default on supported versions. [Node.js decipher tag history](https://nodejs.org/api/crypto.html#deciphersetauthtagbuffer-encoding) · [Node.js createDecipheriv options](https://nodejs.org/api/crypto.html#cryptocreatedecipherivalgorithm-key-iv-options)

- In `controls/tag_width.ts`, :7 omits options, :13 supplies unrelated options, :19 explicitly selects 16 bytes, :26 follows a guard on the same tag, and :32 explicitly selects a 12-byte protocol contract. The candidate should avoid requiring the newer-default behavior on unspecified runtimes and should not equate an explicit nondefault protocol with omission.
- The opaque options spread at :38 and distinct algorithm at :44 remain unresolved or nonapplicable. The raw pin at :25 precedes its call with a length assertion of unresolved ownership. The known bound byte guard in the typed control at :25 establishes a clean case.
- A repository policy can require constructor-level expression of its expected protocol length. A compatibility diagnostic should instead require selected Node runtime and a proved mismatched width. Track final option value and the exact tag argument before comparing semantics, including relevant declaration and guard locations.

## Replay

```bash
source /workspace/audit-runtime/conformance-env.sh
export AUTOREVIEW_TYPESCRIPT_MODULE=/workspace/audit-runtime/test-tools/node_modules/typescript
export PATH=/workspace/audit-runtime/node22/bin:$PATH
python3 /workspace/audit-runtime/supervise.py --timeout 70 -- \
  python3 docs/semgrep-audit/node-crypto-runtime/replay.py \
  /workspace/audit-runtime/verified-clis/permissions-go-azure-tests-9e4a4035 \
  /workspace/semgrep-rules
```

The TypeScript compiler is used for static analysis. With the compiler configured, the archive reported no skipped checks.
