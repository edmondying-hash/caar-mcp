---
title: "CAAR-MCP post-quantum signatures: ML-DSA-65, composite and SLH-DSA"
subtitle: "Design note, branch pq-mldsa, 3 December 2026"
---

# Summary

* The `alg` field stays the only algorithm switch. Four optional post-quantum algorithms are added next to `EdDSA` and `ES256`: **`ML-DSA-65`**, **`ML-DSA-65-Ed25519`** (composite), **`SLH-DSA-SHA2-128s`** and **`SLH-DSA-SHA2-128f`** (experimental).
* EdDSA stays the default. EdDSA documents are byte-identical to v0.5.0. No new dependency is needed for EdDSA, ES256 or ML-DSA. SLH-DSA sits behind the optional extra `caar-mcp[slh-dsa]`.
* The priority is the **issuer (trust-anchor) key**. The recommended first deployment is a `ML-DSA-65-Ed25519` issuer with Ed25519 subjects. That is the only PQ configuration whose `X-CAAR-Hop` header (7.4 KB) fits default Nginx and Node limits.
* Encodings are pinned exactly: raw FIPS 204/205 bytes, unpadded base64url, no ASN.1, exact length checks, pure mode, empty context. They are checked against two published vectors and against Go's standard library and the OpenSSL 3.5.9 CLI.
* Naming corrections to the original brief:
  * The IETF hybrid name is `ML-DSA-65-Ed25519`, not `Ed25519+ML-DSA-65`.
  * `SLH-DSA-SHA2-128f` was dropped from the COSE SLH-DSA draft in May 2026. Only the `128s` sets remain.

# Threat model

* **Harvest-now-decrypt-later is a confidentiality threat.** It applies to TLS key exchange, not to signatures. Recorded traffic cannot be forged retroactively. A signature only has to resist forgery while a verifier still accepts it.
* **The signature risk is a future cryptographically relevant quantum computer (CRQC) forging with a classical key that is still trusted.** For CAAR-MCP that splits by lifetime:
  * **Issuer / TrustAnchor key.** It is long-lived and pinned by every verifier, and it signs every CapCert. Whoever forges it can mint any CapCert, with any subject key, tools and scopes. This is the key to move first.
  * **Receipts.** These are evidence after the fact, and a dispute can be months later. A receipt signed only with Ed25519 loses its non-repudiation value once Ed25519 is forgeable. That matters even though a receipt never authorises anything.
  * **Subject keys and hops.** CapCerts default to 24 hours and hops to a 300-second freshness window with nonces. An attacker would have to break a subject key inside that window. These keys come last.
  * **Trust document (`/v1/trust`).** It is signed by each non-revoked issuer key. Dual-signing it with the Ed25519 and PQ issuer keys lets verifiers pin the PQ key while classical verifiers keep working.
* **Algorithm confusion and downgrade.** An attacker who controls a document can change `alg`, strip one half of a composite signature, or present a 32-byte SLH-DSA key as Ed25519. The design takes the algorithm from the trusted key, never from the document (below).
* **Out of scope here:** PQ TLS (see section *PQ TLS*), the encryption of issuer keys at rest, and KMS/HSM support.

# Algorithms and wire encoding

| `alg` | Standard | Public key | Signature | Python backend | Node backend |
|---|---|---|---|---|---|
| `EdDSA` (default) | RFC 8032 | 32 | 64 | cryptography | node:crypto |
| `ES256` | FIPS 186-5 | 65 (SEC1 uncompressed) | 64 (`r‖s`, low-S) | cryptography | node:crypto |
| `ML-DSA-65` | FIPS 204; JOSE alg RFC 9964 | 1952 | 3309 | cryptography ≥ 48 | Node ≥ 24.7 |
| `ML-DSA-65-Ed25519` | draft-ietf-jose-pq-composite-sigs-06 | 1984 | 3373 | cryptography ≥ 48 | Node ≥ 24.7 |
| `SLH-DSA-SHA2-128s` | FIPS 205; draft-ietf-cose-sphincs-plus-11 | 32 | 7856 | pqcrypto (extra) | Node ≥ 24.7 |
| `SLH-DSA-SHA2-128f` | FIPS 205 (dropped from the IETF draft) | 32 | 17088 | pqcrypto (extra) | Node ≥ 24.7 |

Sizes are in bytes. Rules, matching the existing ES256 rules:

* **Bytes.** Keys and signatures are the raw FIPS encodings (`pkEncode`/`sigEncode` for ML-DSA, `PK.seed‖PK.root` and the raw signature for SLH-DSA). They are written as unpadded base64url with no ASN.1/DER, SPKI or JWK wrapping inside CAAR documents. The decoder is strict: only the `A-Z a-z 0-9 - _` alphabet, no padding, and a canonical round-trip. The Python decoder used to silently drop non-alphabet characters, and that is fixed in this branch for all algorithms. TypeScript was already strict.
* **Lengths.** Every verifier checks the exact key and signature length before calling the primitive. A wrong-length key is `malformed`, and a wrong-length signature is an invalid signature. A remote `Signer` that returns the wrong length is rejected at signing time.
* **Mode and context.** RFC 9964 requires pure ML-DSA with an empty context for JOSE/COSE, and the SLH-DSA draft uses pure `slh_sign`. CAAR-MCP signs the JCS bytes directly, with `ctx = ""`. HashML-DSA and HashSLH-DSA are not accepted. ML-DSA signing is hedged, so signatures are not deterministic; tests do not rely on that.
* **Composite `ML-DSA-65-Ed25519`** (LAMPS/JOSE composite draft, exact layout):
  * `pk = mldsa65_pk (1952) ‖ ed25519_pk (32)`
  * `sig = mldsa65_sig (3309) ‖ ed25519_sig (64)`
  * `M' = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA65-Ed25519-SHA512" ‖ 0x00 ‖ SHA-512(M)`. Here `0x00` is the length of the empty application context, and `M` is the JCS body.
  * `mldsa65_sig = ML-DSA.Sign(sk, M', ctx = "COMPSIG-MLDSA65-Ed25519-SHA512")` and `ed25519_sig = Ed25519.Sign(sk, M')`.
  * Both components must verify. Lengths are checked first, so a stripped or truncated half fails before either primitive runs.
  * A private key is the 64-byte `mldsa_seed ‖ ed25519_seed`. The two components are generated together and must not be reused standalone.
* **Names.** These are the exact case-sensitive JOSE strings. `Ed25519+ML-DSA-65`, `ML-DSA-65-ED25519`, `MLDSA65` and similar are `unsupported_alg`. COSE code points, for reference only (CAAR-MCP is JSON): ML-DSA-65 is −49 (RFC 9964). The SLH-DSA draft requests −51 and −52 for SHA2-128s and SHAKE-128s, and the 128f value was withdrawn. The composite code points are not yet assigned.

## Key typing and downgrade protection

* The verifier gets the algorithm from a **trusted** context:
  * a `TrustAnchor` key object;
  * `PartyIssuerKey.alg` in the TEN registry or `/v1/trust`;
  * for the subject, the CapCert's issuer-signed `subject_alg`;
  * for receipts, `server_subject_alg`.
* With no context, length types the key: 32 → Ed25519, 65 → P-256, 1952 → ML-DSA-65, 1984 → composite.
* **SLH-DSA is never inferred.** Its 32-byte key is the same length as Ed25519. A CapCert with an SLH-DSA subject must carry `subject_alg`, signed by the issuer. Without it the subject key is treated as Ed25519 and SLH-DSA hops fail with `alg_mismatch`.
* If a document's `alg` (absent means `EdDSA`) disagrees with the trusted key's algorithm, the result is `alg_mismatch` before any primitive runs. Tests cover:
  * re-signing a CapCert as EdDSA under a composite anchor;
  * deleting `alg`;
  * changing it to `ML-DSA-65`;
  * stripping either composite component;
  * flipping a byte in either component.

# Libraries (checked December 2026)

| Use | Recommendation | Notes |
|---|---|---|
| Python ML-DSA-65 and composite | **pyca/cryptography** (repo pins 50.0.2; latest 51.0.0, 2026-12-01) | ML-DSA in its OpenSSL-3.5+ wheels since 48.0.0 (2026-05-04). Bundled OpenSSL 4.0.x. No new dependency. No SLH-DSA API. |
| Python SLH-DSA | **pqcrypto 1.0.0** (2026-08-15), optional extra only | Rust/PyO3 wheels. PyPI status is Beta, and I found no published audit. Fine for verification experiments. Not recommended for a production issuer key. |
| Not chosen | liboqs-python 0.16.0.2 (2026-10-28) | Open Quantum Safe states liboqs is for research and prototyping and not recommended for production. It also needs the liboqs C library at runtime. Usable as an extra test oracle. |
| TypeScript | **node:crypto** (Node ≥ 24.7) | ML-DSA and SLH-DSA via OpenSSL 3.5, AKP JWK and a context parameter. Not backported to Node 22, even though 22.x ships OpenSSL 3.5. Tested on Node 24.22.1. |
| Not chosen (TS) | @noble/post-quantum 0.7.1 | Pure JS and capable, but not independently audited (only a self-audit of 0.6.1). Native Node avoids a dependency. |
| Interop targets | Go `crypto/mldsa` (stdlib, tested 1.27.3), Go circl, OpenSSL 3.5+ CLI, Rust aws-lc-rs / pqcrypto | Go stdlib and OpenSSL 3.5.9 were used for the cross-checks below. |

pyca/cryptography and Node both sit on OpenSSL, so they are not independent of each other. The independent ML-DSA checks are Go's pure-Go implementation and the published vectors. For SLH-DSA, the independent pair is OpenSSL against pqcrypto (Rust).

# What is implemented (branch `pq-mldsa`, not pushed)

* **Python (`src/caar_mcp/`)**:
  * `pq.py` holds the algorithm constants, size tables, the composite key classes, the lazily loaded SLH-DSA backend and the typed loaders.
  * `signer.py` adds `MLDSA65Signer`, `MLDSA65Ed25519Signer` and `SLHDSASigner(alg=…)`.
  * `keys.py` adds typed `load_public_key(value, alg=None)` and `load_subject_public_key`, strict base64url, exact-length `verify_bytes` and `wire_signature`, and ML-DSA-65 issuer PEM files (PKCS#8 seed form).
  * `issue_capcert(subject_alg=…)`, `verify_receipt(server_subject_alg=…)`, and typed `PartyIssuerKey` and `TenTrustBackend`.
  * The `slh-dsa` extra is in `pyproject.toml`.
* **TypeScript (`typescript/src/`)**:
  * `pq.ts` adds composite keys, SPKI/PKCS#8 wrapping for `node:crypto`, `pqSupported()` feature detection and `PqSigner`.
  * `loadPublicKey(value, alg?)`, `subjectAlg` and `serverSubjectAlg` mirror Python.
  * Public key types widen from `KeyObject` to `PublicKeyLike` / `PrivateKeyLike`. That is a type-level API change for consumers.
* **Issuer (`issuer/`)**: type narrowing only. The hosted issuer still signs only EdDSA/ES256. Its `/v1/trust` already signs with every active key, so a dual-signed trust document needs no format change.
* **CI**:
  * The Python job adds an SLH-DSA run (`pip install -e ".[slh-dsa]"`).
  * The TypeScript job runs on Node 22 and Node 24. On 22, the PQ tests skip and the PQ algorithms fail closed.
* **Tests**:

  | Suite | Result | Baseline |
  |---|---|---|
  | Python, with the extra | 160 passed | 134 |
  | Python, without the extra | 156 passed, 4 skipped | 134 |
  | TypeScript, Node 24 | 91 passed | 82 |
  | TypeScript, Node 22 | 83 passed, 8 skipped | 82 |
  | Issuer | 14 passed, 1 skipped | 14 passed, 1 skipped |

  Typecheck and builds pass.

## Test vectors and independent cross-checks

* RFC 9964 Appendix A ML-DSA-65 JWS: verifies in Python and TypeScript.
* draft-ietf-jose-pq-composite-sigs-06 Figure 5 (ML-DSA-65-Ed25519):
  * The public key derived from the draft's all-zero seeds matches byte for byte.
  * The Ed25519 half of our signature over the draft's message is byte-identical to the draft's.
  * The draft signature verifies.
  * The ML-DSA half only verifies with `ctx = label`, which confirms the encoding.
* **Go standard library:** Python-signed ML-DSA-65 and composite CapCerts verify, and tampering is rejected. Go-signed CapCerts verify in Python. Seed-to-public-key derivation matches.
* **OpenSSL 3.5.9 CLI:** ML-DSA-65, SLH-DSA-SHA2-128s and SLH-DSA-SHA2-128f verify in both directions, tampering is rejected, and the SPKI prefixes match.
* **Python ↔ TypeScript:** CapCerts and hops signed in either language verify in the other.

The scripts are in `docs/pq/interop/`.

# Sizes and timings

## Document and header sizes (bytes)

CapCert JSON: EdDSA 587, ML-DSA-65 4931, composite 5025, SLH-DSA-128s 11002, SLH-DSA-128f 23311.

`X-CAAR-Hop` is `base64url(JCS(hop))`. The hop embeds the whole CapCert and, when chained, the parent hop (`MAX_HOP_DEPTH = 4`). Signatures and keys therefore pass through base64url twice, and each level of chaining roughly doubles the header.

| Issuer / subject alg | depth 1 | depth 2 | depth 4 |
|---|---|---|---|
| EdDSA / EdDSA | 1528 | 3138 | 6356 |
| ML-DSA-65 / EdDSA | 7320 | 14722 | 29524 |
| ML-DSA-65-Ed25519 / EdDSA | 7446 | 14972 | 30026 |
| SLH-DSA-128s / EdDSA | 15415 | 30911 | 61903 |
| SLH-DSA-128f / EdDSA | 31827 | 63735 | 127551 |
| ML-DSA-65 / ML-DSA-65 | 16560 | 33202 | 66484 |
| composite / composite | 16879 | | |
| SLH-DSA-128s / ML-DSA-65 | 24655 | | |
| SLH-DSA-128s / SLH-DSA-128s | 29347 | | |
| SLH-DSA-128f / SLH-DSA-128f | 62171 | | |

## Header limits

* Nginx defaults to 8 KB per request-header line (`large_client_header_buffers 4 8k`). Node.js defaults to 16 KB for all headers together (`--max-http-header-size=16384`). Other proxies and CDNs vary.
* **Live probe of the demo deployment.** `https://demo.caar-mcp.dev/health` accepted one padding header up to about 16,077 bytes and returned **HTTP 431** above that. The response carried `server: railway-hikari`. That matches Node's 16 KiB default, but I could not tell whether the limit is in the Railway edge or in the Node process.
* **Result:** with default limits, the only PQ case that works everywhere is a PQ issuer with an Ed25519 subject and no chaining (about 7.4 KB, under Nginx's 8 KB). That is why the brief's "fits comfortably" applies only to a bare 3.3 KB signature, not to a hop.
  * Depth 2 or more breaks Nginx defaults.
  * A PQ subject breaks Node's 16 KB limit.
  * SLH-DSA in a header is impractical; 128f breaks every default even at depth 1.
* MCP `_meta.caar` carries the hop in the JSON-RPC body, so it has no header limit. It costs bandwidth, plus the per-call verify time.
* The issuer's `X-CAAR-PoP` header carries one bare subject signature. With a PQ subject that is 4.4 KB (ML-DSA-65), 10.5 KB (128s) or 22.8 KB (128f).
* Mitigations, roughly in order of preference:
  1. PQ issuer, short-lived Ed25519 subjects. This is the recommendation and needs no transport change.
  2. CapCert by reference (`cert_id` plus thumbprint, cached by the verifier, fetched once).
  3. Parent hop by digest instead of embedding it.
  4. Single base64 encoding: carry JCS bytes, or move the hop into the request body.
  5. Raise limits where we control the server (Nginx `large_client_header_buffers`, Node `--max-http-header-size`). This does not help through third-party proxies.

Options 2–4 are wire-format changes (`caar.hop/v1`) and are not in this branch.

## Timings (median, one CapCert-sized message, single core)

| alg | Python sign | Python verify | Node 24 sign | Node 24 verify |
|---|---|---|---|---|
| EdDSA | 0.028 ms | 0.084 ms | 0.038 ms | 0.107 ms |
| ES256 | 0.024 ms | 0.064 ms | 0.038 ms | 0.086 ms |
| ML-DSA-65 | 0.46 ms | 0.15 ms | 0.64 ms | 0.17 ms |
| ML-DSA-65-Ed25519 | 0.75 ms | 0.25 ms | 0.81 ms | 0.37 ms |
| SLH-DSA-SHA2-128s | 212 ms | 0.28 ms | 275 ms | 0.47 ms |
| SLH-DSA-SHA2-128f | 10.7 ms | 0.75 ms | 12.7 ms | 0.82 ms |

ML-DSA costs well under a millisecond and doesn't matter at CAAR call rates. SLH-DSA-128s signing at about 0.2–0.3 s is fine for a root that signs rarely, such as trust documents or an offline root, but not for per-call hops.

# PQ TLS (separate concern)

* **What was observed.** `openssl s_client` (OpenSSL 3.5) offering `X25519MLKEM768` against `issuer.caar-mcp.dev:443` and `demo.caar-mcp.dev:443` negotiated **TLS 1.3 with the hybrid group X25519MLKEM768**. Both are served by Railway's edge (`server: railway-hikari`, region iad1), and no Cloudflare headers were seen.
* **What this protects.** The key exchange resists harvest-now-decrypt-later for clients that offer the group: current Chrome, Firefox and Safari, Go 1.24+, OpenSSL 3.5+ and Node 24.
* **What it does not protect.**
  * The server certificate is classical: an ECDSA P-256 key, `ecdsa-with-SHA384`, Let's Encrypt/ISRG chain. TLS server authentication is not post-quantum. No public WebPKI CA issues ML-DSA certificates today.
  * We do not control this. It is Railway's edge configuration, and it could change.
  * Clients that do not offer the group fall back to classical X25519.
  * It does nothing for CAAR signatures, which are verified end to end, independently of TLS.

# Rollout

1. **Land the library support (this branch).** EdDSA default, PQ optional, and no hosted change.
2. **Issuer root.**
   * Generate a `ML-DSA-65-Ed25519` issuer key in a KMS/HSM or an offline store. Composite PEM files are deliberately not defined.
   * Publish it in `/v1/trust` next to the current Ed25519 key `ed-2026-11`.
   * The trust document is then signed by both keys (dual-signed JWKS). Old verifiers keep using Ed25519, and new verifiers pin the composite key by `key_id` and `alg`.
3. **Issue CapCerts under the composite key** to verifiers that accept it, keeping Ed25519 subjects. The header stays at about 7.4 KB. Retire the Ed25519 issuer key once all verifiers have upgraded.
4. **Receipts.** Servers that need long-term non-repudiation sign receipts with ML-DSA-65 or the composite. Receipts travel in bodies, so size does not matter.
5. **Subjects.** Move subject keys to PQ only after the hop transport change (CapCert by reference, parent by digest, single encoding).
6. **TypeScript runtimes.** PQ requires Node ≥ 24.7. CI already covers Node 24. The issuer and demo services on Railway run Node 22 today, so moving them is a prerequisite for steps 2–4 there.

# Decisions and open questions for Edmond

1. **Hybrid name.** Use `ML-DSA-65-Ed25519` (IETF), with no `Ed25519+ML-DSA-65` alias. This is implemented. The JOSE composite draft is not yet in the IANA registry, so the name or the domain-separation label could still change before RFC.
2. **SLH-DSA set.** `SLH-DSA-SHA2-128f` was dropped from draft-ietf-cose-sphincs-plus (128s and SHAKE-128s remain). Recommendation: use `SLH-DSA-SHA2-128s` if SLH-DSA is wanted at all, and keep 128f as experimental, or remove it. Rust/Go/OpenSSL peers can only interoperate on names that both sides implement.
3. **Root algorithm.** Composite (conservative, still safe if either primitive breaks, draft-stage) or plain `ML-DSA-65` (an RFC, simpler, about 100 bytes smaller). Recommendation: composite for the root now.
4. **Dependency risk.** pqcrypto is Beta and unaudited, and liboqs is not for production. Both stay optional and out of the default path. Production issuers should keep ML-DSA on pyca/cryptography or Node, or use a KMS/HSM.
5. **Node 22.** The TypeScript PQ paths fail closed on Node 22. Moving the Railway services and documented minimums to Node 24 is a separate decision.
6. **TypeScript API types.** Widening `KeyObject` to `PublicKeyLike` / `PrivateKeyLike` may break strict consumers at compile time. Consider a minor-version bump (0.6.0).
7. **Hop transport.** Decide whether to design `caar.hop/v1`: CapCert by reference, parent by digest, single encoding.
8. **Key storage.** There are no file formats for composite or SLH-DSA issuer keys. ML-DSA-65 PKCS#8 PEM works today.
9. **Known gap.** `TrustCache` and `CachedRegistry` string-key paths cannot type an SLH-DSA issuer, because the 32-byte key reads as Ed25519. ML-DSA and composite issuers work. The fix is to carry `alg` through those caches.
10. **Strict base64url hardening.** Python now rejects non-canonical base64url for all algorithms. That is a behaviour change: documents with stray characters, previously accepted, now fail. This is intentional.
