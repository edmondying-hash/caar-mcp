# CAAR-MCP design

0.6.0 replaces the v0 hop with the compact `caar.hop/v1` token below (a breaking change; see "Hop v1" at the end). v0.2 was the MCP attestation slice: CapCert, signed hops, and receipts, carried in MCP `_meta.caar`, plus a durable nonce file, a hop freshness window, an encrypted issuer key, and cert revocation. v0.3 adds the same checks for plain function calling, including a tool-list check before a model sees the definitions. The function-calling wire format is below and in `docs/FUNCTIONS.md`.

The v3 technical specification and the MCP implementation guide were the named inputs. Those PDFs were not mounted in the environment that built this tree, so this file is not a section-numbered redline of the draft. It records the wire format that is actually signed, and the places v0 refuses to copy the failure modes the review called out or to include the rest of the v3 runtime.

## Wire format

Signatures are over the RFC 8785 (JCS) bytes of the document with the signature field removed. CapCert `tool_digests` pins, tool-binding documents, and manifest hashes are lowercase SHA-256 hex. Hop claims (`cap`, `bck`, `par`, `tdg`, `adg`) and receipt binding (`hop`, `tool_digest`, `args_digest`, `result_digest`) are unpadded base64url SHA-256: 32 bytes, 43 characters, no `=`. Public keys and signatures are unpadded base64url.

`alg` is optional. Absent `alg` means `EdDSA`, so existing Ed25519 documents still verify. `ES256` must be written explicitly. The verifier takes the algorithm from the trusted key and rejects a document whose `alg` disagrees (`alg_mismatch`). Any other value, including `none`, is `unsupported_alg`. `alg` never selects the primitive.

* **EdDSA.** Ed25519. Public key is the raw 32 bytes. Signature is the raw 64 bytes.
* **ES256.** ECDSA on P-256 (secp256r1) with SHA-256. Public key is the SEC1 uncompressed point, 65 bytes `0x04 || X || Y`, checked on-curve. Compressed points, other curves, and off-curve points are `malformed`. Signature is JOSE raw `r || s`, two 32-byte big-endian integers. `s` must satisfy `1 <= s <= n/2` where `n` is the P-256 order. High-S, zero, and out-of-range components are rejected as an invalid signature. Signers emit low-S.
* **ML-DSA-65** (optional, post-quantum). FIPS 204 ML-DSA-65, JOSE `alg` as registered by RFC 9964. Public key is the raw FIPS 204 `pkEncode` output, exactly 1952 bytes. Signature is the raw FIPS 204 `sigEncode` output, exactly 3309 bytes. Pure ML-DSA (Algorithm 2, `ML-DSA.Sign`) with an empty context string; HashML-DSA is not accepted. Signing is hedged (randomized); verifiers do not depend on determinism.
* **ML-DSA-65-Ed25519** (optional, post-quantum/traditional composite). The composite of draft-ietf-jose-pq-composite-sigs-06 and draft-ietf-lamps-pq-composite-sigs. Public key is `mldsa65_pk (1952) || ed25519_pk (32)` = 1984 bytes. Signature is `mldsa65_sig (3309) || ed25519_sig (64)` = 3373 bytes. Both components sign `M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512" || 0x00 || SHA-512(M)`, where `M` is the JCS body. The ML-DSA component uses `ctx = "COMPSIG-MLDSA65-Ed25519-SHA512"`; the Ed25519 component is plain Ed25519 over `M'`. Both must verify. The application context is always empty (the `0x00` length byte). Component keys are generated together and are never used on their own.
* **SLH-DSA-SHA2-128s** and **SLH-DSA-SHA2-128f** (optional, experimental). FIPS 205, pure `slh_sign` / `slh_verify`, empty context; HashSLH-DSA is not accepted. Public key 32 bytes (`PK.seed || PK.root`). Signature exactly 7856 bytes (128s) or 17088 bytes (128f). draft-ietf-cose-sphincs-plus-11 registers only the `s` sets (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`); `SLH-DSA-SHA2-128f` was dropped from the draft in May 2026 and is kept here only as an experimental name.

Post-quantum keys and signatures use the same unpadded base64url as above, with no ASN.1/DER wrapping, and every verifier checks the exact byte length before the primitive runs. Wrong-length keys are `malformed`; wrong-length signatures are an invalid signature. The `alg` names are the JOSE strings, case-sensitive, one name per algorithm. Aliases such as `Ed25519+ML-DSA-65` are `unsupported_alg`.

Key typing. A 32-byte public key is Ed25519 unless a trusted context says otherwise: SLH-DSA keys are the same length, so they are never inferred from length. The algorithm of a key comes from the configured trust anchor, from `PartyIssuerKey.alg`, or from the issuer-signed `subject_alg` of a CapCert, never from the document under verification. 1952-byte and 1984-byte keys are unambiguous and may be typed by length. A document whose `alg` disagrees with the key's algorithm is `alg_mismatch` before any primitive runs, so a composite issuer cannot be downgraded to a bare EdDSA signature by dropping or editing `alg`.

`issuer_key_id` on a CapCert is a lookup hint for a trust anchor that holds more than one issuer key. It is not a key. Absent, the anchor's primary key is used. Present and unknown, verification fails with `unknown_key_id` and does not try the other keys. `signer_key_id` on a hop, receipt, or manifest is a signed hint for the subject signer. The verification key is still the CapCert subject public key.

CapCert (`caar.capcert/v0`), signed by the issuer:

* `subject_public_key` is inside the signed body. That is the only hop verification key.
* `role`: required `"caller"` or `"server"` (`ROLE_CALLER`, `ROLE_SERVER`). Missing or invalid values are rejected with `malformed`. Verifiers enforce `expected_role="caller"` on hops and `expected_role="server"` on server certs and `caar.tool-manifest/v0` (`role_violation` on mismatch).
* `epoch`, `not_before`, `not_after`. Default life is 24 hours when the caller sets neither end. `expires_at` is written as the same instant and still accepted, so v0 callers keep working. If both are present they must match. `capcert_expired` and `capcert_not_yet_valid` are unchanged.
* `cert_id` is what a revocation list names. `sign_revocation_list` produces a signed `caar.revocations/v0` document (`issuer_id`, `issued_at`, `not_after`, sorted `revoked`, signature); `verify_revocation_list` checks the signature and validity window under the pinned issuer key before returning ids, and `load_signed_revocation_list` refuses unsigned files. `verify_capcert(..., revoked=ids)` rejects a listed id with `revoked` after the signature check. The issuer's `GET /v1/revocations` signs the list with its active issuing key. Legacy unsigned files still load only when no verification key is supplied and `require_signed` is false.
* `allowed_tools`, `allowed_scopes` (sorted, unique, exact strings)
* `tool_digests`: optional map of tool name to the binding digest below. A server cert must pin every tool it serves. A caller cert may pin a tool; if it does, the hop's `tool_digest` has to match.
* `anchor`: optional. Names the trust-anchor backend, `ten` or `chain:<registry-id>`. A certificate that omits it is `ten`. `issue_capcert` omits the field unless the caller passes `anchor`, so certificates issued the v0.4 way stay byte-identical. Unknown kinds, and anchors the verifier's policy does not accept, are `anchor_not_accepted`.
* `issuer_party_id`: optional. The party that owns the issuer key. Omitted means `issuer_id` is that party. When present it must equal `issuer_id`. A key registered to a different party is `issuer_party_mismatch`.
* `alg`: optional issuer signature algorithm, `EdDSA` or `ES256`. Absent means EdDSA. A P-256 issuer key requires `ES256`. Anything else, including `none`, is `unsupported_alg`. A supported value that disagrees with the registered key is `alg_mismatch`. The registered key's algorithm is authoritative.
* `subject_alg`: optional algorithm of `subject_public_key`. Absent means EdDSA. Hops signed by that subject must use the same algorithm.
* `issuer_key_id`: optional lookup hint among the party's registered keys. Unknown ids are `unknown_key_id`. It is never a key.
* Unknown top-level fields are rejected with `malformed` (except `issuer_public_key`, whose mismatch still raises `capcert_key_mismatch`).

Tool binding (`caar.tool-binding/v0`), one digest:

```text
sha256(JCS({
  runtime,          # "cpython-3.12" or "node-22": pins are per runtime line
  name, description, input_schema,
  code_sha256,      # sha256(inspect.getsource)
  bytecode_sha256,  # sha256(co_code) / normalized JS token stream
  consts_sha256     # canonical fingerprint over code metadata/consts and bindings
}))
```

Re-issue a CapCert when upgrading the interpreter or runtime line; the signed manifest carries the same `runtime` field so a gateway can verify the commitment without running that interpreter. Manifests without `runtime` still verify for compatibility.

Hop (`caar.hop/v1`), a compact token signed by the CapCert subject. It replaces the v0 JSON envelope outright (0.6.0; there is no v0 acceptance path):

```text
token        = B64U(claims_bytes) "." B64U(sig)
claims_bytes = JCS(claims)                       # must be exactly canonical
sig          = Sign(subject key, "caar.hop/v1" || 0x00 || claims_bytes)
token digest = unpadded base64url SHA-256 of the token's ASCII bytes
```

`B64U` is unpadded base64url, strict: no `=`, no `+`/`/`, no whitespace, and decode(encode(x)) must round-trip. The token is at most 32768 characters and has exactly one `.`. The claims must be the exact RFC 8785 bytes of the decoded object, so re-ordered keys, whitespace, and duplicate keys are `malformed` even under a valid signature. The `caar.hop/v1\0` prefix is domain separation: CapCerts, receipts, manifests, and the issuer's `X-CAAR-PoP` all sign JSON that starts with `{`, so no other CAAR signature can be replayed as a hop and the reverse.

| Claim | | Meaning |
|---|---|---|
| `v` | required | `"caar.hop/v1"` |
| `alg` | required | Signature algorithm. Must equal the algorithm of the CapCert subject key (`subject_alg`). No default. |
| `cap` | required | Unpadded base64url SHA-256 of JCS(signing CapCert): the cert is referenced by digest, not embedded |
| `bck` | optional | Backing CapCerts by the same unpadded base64url digest, for `require-all` anchor policies. Sorted, unique, non-empty, never containing `cap`. |
| `aud` | required | Target server `subject_id` |
| `ctx` | required | Request context: `mcp:tools/call`, `fn:call`, or `http:<METHOD> <target>` (upper-case method, origin-form target with query). Printable ASCII, single spaces, ≤ 1024 chars. |
| `tool`, `scp`, `tdg` | required | Tool name, sorted unique scopes, and the tool-binding digest as unpadded base64url. The CapCert pin stays lowercase hex; `tdg` is those same 32 bytes. |
| `adg` | required | Unpadded base64url SHA-256 of JCS(arguments) (MCP, function calls) or of the raw HTTP body |
| `iat`, `exp` | required | Integer Unix seconds. `iat < exp`, both inside the CapCert window. |
| `jti` | required | 22–128 base64url characters (≥ 128 bits). The replay nonce; replaces v0 `hop_id` and `nonce`. |
| `dsg` | optional | Downstream grant `{tools, scopes}`, sorted unique. Absent means no child call. |
| `par` | optional | Parent hop by the unpadded base64url token digest |

Unknown claims are `malformed`. There is no key, no key id, and no CapCert in the token: the verification key is the `subject_public_key` of the CapCert whose JCS digest is `cap`.

Presentation (`caar.present/v1`), unsigned, carries the artifacts a cold verifier needs:

```text
{"v": "caar.present/v1", "capcerts": [CapCert...], "hops": [parent token...]}
```

At most 16 CapCerts (64 KiB each) and 8 hop tokens; unknown fields are `malformed`. Entries are looked up only by the digest the verifier computes, so a presentation can supply bytes but cannot choose what a digest means; a look-alike or modified CapCert simply does not answer for `cap`. Carriers: MCP `params._meta.caar.present`, the function-call `present` field, or HTTP `X-CAAR-Present: B64U(JCS(presentation))` when it fits the header budget (7680 bytes by default). A presentation that does not fit is sent once to a preflight endpoint (`accept_presentation`), which verifies every artifact all-or-nothing and caches the result; the following calls carry only the token.

Artifact cache (`ArtifactCache` / `ArtifactStore`). Separate LRU tables for CapCerts and hop tokens, keyed by the computed digest. An entry stores canonical bytes and is re-parsed on every read, so a caller cannot mutate it. Bounds: 1024 entries, 64 KiB per artifact, 1 hour, and never past the CapCert `not_after` or the hop `exp`. An artifact enters the cache only after the whole hop verified. Cache hits are re-verified on every use, including the anchor, revocation list, and lifetime, so the cache saves bytes on the wire and is never a trust decision.

Verification order (`verify_hop` / `verifyHop`). Callers pass `expected_audience`, `expected_ctx`, and exactly one of `arguments` or `body`.

1. Strict token decode, canonical-claims check, claim shape.
2. Resolve `cap` and `bck` from the presentation, then the cache. Anything missing is `artifact_unknown` with `missing: ["capcert:<base64url>" | "hop:<base64url>"]`, raised before any signature work and before a nonce is consumed.
3. Verify each CapCert under the trust anchor (role `caller`, tool, revocation, epoch, lifetime) and the anchor policy.
4. `alg` must equal the subject key's algorithm (`alg_mismatch`, `unsupported_alg`); then the signature over the prefixed claims.
5. Lifetime inside the CapCert window, `future` (30 s skew), `stale` (300 s freshness), `hop_expired`.
6. Caller grant: tool, scopes, `tdg` pin.
7. Parent (`par`), recursively, at most `MAX_HOP_DEPTH` = 4 parents. A parent is checked as evidence: same steps, no `aud`/`ctx`/`adg` and no nonce. The child must fit the parent's `dsg`, must not outlive it, and must not repeat any `jti` in the chain.
8. Leaf only: `aud`, `ctx`, and `adg` against this request.
9. Record `jti` in the nonce store (`replay` on a duplicate), then cache the CapCerts and parent tokens that verified.

Receipt (`caar.receipt/v1`), signed by the server subject key:

* `hop`: unpadded base64url SHA-256 of the hop token that authorized the call (replaces v0 `hop_id` and `nonce`)
* `tool_name`, `tool_digest`, `args_digest`, `result_digest` (the result content, excluding `_meta`). Those three digests use the same unpadded base64url SHA-256 as the hop claims.
* `server_cert_id`, `issued_at`, `status`, optional `alg` and `server_key_id`. Unknown fields are `malformed`. `verify_receipt` takes the token, the `SignedHop`, or the `VerifiedHop` and checks the digest and the copied fields.

MCP:

* request `params._meta.caar = {v: "caar.mcp/v1", hop: <token>, present?: <presentation>}`; unknown fields are `malformed`
* result `_meta.caar = {v, receipt, server_capcert}`
* a refusal carries `data.caar_code`, plus `data.missing` for `artifact_unknown`

The client checks the returned CapCert against the cert it was configured with (JCS digest equality) and checks the receipt under that cert's subject key. A key carried on the receipt is not consulted.

## Rules that replace the broken patterns

1. **JCS, not `sort_keys`.** `json.dumps(..., sort_keys=True)` sorts by Unicode code point and does not use the ECMAScript number format. RFC 8785 sorts object keys by UTF-16 code units. The test vector is RFC 8785 section 3.3, plus a key above U+FFFF where `sort_keys` and JCS disagree. Implementation is `rfc8785` 0.1.4 (Trail of Bits).

2. **Hop verification key is the CapCert subject.** The v1 token carries no key: the verifier loads `subject_public_key` from the CapCert whose JCS digest is `cap`, and a token claim such as `public_key` is an unknown claim (`malformed`). The hop `alg` is required and must match that subject key and the CapCert `subject_alg`.

3. **Issuer key is the trust anchor.** CapCert verify uses the party's registered key selected by `issuer_key_id`, or the single registered key when that field is absent. The registered key's `alg` is authoritative. If the document echoes `issuer_public_key`, that echo must equal the selected key. A self-signed cert that names the attacker's key is rejected. A bare `TrustAnchor` is the one-party `ten` backend. Extra rotation keys are `TrustAnchor.keys`. See below.

4. **One tool digest.** Description, schema, and code are not three unsigned fields. Tampering any one of them changes the digest the server cert pins, and the middleware refuses the call before the tool runs.

5. **Time and replay.** `not_before <= now < not_after` for the cert. The hop must fall inside the cert window, inside the 300 second freshness window, and inside 30 seconds of future skew, and `now < hop.expires_at`. The leaf hop's `jti` is recorded only after hop authentication, freshness, caller grant, delegation, `aud`, `ctx`, and `adg` checks pass (before server policy and live digest checks); an `artifact_unknown` miss never consumes it. `verify_hop` rejects a nonce store whose `.window` is shorter than `freshness_window` (`malformed`). `NonceStore.check_and_record(nonce, issued_at)` returns false on a duplicate. `SqliteNonceStore` uses WAL, `idx_nonces_issued_at` index, `BEGIN IMMEDIATE`, `busy_timeout=5000`, a lock-guarded reusable connection, and `INSERT` against a primary key, so concurrent threads or processes cannot both observe success, and a new process on the same file still rejects the nonce. Entries older than the freshness window are deleted. `MemoryNonceStore` / `NonceCache` is process-local and bounded; at capacity it evicts the oldest `issued_at` entry instead of refusing valid hops. `PostgresNonceStore` (Python and TypeScript) shares replay state across hosts with `INSERT ... ON CONFLICT DO NOTHING`. `AsyncNonceStore` is the same contract with `async def check_and_record` (Python) or a Promise (TypeScript). `AsyncMemoryNonceStore` and `AsyncSqliteNonceStore` implement it. The SQLite one runs the sync store on a worker thread in Python (`asyncio.to_thread`) and serializes callers on the event loop in TypeScript. `verify_hop_async` uses it. The sync stores and `verify_hop` are unchanged. `SyncNonceStoreAdapter` wraps a sync store for the async path. Parent hops (by `par` digest) are evidence and do not consume a nonce.

6. **Downstream is attenuation.** A child tool and its scopes must be subsets of the parent `dsg` grant, and a child `dsg` must be a subset of that grant. A child must not outlive the parent. Missing `dsg` means no child call. A chain is at most 4 parents deep and may not repeat a `jti`.

7. **Epoch rollover grace.** `cert.epoch` must be in `[anchor.epoch - epoch_grace, anchor.epoch]`; `epoch_grace` defaults to `0` (exact match) and is available on `TrustAnchor`, `PartyIssuerKey`, and `CachedIssuer`. Earlier epochs are accepted during a rollover; future epochs are refused. There is no epoch gossip.

## Trust-anchor backends (v0.5)

Verification asks a backend whether an issuer is trusted for a CapCert right now: issuer key, subject, role, scopes, and time. The backend returns the issuer public key that must verify the signature, or raises an existing typed error (`capcert_key_mismatch`, `capcert_epoch_mismatch`, `scope_violation`, `role_violation`, `revoked`). A key inside the certificate is never the verification key by itself.

TEN is not an issuer. Each party (`party_id`, for example `pty_...`) signs CapCerts for its own agents and adapters with its own root key. `TenTrustBackend` is a registry of those keys. Every key carries `alg` (default `EdDSA`) and an optional `key_id`, plus an epoch and a revocation flag. A CapCert is bound to the party that owns the signing key: `issuer_id` is that party, and optional `issuer_party_id` must name the same party when it is present. Verification fails with `issuer_party_mismatch` when the key is registered to a different party, and with `revoked` when that key is revoked. Optional `TenRelationship` records narrow the cert by role, subject, scopes, and tools. With no relationships, the signed CapCert is still the grant.

A `TrustAnchor` is a one-party registry: its `issuer_id` is the party and its public key is that party's EdDSA key with no `key_id`. Certificates that omit `issuer_party_id` take the historical check order, so existing certs keep verifying. Passing a bare `TrustAnchor` still builds an accept-ten-only registry.

The verifier holds a registry of backends and an acceptance policy, at server scope and optionally per tool:

* **accept-ten-only** (default). Only `ten` is accepted.
* **accept-any-of** a set of anchor ids. One CapCert from any of them is enough.
* **require-all**. The call must present a CapCert from every id in the set (`capcert` plus `backing_capcerts` on the hop; the server's primary cert plus `server_backing_capcerts`). `verify_capcert` on one certificate checks that its anchor is a member. Coverage is enforced on the call.

The same issuer public key must not be trusted by two backends. Registration and every verification check that and raise `anchor_key_conflict`.

`CachedRegistryBackend` (`chain:<registry-id>`) is an in-memory test double of a synced registry cache. It stores issuer keys, receiver-owned grants, and revocations. `trust` refuses the certificate when `now` is before `synced_at` or more than `max_age` after it (`anchor_cache_stale`, fail closed). It does not open a chain RPC. Nothing in this package speaks to a chain.

## Future work: on-chain CapCerts

Participants will self-issue CapCerts under an on-chain DID whose key can rotate (for example `did:ethr`). Receivers grant relationships on-chain, receiver-owned, in the same role `allowedDocTypes` plays for TEN. A registry contract with timelocked governance stores DID keys, grants, and revocations. Verifiers sync that contract in the background and verify from a local cache with a max-staleness limit, failing closed past it. The call path does not make a chain RPC. `CachedRegistryBackend` is the stand-in for that cache. The contract, the sync job, and DID resolution are not in v0.5.

## Future work: on-chain CapCert

The planned path is a Rust program on Solana, not a Solidity contract, so verification cost is not exposed to EVM gas spikes. A full ML-DSA-65 or SLH-DSA verify likely exceeds Solana's 1.4 million compute units per transaction. Until a native post-quantum verify syscall exists, verification stays off-chain and the chain holds a small anchor: the cert id, the thumbprint, and the issuer key id. Measure the compute-unit cost on devnet before any mainnet work.

[`prototypes/chain_registry`](prototypes/chain_registry/README.md) simulates the chain-neutral part: post-quantum signed records, guardian recovery, and the verifier's sync. The ledger orders digests only. It does not choose a chain.

## Cuts relative to the v3 runtime

Left out on purpose, because this slice is the middleware and the certificates, not the rest of the draft:

* shells and any claim that a shell is sandboxed
* SQL statement hash chains
* federation across issuers or administrative domains
* AI self-healing or automatic re-issue
* An HSM or KMS inside the library. Signing goes through `Signer` (`sign(bytes) -> signature`, algorithm, public key, optional key id) so a remote signer can replace the in-process key. `Ed25519Signer` and `ES256Signer` are in-process. Async signing uses `sign_async` (Python) or `Promise` (TypeScript); the async path takes a signer with no synchronous `sign` and puts ES256 output in the low-S `r‖s` wire form. The libraries ship no KMS client. The issuer service (below) ships an AWS KMS signer for `ES256` and `EdDSA`. Elsewhere the encrypted PKCS#8 PEM remains the default custody for a key that lives on disk, and after load that private key is in process memory.
* a replay store shipped with the library for multi-host deployments. SQLite is one file on one machine; `PostgresNonceStore` takes an injected driver (psycopg 2/3 connection or pool) so operators who need one shared state can supply Postgres, but the library itself stays dependency-minimal and ships no client for any database.

Scope strings are not hierarchical. The draft's sample code, where a signature was checked against a public key taken from the envelope, is not ported.

## Known limits of what v0.2 does check

* Loading the encrypted PEM decrypts the issuer key into process memory. A memory read forges certs. The public PEM is all a verifier should be given. (The issuer service can instead hold its key in AWS KMS; a memory read there yields credentials that can sign until revoked, not the key.)
* SQLite replay state is local. Copying the file to another host copies the nonces; not copying it reopens replays. Two servers do not share it.
* `inspect.getsource` reads the file at the function's line number. A `__code__` patch that leaves that file mapping alone is caught because `co_code`, recursive `CodeType` metadata (`co_consts`, `co_names`, `co_freevars`, `co_cellvars`, `co_varnames`), `__defaults__`, `__kwdefaults__`, and `__closure__` cells are also inside the digest. Changes outside those structures (such as mutated module globals or C extensions) are not covered.
* Arguments and schemas must be JCS values. Non-finite floats are rejected. Prefer integers inside the I-JSON range (±(2^53−1)); `rfc8785` refuses integers a float64 cannot round-trip.
* `MCPServer.middleware` is provisional in mcp 2.3.0, and the live function is read from `_tool_manager`. A later SDK can move either one. Only `tools/call` is gated; `resources/read` and `prompts/get` pass through unchanged.
* After a verified hop is accepted, a later policy failure (for example a poisoned tool) has already consumed the nonce. The client must sign a new hop. The tool still does not run.
* Clock rollback can make a purged nonce acceptable again on a newly signed hop. The old envelope still fails if it is outside the freshness window. Hop `issued_at` may sit at most 30 seconds in the future. Standalone `verify_receipt` defaults to 60 seconds future skew and 5 minutes max age; `CaarClientMiddleware` and `FunctionCaller` pass their configured `max_future_skew` (default 30 seconds) when verifying receipts.

## Function calling (v0.4)

Function calling reuses the CapCert, hop, and receipt documents above. `caar.functions/v1` is the outer call. `caar.tool-manifest/v0` is the signed fingerprint a service publishes for a gateway. Provider JSON is not signed as a blob; the signed bytes are still RFC 8785 of the hop, the CapCert, the binding document, the manifest, and the result document.

CapCert fields keep their names:

* `allowed_tools` — function names
* `tool_digests` — `tool_binding_digest` (`caar.tool-binding/v0`) at issue time
* `allowed_scopes` — exact strings the function's required scopes are drawn from

`issue_function_capcert` writes that cert with `role="server"` by default (pass `role="caller"` for caller certs). A server cert and a caller cert both pin the digests.

Tool list, checked by `verify_tool_list` before the bytes are eligible to be shown to a model. Two shapes, and no other keys:

* OpenAI: `{type: "function", function: {name, description, parameters}}`
* Anthropic: `{name, description, input_schema}`

`parameters` and `input_schema` are the schema inside the binding digest. The digest is recomputed from those three fields plus the registered callable (source, bytecode, recursive code metadata, defaults, and closures). A description edit, a hidden schema property, or any extra key is `tool_poisoned`. A name absent from the cert is `scope_violation`. The trust anchor verifies the CapCert before the pin is read. This check runs in the process that holds the callables. Over MCP, `tools/list` carries the same signed `caar.tool-manifest/v0` under `_meta.caar.manifest` when the server CapCert allows at least one tool; `CaarClientMiddleware.list_tools` / `verify_tools_list` verifies it before exposing the listing. Argument objects are validated against the signed JSON Schema by default (a built-in validator covers `type`, `properties`, `required`, `additionalProperties`, arrays, enums, patterns, numeric bounds, and combinators); pass `argument_validator` / `argumentValidator` to replace it with an application validator. `FunctionRegistry` accepts synchronous and `async def`/Promise handlers; use `dispatch_async` / `dispatchAsync` for async ones. Optional `on_event` / `onEvent` callbacks on verification and middleware paths receive `{event, ...fields}` records; observer exceptions are swallowed.

A gateway that does not hold the callables verifies `caar.tool-manifest/v0` instead. The service signs it with its `role="server"` CapCert subject key over RFC 8785 bytes (`sign_tool_manifest` and `verify_tool_manifest` enforce `expected_role="server"`). The body is `service_id`, `issued_at`, `not_after`, the embedded service CapCert, and one entry per tool: `name`, `description`, `input_schema`, `binding_digest`, and the three code hashes from the binding document. The gateway rebuilds the binding digest from the model-facing name, description, and schema plus those hashes, and requires the issuer pin. Multiple replicas of the same `service_id` publishing identical tool entries are accepted; conflicting definitions across manifests raise `malformed`. `unknown_tool`, `tool_poisoned`, `role_violation`, `manifest_signature_invalid`, `manifest_expired`, `manifest_not_yet_valid`, `revoked`, and the existing CapCert codes are the refusals. `GET /manifest` on the function HTTP and ASGI apps returns the document `publish_manifest` last signed; if the manifest's 1-hour TTL has elapsed while `server_capcert` is still valid, `GET /manifest` transparently refreshes it when live code still matches the CapCert and previous published pin, or refuses with HTTP 503 (`caar_code`) if code drifted. At call time the service re-verifies the published manifest with `check_expiry=False` (keeping full CapCert expiry/revocation checks) so calls do not break after 1 hour while still refusing any code swap after publication with `tool_poisoned`.

Model output is parsed, not trusted. OpenAI `function.arguments` is a JSON string. Anthropic `input` is an object. The hop's `args_digest` is SHA-256 of the JCS object, so the raw string is not what is signed.

Request:

```text
{v: caar.functions/v1, name, arguments, hop: <token>, present?: <presentation>}
```

`hop` is a `caar.hop/v1` token with `ctx = "fn:call"`. `present` is optional once the verifier's cache holds the CapCert (`FunctionCaller(present=False)`). `tool` is the function name. `audience` is set to the target server CapCert's `subject_id` and verified on dispatch (`audience_mismatch`). `tool_digest` is the server cert's pin, not a digest the caller recomputes from a swapped function. The signature is the caller CapCert subject key. Freshness, replay (`NonceStore`, including `SqliteNonceStore`), role, audience, and scope checks are the hop checks. The verifier then requires the registered function's scopes, recomputes the live binding digest, and binds arguments with `inspect.signature(fn).bind(**arguments)` (bad parameter names/missing args fail cleanly with `malformed` rather than an unhandled 500). Mismatch with the CapCert pin, or with the published manifest when one exists, is `tool_poisoned` and the callable is not invoked. That is what catches a code swap after a clean listing or after publication.

Response on success: `{v, ok: true, name, result, is_error, receipt, server_capcert}`. The receipt is `caar.receipt/v1`. `result_digest` covers `caar.result/v0` with the return value in `structured_content.result` and a text block. `verify_response` binds that digest to the result and binds `args_digest` to the arguments on the signed request. The receipt key is the pinned server subject, not a key carried on the receipt.

`FunctionVerifier.handle_request` returns that object, or `{v, ok: false, caar_code, message}` (plus `missing` for `artifact_unknown`), and does not raise `CaarError`. `POST /call` and `GET /manifest` on `function_http_server` (stdlib) and `function_asgi_app` (including clean `http.disconnect` handling) speak JSON. The HTTP body is not the signed bytes. The server does not terminate TLS.

Hop and receipt codes add `audience_mismatch` and `role_violation` alongside `tool_poisoned`, `scope_violation`, `replay`, `stale`, `future`, `hop_signature_invalid`, `args_digest_mismatch`, `receipt_invalid`, `malformed`. The manifest adds `unknown_tool`, `manifest_signature_invalid`, `manifest_expired`, and `manifest_not_yet_valid`. Issuer, revocation, and certificate lifetime keep the CapCert codes.

Limits that are specific to this path: the local listing check still needs the callables; the manifest's code commitment is a hash, not the source; a description that was already poisoned when the issuer signed the digest is not something the gateway can detect; Python still also binds arguments with `inspect.signature`; OpenAI `strict` and Anthropic `cache_control` are rejected rather than signed; return values must be RFC 8785 values. Key custody, the local nonce file, and the lack of a measured runtime are the v0.2 limits above.

## CapCert issuer (`issuer/`)

The issuer service signs the CapCert document above. It does not add a version. Every certificate it issues sets `anchor` to `ten`, `issuer_id` and `issuer_party_id` to the configured party, `epoch` to the configured epoch, `alg` (including explicit `EdDSA`), `subject_alg`, and `issuer_key_id`. The signature is `issueCapcertAsync` under the active key. Only that key signs. Other published keys remain on `GET /v1/trust` so TEN can still verify certificates from the previous key.

From 0.7.0 `GET /v1/trust` is `caar.ten-trust/v1` (see [Two-tier root](#two-tier-root-070)): the pinned root, root-signed delegations for the issuing keys, root revocations, and signatures by the delegated issuing keys. (0.6.x published `caar.ten-trust/v0` with a flat `keys[]` list and a `revoked` flag; v0 is no longer produced or read.) A signing key is either an encrypted PKCS#8 PEM or an AWS KMS key (`ES256` on `ECC_NIST_P256`, `EdDSA` on `ECC_NIST_EDWARDS25519`). A KMS entry carries a pinned `public_key`; at startup the issuer checks the key ARN, `KeySpec`, `KeyUsage`, signing algorithm, and public key against the pin and signs a probe, and refuses to start on any mismatch. Every KMS signature is verified under the pin and ES256 output is converted from DER to low-S `r‖s` before use. A KMS failure during issuance is `503` with nothing stored. `key_id` stays a short local id; the ARN is never in a signed document or a log line. Production refuses PEM signing keys unless `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1`. TEN pins the root; a new issuing key is enrolled only by a root delegation, never by the trust document's own signatures. Demo mode may publish an ephemeral `ML-DSA-65` or `ML-DSA-65-Ed25519` issuer when `CAAR_ISSUER_DEMO_ALG` is set. Production ignores that variable and still loads `CAAR_ISSUER_KEYS`. Subject keys are Ed25519 or P-256. `CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1` is demo-only: demo mode then also accepts `ML-DSA-65`, `ML-DSA-65-Ed25519`, and `SLH-DSA-SHA2-128s` subjects. Production mode ignores the variable and logs a warning. A PQ subject must declare `subject_alg` (its key is never typed by length), client policies may then pin PQ keys, and the `X-CAAR-PoP` length cap follows the declared alg (512 characters classical; 4412, 4498, and 10475 for the three PQ algs). `SLH-DSA-SHA2-128f` is not offered: its 17 KB signature fits neither the PoP nor the hop header.

`GET /v1/revocations` returns a signed `caar.revocations/v0`: `{v, issuer_id, issued_at, not_after, revoked, signature}` signed by the active issuing key. Consumers verify it with `verifyRevocationList` / `verify_revocation_list` under the pinned issuer key and pass the resulting ids to `verifyCapcert(..., { revoked })`; `loadSignedRevocationList` refuses unsigned files. The issuer does not push revocations.

Issuance authentication is not a CapCert. The client sends `Authorization: Bearer` (the server stores SHA-256 of a pepper and the key) and `X-CAAR-PoP`, a subject-key signature over the raw JSON body. Policy is deny-by-default: one rule per subject and role, exact subject id, an allow-list of subject keys unless the operator sets `allow_any_subject_key`, and subset checks on scopes, tools, and TTL. Server roles always pin `tool_digests`. Those digests are client-supplied; the call path still recomputes the live digest later.

Relationships stay on TEN's `TenTrustBackend`. This service does not publish them. See `issuer/README.md` for the operator steps and the threat-model notes in `SECURITY.md`.

The hosted issuer is `https://issuer.caar-mcp.dev`. Its public reads are `/health`, `/version`, `/v1/trust`, and `/v1/revocations`. A snapshot of the 0.6.x anchor is party `caar-issuer`, epoch `0`, key id `ed-2026-11`, `EdDSA`, public key `PYQkT519shx-JbQY6Tna7d_etkbjw3Q2bXu8IaU-9xk`. From 0.7.0 verifiers pin the party's root key, obtained out of band, and verify the live `/v1/trust` document against it. The snapshot in this file is not the pin.

## Two-tier root (0.7.0)

### Problem

Up to 0.6.x a TEN verifier pinned the issuer's online signing key. That key lives on an internet-facing service (in KMS or as an encrypted PEM). Anyone who could make it sign could mint grants until TEN re-pinned, and every rotation needed TEN to re-pin by hand.

### Design

* A **root key** per party, normally an AWS KMS key that is disabled at rest and can be enabled, used, and disabled only by an MFA'd human role. TEN pins the root (`RootKey`: `key_id`, `alg`, `public_key`) once.
* The root signs `"caar.root-signed/v1\n" || JCS(document without signature)`, where the document is:
  * `caar.issuing-delegation/v1`: `{v, delegation_id, root_key_id, party_id, epoch, key_id, alg, public_key, not_before, not_after, signature}`. Default 30 days, refused above 90 days by every verifier (and above the issuer's configured cap).
  * `caar.root-revocation/v1`: `{v, revocation_id, root_key_id, party_id, key_id, public_key, revoked_at, reason, signature}`. `alg` canonicalizes the public key when signing; it is not in the document.
* The domain prefix keeps root signatures disjoint from CapCert, hop, receipt, manifest, and trust-document signatures. Fields are exact (unknown fields are `delegation_invalid`), ids are short ASCII, times are whole seconds.
* `caar.ten-trust/v1` = `{v, party_id, epoch, issued_at, root, active_key_id, delegations[], revocations[], signatures[]}`. `delegations` are the unexpired delegations; `revocations` are all root revocations. Each issuing key that holds a published delegation and is not revoked adds a signature over the RFC 8785 encoding without `signatures`. These signatures prove freshness and bind `active_key_id`; only the root enrolls keys.
* `verifyTrustDocument` / `verify_trust_document` checks the pinned root, each delegation and revocation signature, party, epoch, the lifetime cap, and that at least one valid delegated key signed the body. `rootedTenBackend` / `rooted_ten_backend` turns each delegated, non-revoked key into a `PartyIssuerKey` with a validity window (`notBefore`, `notAfter`). Overlapping or adjacent delegations for the same key merge into one window. `verifyCapcert` then refuses a cert verified outside the window (`delegation_expired`) and a cert whose `not_after` passes the window (`delegation_invalid`), and a root-revoked key yields `revoked`.
* `alg` agility: root and issuing keys can be `EdDSA`, `ES256`, `ML-DSA-65`, or `ML-DSA-65-Ed25519`, independently. Tests cover an ML-DSA-65-Ed25519 root in both languages and Python↔TypeScript interop for delegations, revocations, and trust documents.
* The issuer refuses to start unless every held signing key has a valid delegation, refuses a key the root revoked, clamps a CapCert's `not_after` to the delegation, and returns `503` once the active delegation lapses or the key is revoked at runtime (`POST /v1/root/revocations`, accepted at any time, verified under the root, stored in Postgres).

### Sizes (measured)

Nothing on the request path changes: the delegation is resolved by the verifier from the trust document, never carried in a hop. One Ed25519-subject hop, measured against main (`1128425`) and this branch, with the demo root in the same alg as the issuer key and one delegation:

| Issuer alg | `X-CAAR-Hop` | `X-CAAR-Present` | CapCert JSON | `/v1/trust` before | `/v1/trust` after |
| --- | --- | --- | --- | --- | --- |
| EdDSA | 530 (same) | 970 (same) | 608 (same) | 505 | 823 |
| ML-DSA-65 | 530 (same) | 6,743 (same) | 4,938 (same) | 10,053 | 14,607 |
| ML-DSA-65-Ed25519 | 530 (same) | 6,868 (same) | 5,032 (same) | 7,408 | 14,889 |

Each further Ed25519-root delegation or revocation adds about 330 bytes to the trust document. The trust document is fetched by TEN, not sent per call. An `EdDSA` key in AWS KMS signs at most 4,096 raw bytes, so an issuer using one fits about nine delegations plus revocations; use `ES256` (prehashed) beyond that, or with a post-quantum root.

### Operations

The ceremony CLI (`issuer/src/ceremony.ts`) enables the KMS root, verifies it against the pin, signs, and disables it again in `finally` with retries and a confirming `DescribeKey`. An EventBridge rule on CloudTrail `EnableKey` disables the root again after five minutes as a safety net. A software root (`keygen`, `software:<pem>`) exists for tests and demo, and demo mode mints an in-memory root that renews its own delegations. The issuer README has the key policy, the monthly runbook, break-glass revocation, and deploy prerequisites.

### Admin window and deception

Admin calls are accepted only inside the deployment's configured admin window (a short, DST-aware wall-clock window with configurable skew), with the admin key plus a single-use RFC 6238 TOTP code (or a short session opened with both). Outside the window the real admin key gets a plain 404 and an alert, never the decoy. Admin routes without the admin key (the same at any time of day), the decoy admin key, bait paths, and sources over a failure threshold (bounded tracker) are proxied server-side to a separate decoy service with no real keys, or get the ordinary 404, and alert an asynchronous, rate-limited Slack/Discord webhook. Issuance and public reads run 24/7. Log and report only; nothing probes back.

## Post-quantum upgrade path

EdDSA stays the default and the zero-dependency demo baseline. Nothing in the default path generates or needs a post-quantum key, and EdDSA documents stay byte-identical. The algorithm field is the switch: a Rust (`aws-lc-rs`, `pqcrypto`), Go (`crypto/mldsa`, `circl`) or OpenSSL 3.5+ verifier that implements the encodings above interoperates with the Python and TypeScript packages.

* Python: ML-DSA-65 and ML-DSA-65-Ed25519 use `cryptography` (already a dependency; ML-DSA ships in its OpenSSL 3.5+ wheels from 48.0). SLH-DSA needs the optional extra `caar-mcp[slh-dsa]` (`pqcrypto`).
* TypeScript: `node:crypto` only, no npm dependency. Requires Node 24.7 or later. On Node 22 every PQ `alg` fails closed with `unsupported_alg`.
* Priority is the issuer (trust-anchor) key. CapCerts live 24 hours and hops 300 seconds, so a subject key has to be broken while it is live; an issuer key signs every CapCert and is long-lived. Recommended order: issuer on ML-DSA-65-Ed25519 with Ed25519 subjects, then PQ receipts where long-term non-repudiation matters, then PQ subjects once transport limits allow.
* Size. In v0, `X-CAAR-Hop` was base64url of a JCS hop that embedded the CapCert, so keys and signatures were encoded twice and a chain multiplied the size (ML-DSA-65 issuer and subject: 16.6 KB at depth 1, 66 KB at depth 4). v1 replaces that format; see "Hop v1" below for the measured table. The token carries one subject signature and references CapCerts and parents by unpadded base64url SHA-256, so `X-CAAR-Hop` does not grow with depth: 552 bytes at depth 1 and 621 bytes deeper for Ed25519 subjects, about 4.9–5.0 KB for ML-DSA-65 and the hybrid, about 11.0 KB for SLH-DSA-SHA2-128s. SLH-DSA subjects stay over the 8 KB Nginx line. The HTTP header path does not emit or accept them. MCP `_meta` and the function-call body do.

The design note `docs/pq/POST-QUANTUM.md` (PDF alongside) has the threat model, measurements, interop evidence and the rollout plan.

## Hop v1 (0.6.0): design, security, sizes, migration

### Problem

The v0 hop was a JSON envelope that embedded the full CapCert and, for delegation, the full parent hop, and `X-CAAR-Hop` was base64url of the whole thing. Every key and signature was base64url-encoded twice, and every chain level repeated the parent's certificate and signature. With post-quantum subjects this broke the transport limits: an ML-DSA-65 subject was 10.8 KB at depth 1 and 43 KB at depth 4, against 8 KB per header line in Nginx and 16 KB of total headers in Node.js. Nobody depends on v0 yet, so v1 replaces it outright instead of carrying two formats.

### Options evaluated

| Option | Decision | Why |
|---|---|---|
| CapCert by digest, delivered in a presentation (header, `_meta`, body) with a verifier cache | **Adopted** | Removes the largest and most repeated item from every call. Delivery stays inside the request (no new round trip), and a warm verifier needs only the token. |
| CapCert by digest, fetched from the issuer (`GET /capcerts/<digest>`) | Rejected | Adds an online dependency and a round trip on a cold path, tells the issuer who is calling whom, and does not help for parent hops, which the issuer never sees. It would also put fetch-URL handling into the verifier. |
| Parent hop by digest (`par`) | **Adopted** | The token size no longer depends on chain depth; parents travel once in the presentation and are cached like CapCerts. |
| Single base64url layer (JWS-like `claims.sig`) | **Adopted** | Each byte is encoded once. JCS claims keep one canonical form, so the digest of a token is well defined. |
| Signature separate from the claims | **Adopted** | The signature is over the claims bytes, not over JSON with a field removed. The signed bytes are exactly what was sent. |
| Short claim names | **Adopted** | About 150 bytes per hop; cheap and still readable. |
| Digests in base64url instead of hex | **Adopted** for hop claims and receipt binding | A depth-1 header line is 84 bytes shorter, and a hop that names a parent is 112 bytes shorter. CapCert `tool_digests` pins and tool-binding hashes stay lowercase hex. `tdg` is those same 32 bytes as unpadded base64url. |
| New CapCert encoding | Not adopted | The CapCert travels once per verifier now, so its size no longer matters on the hot path. Its format and signing rules are unchanged (`caar.capcert/v0`). |
| Change `X-CAAR-PoP` | Not adopted | It signs a JSON body starting with `{`; the hop prefix already separates the two. Only the PoP length cap changed, per alg. |

### What changed on the wire (breaking)

* `caar.hop/v0` (JSON envelope) → `caar.hop/v1` (token). `hop_id` and `nonce` → `jti`. `issued_at`/`expires_at` → integer `iat`/`exp`. `capcert` (embedded) → `cap` (digest). `backing_capcerts` → `bck` (digests). `parent_hop` (embedded) → `par` (digest). `downstream` → `dsg` `{tools, scopes}` (signers still accept the `allowed_tools`/`allowed_scopes` spelling). `alg` is required. New `ctx`. `signer_key_id`, `signer_public_key`, `public_key` are gone.
* `caar.mcp/v0` → `caar.mcp/v1`: `_meta.caar = {v, hop: <token>, present?}`.
* `caar.functions/v0` → `caar.functions/v1`: `{v, name, arguments, hop: <token>, present?}`; error responses add `missing`.
* `caar.receipt/v0` → `caar.receipt/v1`: `hop_id`/`nonce` → `hop` (token digest).
* New `caar.present/v1`, `X-CAAR-Present`, `ArtifactCache`, `accept_presentation`, and the `artifact_unknown` code.
* HTTP: `sign_request_hop` / `signRequestHop` take `method` and `target`; `verify_request_hop` takes `method`, `target`, `present_header`, and `cache`. `encode_hop_header` / `encodeHopHeader` and `HopEnvelope` are removed (the token is the header).
* Unchanged: CapCert, tool binding, tool manifest, result document, revocation list, trust document, and all signature algorithms and encodings.
* Package 0.6.0 (Python, TypeScript; the issuer reports `caar: "0.6.0"`). The issuer adds `CAAR_ISSUER_ALLOW_PQ_SUBJECTS` (demo mode only; ignored in production), `/demo/present`, `x_caar_present_bytes`, and `pq_subjects`.

Migration is a redeploy of both ends at 0.6.0; there is no mixed-version window. A v0 hop is refused as `malformed`. Code changes: pass `ctx` when signing (`CTX_MCP`, `CTX_FUNCTIONS`, or `http_ctx(method, target)`), pass `expected_ctx` when verifying, send `hop.token` plus `hop.presentation()` instead of the hop object, give long-lived verifiers an `ArtifactCache` (middleware and `FunctionVerifier` create one by default), and read `receipt["hop"]` instead of `hop_id`/`nonce`.

### Security analysis

* **Binding to the CapCert.** `cap` is unpadded base64url SHA-256 of JCS(CapCert) and is inside the signed claims. The verifier computes the digest of every candidate itself and looks it up only by that value; a presentation cannot label a certificate. The verification key comes from that certificate after it verifies under the trust anchor, so swapping `cap` to another valid cert fails the signature (the other cert's subject did not sign), and re-signing needs that subject's private key. A look-alike certificate (re-signed with widened scopes, or edited) has a different digest and simply does not answer.
* **Binding to the parent.** `par` is unpadded base64url SHA-256 of the parent token's ASCII bytes, signed by the child. A different valid hop by the same intermediary has a different digest and does not satisfy it. Attenuation (tools, scopes, `dsg`, and `exp` not after the parent's) is checked against the parent the child actually signed. Depth is capped at 4 parents and a `jti` may not repeat in a chain.
* **Binding to the request.** `aud` (server subject), `ctx` (MCP call, function call, or HTTP method and target), `tool`, `scp`, `tdg`, and `adg` (arguments or raw body) are signed and checked on the leaf. A token captured for one server, endpoint, or body fails elsewhere with `audience_mismatch` or `args_digest_mismatch`.
* **Domain separation.** The signed bytes start with `caar.hop/v1\0`. No other CAAR document or the issuer PoP starts that way, so a signature cannot be moved between document types, and a future `v2` cannot be confused with v1.
* **Nonce and replay.** `jti` has at least 128 bits and is recorded only after every hop check passes, including `aud`/`ctx`/`adg`. A cold-cache miss (`artifact_unknown`) is raised before signature work and before the nonce store is touched, so a client can retry with `present` using the same token. The store must cover the 300 s freshness window. Parents are evidence and do not consume nonces.
* **Expiry.** `iat`/`exp` are integers, `exp > iat`, both inside the CapCert window, `future` at 30 s skew, `stale` after 300 s, `hop_expired` at `exp`. A child cannot outlive its parent. Cache entries end at the earliest of the cache TTL, the CapCert `not_after`, or the hop `exp`.
* **Algorithm downgrade.** `alg` is required. It must equal the algorithm of the subject key, which comes from the issuer-signed `subject_alg` (never from the token or from key length for 32-byte keys). A mismatch is `alg_mismatch` before any primitive runs; `none` and aliases are `unsupported_alg`. A hybrid subject cannot be verified as bare Ed25519.
* **Encoding malleability.** Strict unpadded base64url, a single `.`, a 32768-character cap, exact JCS claims (no reordering, whitespace, or duplicate keys), and an allow-list of claims. Two different strings never verify as the same hop, so the token digest is a stable identifier for receipts and parent links.
* **Cache poisoning.** The cache is keyed by the computed digest, stores canonical bytes, returns a fresh parse, is filled only after the whole hop verified, and is re-verified on every use (anchor, revocation, lifetime). An attacker can at most fill the LRU with valid artifacts, which costs only cache misses (`artifact_unknown`), not trust. Size limits: 16 CapCerts of 64 KiB and 8 hops per presentation; 1024 entries and 64 KiB per artifact in the cache.
* **No arbitrary fetch.** Nothing in a token or presentation is a URL, and the verifier never fetches an artifact. The only sources are the request itself and the local cache (or the preflight endpoint that the same server exposes).
* **No extra round trips on the hot path.** Warm: one request carrying the token. Cold: the same request carries `X-CAAR-Present` or `_meta.caar.present`. Only a presentation too large for a header (deep chains or PQ issuers over HTTP) needs a one-time preflight per verifier.
* **Revocation.** Because cache hits are re-verified, revoking a CapCert takes effect on the next call even when the cert is cached.
* **Residual risks.** (1) Presentations are unsigned and visible: they reveal the caller's certificates to the server, as v0 did. (2) A parent's `aud` is not bound to the child's subject; the child's own CapCert and the parent's `dsg` limit what it can do. Binding them is a future option only and is not implemented. (3) The artifact cache is per process, so each replica sees one cold call per client. A shared multi-replica cache is a future option only; it is not implemented, and any later one must keep computed-digest keys and re-verify on every hit. (4) SLH-DSA subjects (about 11 KB tokens) are body-only. `X-CAAR-Hop` and `X-CAAR-Present` refuse them. MCP `_meta` and the function-call body carry them.

### Sizes (measured)

`v1 X-CAAR-Hop line` includes the header name. `Warm total` adds 400 bytes of other headers. `Presentation, cold` is the `X-CAAR-Present` value. A cold presentation goes in the header when the hop line, present line, and other headers fit 16 KB and each line fits 7680 bytes; otherwise it goes to the preflight (or MCP `_meta` / the function body, which have no header limit). "Hybrid" is `ML-DSA-65-Ed25519`. v0 is the old `X-CAAR-Hop` for the same case, measured on the v0 tree.

| Issuer | Subject | Depth | v0 `X-CAAR-Hop` | v1 `X-CAAR-Hop` line (warm) | ≤ 8 KB line | v1 warm total ≤ 16 KB | v1 presentation, cold | Cold carrier | Cold total ≤ 16 KB |
|---|---|---:|---:|---:|:-:|:-:|---:|---|:-:|
| Ed25519 | Ed25519 | 1 | 1531 | 552 | yes | yes | 835 | header | yes |
| Ed25519 | Ed25519 | 2 | 3144 | 621 | yes | yes | 2463 | header | yes |
| Ed25519 | Ed25519 | 4 | 6371 | 621 | yes | yes | 5882 | header | yes |
| Ed25519 | ML-DSA-65 | 1 | 10771 | 4883 | yes | yes | 4283 | header | yes |
| Ed25519 | ML-DSA-65 | 2 | 21624 | 4953 | yes | yes | 15135 | preflight | n/a (body) |
| Ed25519 | ML-DSA-65 | 4 | 43331 | 4953 | yes | yes | 36999 | preflight | n/a (body) |
| Ed25519 | Hybrid | 1 | 10964 | 4980 | yes | yes | 4351 | header | yes |
| Ed25519 | Hybrid | 2 | 22011 | 5049 | yes | yes | 15399 | preflight | n/a (body) |
| Ed25519 | Hybrid | 4 | 44104 | 5049 | yes | yes | 37658 | preflight | n/a (body) |
| Ed25519 | SLH-128s | 1 | 15463 | 10957 | **no** | yes | 880 | header | yes |
| Ed25519 | SLH-128s | 2 | 31008 | 11026 | **no** | yes | 16427 | preflight | n/a (body) |
| Ed25519 | SLH-128s | 4 | 62099 | 11026 | **no** | yes | 47683 | preflight | n/a (body) |
| Hybrid | Ed25519 | 1 | 7448 | 552 | yes | yes | 6752 | header | yes |
| Hybrid | Ed25519 | 2 | 14979 | 621 | yes | yes | 14298 | preflight | n/a (body) |
| Hybrid | Ed25519 | 4 | 30040 | 621 | yes | yes | 29551 | preflight | n/a (body) |
| Hybrid | ML-DSA-65 | 1 | 16688 | 4883 | yes | yes | 10200 | preflight | n/a (body) |
| Hybrid | ML-DSA-65 | 2 | 33459 | 4953 | yes | yes | 26970 | preflight | n/a (body) |
| Hybrid | ML-DSA-65 | 4 | 67000 | 4953 | yes | yes | 60668 | preflight | n/a (body) |
| Hybrid | Hybrid | 1 | 16882 | 4980 | yes | yes | 10268 | preflight | n/a (body) |
| Hybrid | Hybrid | 2 | 33846 | 5049 | yes | yes | 27234 | preflight | n/a (body) |
| Hybrid | Hybrid | 4 | 67774 | 5049 | yes | yes | 61327 | preflight | n/a (body) |
| Hybrid | SLH-128s | 1 | 21380 | 10957 | **no** | yes | 6798 | preflight | n/a (body) |
| Hybrid | SLH-128s | 2 | 42843 | 11026 | **no** | yes | 28262 | preflight | n/a (body) |
| Hybrid | SLH-128s | 4 | 85768 | 11026 | **no** | yes | 71352 | preflight | n/a (body) |

Notes: the v1 header line is 552 bytes at depth 1 and 621 bytes at depth 2 and 4 (the `par` claim, about 70 bytes). v0 grew linearly. Every v1 warm request fits 16 KB. Every subject except SLH-DSA-SHA2-128s fits an 8 KB line, and the HTTP helpers refuse SLH-DSA rather than emitting it. Hop digests in this table are unpadded base64url SHA-256, remeasured with `python examples/pq_sizes.py --json docs/hop-v1/sizes_v1.json`. Signing cost (median, Python, this machine): Ed25519 0.041 ms, ES256 0.038 ms, ML-DSA-65 0.836 ms, hybrid 1.037 ms, SLH-DSA-SHA2-128s 326 ms, SLH-DSA-SHA2-128f 15.4 ms. Verification is 0.09–1.13 ms. The v0 column is the staged baseline and did not change.

### Decisions applied

1. **`CAAR_ISSUER_ALLOW_PQ_SUBJECTS` is demo-only.** Production mode ignores the variable and logs a warning. Demo mode still certifies `ML-DSA-65`, `ML-DSA-65-Ed25519`, and `SLH-DSA-SHA2-128s` subjects when the flag is set. `subject_alg` is still required, and the PoP length cap is still per alg.
2. **SLH-DSA subjects are body-only.** `sign_request_hop` / `signRequestHop`, `request_headers` / `requestHeaders`, and `verify_request_hop` / `verifyRequestHop` refuse an SLH-DSA hop token on `X-CAAR-Hop` and refuse an SLH-DSA hop inside `X-CAAR-Present`. MCP `_meta.caar` and the function-call `present` body are the transport. `verify_hop` / `verifyHop` still accept them there.
3. **Hop digests are unpadded base64url SHA-256.** That covers the CapCert digest (`cap`, `bck`), parent digests (`par` and the token digest), tool and argument digests in the v1 token (`tdg`, `adg`), and receipt binding (`hop`, `tool_digest`, `args_digest`, `result_digest`). Python and TypeScript use the same encoding. CapCert `tool_digests` pins and `caar.tool-binding/v0` stay lowercase hex; verification compares the 32 bytes.

### Future options only

These are not implemented. They are recorded so a later change does not treat them as part of 0.6.0.

1. **Parent-audience strictness.** v1 does not require a parent's `aud` to equal the child signer's `subject_id`. The child's CapCert and the parent's `dsg` are the limits. A later rule could require that binding and would reject a hop minted for one intermediary when another intermediary uses it as `par`.
2. **Shared multi-replica artifact cache.** `ArtifactCache` is process-local. A shared store (for example Redis) would have to key entries by the digest the verifier computes, store canonical bytes, and re-verify anchor, revocation, and lifetime on every hit. It must not become a trust decision.

### Not changed

* **Presentation privacy.** Presentations reveal the caller's CapCerts to the server and to any TLS-terminating proxy, as v0 did.
* **CapCert format** stays `caar.capcert/v0`. A compact CapCert would only shrink the one-time presentation.

## Hardening pass (0.7.x)

* Signed MCP `tools/list` manifests in both languages; client verification checks the pinned server CapCert, manifest signature, and each live tool's description and schema.
* Runtime-scoped tool bindings (`runtime` in the binding document and manifest entries).
* Shared replay state via `PostgresNonceStore` (merged earlier); in-memory stores evict the oldest entry at capacity instead of refusing valid bursts.
* Built-in JSON Schema argument validation (pluggable via `argument_validator` / `argumentValidator`), applied in both function dispatch and MCP `tools/call`.
* Async handlers attested and awaited through `dispatch_async` / `dispatchAsync` in both languages.
* One shared golden-vector file (`tests/vectors/caar_golden_v0.json`) loaded by both test suites: canonical JSON, binding commitments, signed CapCerts, a hop token, and a receipt.
* Epoch rollover grace on trust anchors; signed revocation lists and a signed issuer endpoint; optional `on_event` / `onEvent` verification observability. The admin window was already wall-clock/DST-aware and configurable via `CAAR_ISSUER_ADMIN_WINDOW_TZ` and friends.
