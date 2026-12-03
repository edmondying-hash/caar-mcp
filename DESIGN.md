# CAAR-MCP design

v0.2 is the MCP attestation slice: CapCert, signed hops, and receipts, carried in MCP `_meta.caar`, plus a durable nonce file, a hop freshness window, an encrypted issuer key, and cert revocation. v0.3 adds the same checks for plain function calling, including a tool-list check before a model sees the definitions. The function-calling wire format is below and in `docs/FUNCTIONS.md`.

The v3 technical specification and the MCP implementation guide were the named inputs. Those PDFs were not mounted in the environment that built this tree, so this file is not a section-numbered redline of the draft. It records the wire format that is actually signed, and the places v0 refuses to copy the failure modes the review called out or to include the rest of the v3 runtime.

## Wire format

Signatures are over the RFC 8785 (JCS) bytes of the document with the signature field removed. Digests are lowercase SHA-256 hex. Public keys and signatures are unpadded base64url.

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
* `cert_id` is what a revocation list names. `verify_capcert(..., revoked=load_revocation_list(path))` rejects a listed id with `revoked` after the signature check.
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
  name, description, input_schema,
  code_sha256,      # sha256(inspect.getsource)
  bytecode_sha256,  # sha256(co_code)
  consts_sha256     # sha256 of canonical fingerprint over recursive CodeType
                    # (co_code, co_consts, co_names, co_freevars, co_cellvars,
                    # co_varnames), __defaults__, __kwdefaults__, and __closure__
}))
```

Hop (`caar.hop/v0`), signed by the CapCert subject:

* the full CapCert, so the signature covers which cert was presented
* `tool_name`, `scopes`, `args_digest` (sha256 of JCS arguments), `tool_digest`
* `audience`: required target server `subject_id` (non-empty string; missing or empty is `malformed`). `CaarClientMiddleware.build_meta` and `FunctionCaller.sign_call` set `audience = server["subject_id"]`; `caar_server_middleware` and `FunctionVerifier.dispatch` verify `expected_audience = server["subject_id"]` on the leaf hop (`audience_mismatch` on mismatch).
* `nonce` (at least 128 bits), `issued_at` (inside the signed bytes), `expires_at` (cannot outlive the cert)
* `issued_at` older than 300 seconds is `stale`. `issued_at` more than 30 seconds ahead of the verifier is `future`. `hop_expired` is still the hop's own `expires_at`. The v0 `hop_not_yet_valid` code is unused for this check.
* `downstream`: `{allowed_tools, allowed_scopes}` or null
* `parent_hop`: an earlier hop used as an attenuation, or null
* `hop_signature`
* `backing_capcerts`: optional list of additional caller CapCerts. Omitted when empty. A `require-all` policy needs one certificate from every required anchor; each must share the signing subject's key and grant the call. `accept-ten-only` and `accept-any-of` still authorize the hop from `capcert` alone.
* Optional `alg`. It must match the subject key and the CapCert `subject_alg`. There is no hop key id.
* Unknown top-level fields are rejected with `malformed` (except `signer_public_key` / `public_key`, whose mismatch still raises `capcert_key_mismatch`).

Receipt (`caar.receipt/v0`), signed by the server subject key:

* hop id, nonce, tool name, tool digest, args digest
* digest of the tool result content, excluding `_meta`
* `server_cert_id`, `issued_at`, `status`
* Optional `alg` and `server_key_id`. `server_key_id` is the receipt signer's key id and is not a verification key. Manifests use `signer_key_id` for that hint. Unknown top-level fields are `malformed`.

MCP:

* request `params._meta.caar = {v: caar.mcp/v0, hop}`
* result `_meta.caar = {v, receipt, server_capcert}`

The client checks the returned CapCert against the cert it was configured with (JCS digest equality) and checks the receipt under that cert's subject key. A key carried on the receipt is not consulted.

## Rules that replace the broken patterns

1. **JCS, not `sort_keys`.** `json.dumps(..., sort_keys=True)` sorts by Unicode code point and does not use the ECMAScript number format. RFC 8785 sorts object keys by UTF-16 code units. The test vector is RFC 8785 section 3.3, plus a key above U+FFFF where `sort_keys` and JCS disagree. Implementation is `rfc8785` 0.1.4 (Trail of Bits).

2. **Hop verification key is the CapCert subject.** `signer_public_key` and `public_key` on the envelope, if present, must equal that subject or verification fails with `capcert_key_mismatch`. They are never passed to verify. The hop `alg` must match that subject key and the CapCert `subject_alg`.

3. **Issuer key is the trust anchor.** CapCert verify uses the party's registered key selected by `issuer_key_id`, or the single registered key when that field is absent. The registered key's `alg` is authoritative. If the document echoes `issuer_public_key`, that echo must equal the selected key. A self-signed cert that names the attacker's key is rejected. A bare `TrustAnchor` is the one-party `ten` backend. Extra rotation keys are `TrustAnchor.keys`. See below.

4. **One tool digest.** Description, schema, and code are not three unsigned fields. Tampering any one of them changes the digest the server cert pins, and the middleware refuses the call before the tool runs.

5. **Time and replay.** `not_before <= now < not_after` for the cert. The hop must fall inside the cert window, inside the 300 second freshness window, and inside 30 seconds of future skew, and `now < hop.expires_at`. The leaf hop's nonce is recorded only after hop authentication, freshness, audience, caller grant, delegation, and `args_digest` checks pass (before server policy and live digest checks). `verify_hop` rejects a nonce store whose `.window` is shorter than `freshness_window` (`malformed`). `NonceStore.check_and_record(nonce, issued_at)` returns false on a duplicate. `SqliteNonceStore` uses WAL, `idx_nonces_issued_at` index, `BEGIN IMMEDIATE`, `busy_timeout=5000`, a lock-guarded reusable connection, and `INSERT` against a primary key, so concurrent threads or processes cannot both observe success, and a new process on the same file still rejects the nonce. Entries older than the freshness window are deleted. `MemoryNonceStore` / `NonceCache` is still process-local. `AsyncNonceStore` is the same contract with `async def check_and_record` (Python) or a Promise (TypeScript). `AsyncMemoryNonceStore` and `AsyncSqliteNonceStore` implement it. The SQLite one runs the sync store on a worker thread in Python (`asyncio.to_thread`) and serializes callers on the event loop in TypeScript. `verify_hop_async` uses it. The sync stores and `verify_hop` are unchanged. `SyncNonceStoreAdapter` wraps a sync store for the async path. Embedded parent hops are evidence and do not consume a nonce.

6. **Downstream is attenuation.** A child tool and its scopes must be subsets of the parent `downstream` grant, and a child `downstream` must be a subset of that grant. A child must not outlive the parent. Missing `downstream` means no child call.

7. **Epoch is exact.** `cert.epoch` must equal `anchor.epoch`. There is no epoch gossip.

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

## Cuts relative to the v3 runtime

Left out on purpose, because this slice is the middleware and the certificates, not the rest of the draft:

* shells and any claim that a shell is sandboxed
* SQL statement hash chains
* federation across issuers or administrative domains
* AI self-healing or automatic re-issue
* A shipped HSM or KMS. Signing goes through `Signer` (`sign(bytes) -> signature`, algorithm, public key, optional key id) so a remote signer can replace the in-process key. `Ed25519Signer` and `ES256Signer` are in-process. Async signing uses `sign_async` (Python) or `Promise` (TypeScript). The encrypted PKCS#8 PEM remains the default custody for an issuer key that lives on disk. After load, that private key is still in process memory.
* a replay store shared across servers (no Redis, no cluster). SQLite is one file on one machine.
* signing `tools/list` (the call path re-checks the live tool; the listing itself can still lie)

Scope strings are not hierarchical. The draft's sample code, where a signature was checked against a public key taken from the envelope, is not ported.

## Known limits of what v0.2 does check

* Loading the encrypted PEM decrypts the issuer key into process memory. A memory read forges certs. The public PEM is all a verifier should be given.
* SQLite replay state is local. Copying the file to another host copies the nonces; not copying it reopens replays. Two servers do not share it.
* `inspect.getsource` reads the file at the function's line number. A `__code__` patch that leaves that file mapping alone is caught because `co_code`, recursive `CodeType` metadata (`co_consts`, `co_names`, `co_freevars`, `co_cellvars`, `co_varnames`), `__defaults__`, `__kwdefaults__`, and `__closure__` cells are also inside the digest. Changes outside those structures (such as mutated module globals or C extensions) are not covered.
* Arguments and schemas must be JCS values. Non-finite floats are rejected. Prefer integers inside the I-JSON range (±(2^53−1)); `rfc8785` refuses integers a float64 cannot round-trip.
* `MCPServer.middleware` is provisional in mcp 2.3.0, and the live function is read from `_tool_manager`. A later SDK can move either one. Only `tools/call` is gated; `resources/read` and `prompts/get` pass through unchanged.
* After a verified hop is accepted, a later policy failure (for example a poisoned tool) has already consumed the nonce. The client must sign a new hop. The tool still does not run.
* Clock rollback can make a purged nonce acceptable again on a newly signed hop. The old envelope still fails if it is outside the freshness window. Hop `issued_at` may sit at most 30 seconds in the future. Standalone `verify_receipt` defaults to 60 seconds future skew and 5 minutes max age; `CaarClientMiddleware` and `FunctionCaller` pass their configured `max_future_skew` (default 30 seconds) when verifying receipts.

## Function calling (v0.4)

Function calling reuses the v0.2 documents. It does not add a CapCert, hop, or receipt version. `caar.functions/v0` is the outer call. `caar.tool-manifest/v0` is the signed fingerprint a service publishes for a gateway. Provider JSON is not signed as a blob; the signed bytes are still RFC 8785 of the hop, the CapCert, the binding document, the manifest, and the result document.

CapCert fields keep their names:

* `allowed_tools` — function names
* `tool_digests` — `tool_binding_digest` (`caar.tool-binding/v0`) at issue time
* `allowed_scopes` — exact strings the function's required scopes are drawn from

`issue_function_capcert` writes that cert with `role="server"` by default (pass `role="caller"` for caller certs). A server cert and a caller cert both pin the digests.

Tool list, checked by `verify_tool_list` before the bytes are eligible to be shown to a model. Two shapes, and no other keys:

* OpenAI: `{type: "function", function: {name, description, parameters}}`
* Anthropic: `{name, description, input_schema}`

`parameters` and `input_schema` are the schema inside the binding digest. The digest is recomputed from those three fields plus the registered callable (source, bytecode, recursive code metadata, defaults, and closures). A description edit, a hidden schema property, or any extra key is `tool_poisoned`. A name absent from the cert is `scope_violation`. The trust anchor verifies the CapCert before the pin is read. This check runs in the process that holds the callables. MCP `tools/list` is still unsigned.

A gateway that does not hold the callables verifies `caar.tool-manifest/v0` instead. The service signs it with its `role="server"` CapCert subject key over RFC 8785 bytes (`sign_tool_manifest` and `verify_tool_manifest` enforce `expected_role="server"`). The body is `service_id`, `issued_at`, `not_after`, the embedded service CapCert, and one entry per tool: `name`, `description`, `input_schema`, `binding_digest`, and the three code hashes from the binding document. The gateway rebuilds the binding digest from the model-facing name, description, and schema plus those hashes, and requires the issuer pin. Multiple replicas of the same `service_id` publishing identical tool entries are accepted; conflicting definitions across manifests raise `malformed`. `unknown_tool`, `tool_poisoned`, `role_violation`, `manifest_signature_invalid`, `manifest_expired`, `manifest_not_yet_valid`, `revoked`, and the existing CapCert codes are the refusals. `GET /manifest` on the function HTTP and ASGI apps returns the document `publish_manifest` last signed; if the manifest's 1-hour TTL has elapsed while `server_capcert` is still valid, `GET /manifest` transparently refreshes it when live code still matches the CapCert and previous published pin, or refuses with HTTP 503 (`caar_code`) if code drifted. At call time the service re-verifies the published manifest with `check_expiry=False` (keeping full CapCert expiry/revocation checks) so calls do not break after 1 hour while still refusing any code swap after publication with `tool_poisoned`.

Model output is parsed, not trusted. OpenAI `function.arguments` is a JSON string. Anthropic `input` is an object. The hop's `args_digest` is SHA-256 of the JCS object, so the raw string is not what is signed.

Request:

```text
{v: caar.functions/v0, name, arguments, hop}
```

`hop` is `caar.hop/v0`. `tool_name` is the function name. `audience` is set to the target server CapCert's `subject_id` and verified on dispatch (`audience_mismatch`). `tool_digest` is the server cert's pin, not a digest the caller recomputes from a swapped function. The signature is the caller CapCert subject key. Freshness, replay (`NonceStore`, including `SqliteNonceStore`), role, audience, and scope checks are the hop checks. The verifier then requires the registered function's scopes, recomputes the live binding digest, and binds arguments with `inspect.signature(fn).bind(**arguments)` (bad parameter names/missing args fail cleanly with `malformed` rather than an unhandled 500). Mismatch with the CapCert pin, or with the published manifest when one exists, is `tool_poisoned` and the callable is not invoked. That is what catches a code swap after a clean listing or after publication.

Response on success: `{v, ok: true, name, result, is_error, receipt, server_capcert}`. The receipt is `caar.receipt/v0`. `result_digest` covers `caar.result/v0` with the return value in `structured_content.result` and a text block. `verify_response` binds that digest to the result and binds `args_digest` to the arguments on the signed request. The receipt key is the pinned server subject, not a key carried on the receipt.

`FunctionVerifier.handle_request` returns that object, or `{v, ok: false, caar_code, message}`, and does not raise `CaarError`. `POST /call` and `GET /manifest` on `function_http_server` (stdlib) and `function_asgi_app` (including clean `http.disconnect` handling) speak JSON. The HTTP body is not the signed bytes. The server does not terminate TLS.

Hop and receipt codes add `audience_mismatch` and `role_violation` alongside `tool_poisoned`, `scope_violation`, `replay`, `stale`, `future`, `hop_signature_invalid`, `args_digest_mismatch`, `receipt_invalid`, `malformed`. The manifest adds `unknown_tool`, `manifest_signature_invalid`, `manifest_expired`, and `manifest_not_yet_valid`. Issuer, revocation, and certificate lifetime keep the CapCert codes.

Limits that are specific to this path: `FunctionRegistry` supports synchronous callables only (`async def` is rejected at registration); the local listing check still needs the callables; the manifest's code commitment is a hash, not the source; a description that was already poisoned when the issuer signed the digest is not something the gateway can detect; the dispatcher checks Python signature binding but does not run a full JSON Schema validator on arguments; OpenAI `strict` and Anthropic `cache_control` are rejected rather than signed; return values must be RFC 8785 values. Key custody, the local nonce file, and the lack of a measured runtime are the v0.2 limits above.

## CapCert issuer (`issuer/`)

The issuer service signs the CapCert document above. It does not add a version. Every certificate it issues sets `anchor` to `ten`, `issuer_id` and `issuer_party_id` to the configured party, `epoch` to the configured epoch, `alg` (including explicit `EdDSA`), `subject_alg`, and `issuer_key_id`. The signature is `issueCapcertAsync` under the active key. Only that key signs. Other published keys remain on `GET /v1/trust` so TEN can still verify certificates from the previous key.

`GET /v1/trust` is `caar.ten-trust/v0`: `party_id`, `epoch`, `active_key_id`, and `keys[]` (`key_id`, `alg`, `public_key` as the same unpadded base64url encoding `PartyIssuerKey` accepts, `public_key_pem` when the key has a single SPKI, `epoch`, `revoked`). `public_key_pem` is present for Ed25519, P-256, and ML-DSA-65. The composite `ML-DSA-65-Ed25519` key omits it. `signatures[]` is outside the signed bytes. Each non-revoked key signs the RFC 8785 encoding of the rest. TEN pins keys; a signature from a key it already trusts detects tampering of the document, including a flipped `revoked` flag. A new `key_id` in the document is not enrolled by the signature. Demo mode may publish an ephemeral `ML-DSA-65` or `ML-DSA-65-Ed25519` issuer when `CAAR_ISSUER_DEMO_ALG` is set. Production ignores that variable and still loads `CAAR_ISSUER_KEYS`. Subject keys stay Ed25519 or P-256.

`GET /v1/revocations` is `{ "v": "caar.revocations/v0", "revoked": ["<cert_id>"] }`, the same object `loadRevocationList` reads. `verifyCapcert(..., { revoked })` is what enforces it. The issuer does not push revocations.

Issuance authentication is not a CapCert. The client sends `Authorization: Bearer` (the server stores SHA-256 of a pepper and the key) and `X-CAAR-PoP`, a subject-key signature over the raw JSON body. Policy is deny-by-default: one rule per subject and role, exact subject id, an allow-list of subject keys unless the operator sets `allow_any_subject_key`, and subset checks on scopes, tools, and TTL. Server roles always pin `tool_digests`. Those digests are client-supplied; the call path still recomputes the live digest later.

Relationships stay on TEN's `TenTrustBackend`. This service does not publish them. See `issuer/README.md` for the operator steps and the threat-model notes in `SECURITY.md`.

The hosted issuer is `https://issuer.caar-mcp.dev`. Its public reads are `/health`, `/version`, `/v1/trust`, and `/v1/revocations`. A snapshot of the published anchor is party `caar-issuer`, epoch `0`, key id `ed-2026-11`, `EdDSA`, public key `PYQkT519shx-JbQY6Tna7d_etkbjw3Q2bXu8IaU-9xk`. Verifiers pin from the live `/v1/trust` document and check its signature. The snapshot in this file is not the pin.

## Post-quantum upgrade path

EdDSA stays the default and the zero-dependency demo baseline. Nothing in the default path generates or needs a post-quantum key, and EdDSA documents stay byte-identical. The algorithm field is the switch: a Rust (`aws-lc-rs`, `pqcrypto`), Go (`crypto/mldsa`, `circl`) or OpenSSL 3.5+ verifier that implements the encodings above interoperates with the Python and TypeScript packages.

* Python: ML-DSA-65 and ML-DSA-65-Ed25519 use `cryptography` (already a dependency; ML-DSA ships in its OpenSSL 3.5+ wheels from 48.0). SLH-DSA needs the optional extra `caar-mcp[slh-dsa]` (`pqcrypto`).
* TypeScript: `node:crypto` only, no npm dependency. Requires Node 24.7 or later. On Node 22 every PQ `alg` fails closed with `unsupported_alg`.
* Priority is the issuer (trust-anchor) key. CapCerts live 24 hours and hops 300 seconds, so a subject key has to be broken while it is live; an issuer key signs every CapCert and is long-lived. Recommended order: issuer on ML-DSA-65-Ed25519 with Ed25519 subjects, then PQ receipts where long-term non-repudiation matters, then PQ subjects once transport limits allow.
* Size. `X-CAAR-Hop` is base64url of the JCS hop, which embeds the CapCert, so each signature and key is base64url-encoded twice. Measured: EdDSA everywhere 1.5 KB; ML-DSA-65 issuer with Ed25519 subject 7.3 KB; ML-DSA-65 issuer and subject 16.6 KB; SLH-DSA-SHA2-128s issuer 15.4 KB; SLH-DSA-SHA2-128f issuer 31.8 KB. A chain of `parent_hop`s multiplies this (depth 4 with ML-DSA-65 everywhere is 66 KB). Default limits are 8 KB per header line in Nginx (`large_client_header_buffers 4 8k`) and 16 KB for all headers in Node.js (`--max-http-header-size`). Only the "PQ issuer, Ed25519 subject, no chain" case fits all defaults. SLH-DSA does not fit in `X-CAAR-Hop` without raising limits. MCP `_meta.caar` carries the hop in the request body and is not subject to header limits. The same concern applies to the issuer's `X-CAAR-PoP` header if subject keys move to PQ.

The design note `docs/pq/POST-QUANTUM.md` (PDF alongside) has the threat model, measurements, interop evidence and the rollout plan.
