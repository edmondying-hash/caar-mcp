# CAAR-MCP v0.2 design

v0.2 is the attestation slice: CapCert, signed hops, and receipts, carried in MCP `_meta.caar`, plus a durable nonce file, a hop freshness window, an encrypted issuer key, and cert revocation.

The v3 technical specification and the MCP implementation guide were the named inputs. Those PDFs were not mounted in the environment that built this tree, so this file is not a section-numbered redline of the draft. It records the wire format that is actually signed, and the places v0 refuses to copy the failure modes the review called out or to include the rest of the v3 runtime.

## Wire format

All signatures are Ed25519 over the RFC 8785 (JCS) bytes of the document with the signature field removed. Public keys are raw 32 bytes, unpadded base64url. Digests are lowercase SHA-256 hex.

CapCert (`caar.capcert/v0`), signed by the issuer:

* `subject_public_key` is inside the signed body. That is the only hop verification key.
* `epoch`, `not_before`, `not_after`. Default life is 24 hours when the caller sets neither end. `expires_at` is written as the same instant and still accepted, so v0 callers keep working. If both are present they must match. `capcert_expired` and `capcert_not_yet_valid` are unchanged.
* `cert_id` is what a revocation list names. `verify_capcert(..., revoked=load_revocation_list(path))` rejects a listed id with `revoked` after the signature check.
* `allowed_tools`, `allowed_scopes` (sorted, unique, exact strings)
* `tool_digests`: optional map of tool name to the binding digest below. A server cert must pin every tool it serves. A caller cert may pin a tool; if it does, the hop's `tool_digest` has to match.

Tool binding (`caar.tool-binding/v0`), one digest:

```text
sha256(JCS({
  name, description, input_schema,
  code_sha256,      # sha256(inspect.getsource)
  bytecode_sha256,  # sha256(co_code)
  consts_sha256     # sha256 of repr(co_consts), nested code as bytecode
}))
```

Hop (`caar.hop/v0`), signed by the CapCert subject:

* the full CapCert, so the signature covers which cert was presented
* `tool_name`, `scopes`, `args_digest` (sha256 of JCS arguments), `tool_digest`
* `nonce` (at least 128 bits), `issued_at` (inside the signed bytes), `expires_at` (cannot outlive the cert)
* `issued_at` older than 300 seconds is `stale`. `issued_at` more than 30 seconds ahead of the verifier is `future`. `hop_expired` is still the hop's own `expires_at`. The v0 `hop_not_yet_valid` code is unused for this check.
* `downstream`: `{allowed_tools, allowed_scopes}` or null
* `parent_hop`: an earlier hop used as an attenuation, or null
* `hop_signature`

Receipt (`caar.receipt/v0`), signed by the server subject key:

* hop id, nonce, tool name, tool digest, args digest
* digest of the tool result content, excluding `_meta`
* `server_cert_id`, `issued_at`, `status`

MCP:

* request `params._meta.caar = {v: caar.mcp/v0, hop}`
* result `_meta.caar = {v, receipt, server_capcert}`

The client checks the returned CapCert against the cert it was configured with (JCS digest equality) and checks the receipt under that cert's subject key. A key carried on the receipt is not consulted.

## Rules that replace the broken patterns

1. **JCS, not `sort_keys`.** `json.dumps(..., sort_keys=True)` sorts by Unicode code point and does not use the ECMAScript number format. RFC 8785 sorts object keys by UTF-16 code units. The test vector is RFC 8785 section 3.3, plus a key above U+FFFF where `sort_keys` and JCS disagree. Implementation is `rfc8785` 0.1.4 (Trail of Bits).

2. **Hop verification key is the CapCert subject.** `signer_public_key` and `public_key` on the envelope, if present, must equal that subject or verification fails with `capcert_key_mismatch`. They are never passed to Ed25519 verify. A signature that is valid under the envelope key and invalid under the subject is a mismatch, not a success. A signature that is valid under the subject while the envelope names a different key is also a mismatch.

3. **Issuer key is the trust anchor.** CapCert verify uses `TrustAnchor.public_key`, supplied out of band. If the document echoes `issuer_public_key`, that echo must equal the anchor. A self-signed cert that names the attacker's key is rejected even though the signature would verify under that key.

4. **One tool digest.** Description, schema, and code are not three unsigned fields. Tampering any one of them changes the digest the server cert pins, and the middleware refuses the call before the tool runs.

5. **Time and replay.** `not_before <= now < not_after` for the cert. The hop must fall inside the cert window, inside the 300 second freshness window, and inside 30 seconds of future skew, and `now < hop.expires_at`. The leaf hop's nonce is recorded only after those checks. `NonceStore.check_and_record(nonce, issued_at)` returns false on a duplicate. `SqliteNonceStore` uses WAL and `INSERT` against a primary key, so two concurrent callers cannot both observe success, and a new process on the same file still rejects the nonce. Entries older than the freshness window are deleted. `MemoryNonceStore` / `NonceCache` is still process-local. Embedded parent hops are evidence and do not consume a nonce.

6. **Downstream is attenuation.** A child tool and its scopes must be subsets of the parent `downstream` grant, and a child `downstream` must be a subset of that grant. A child must not outlive the parent. Missing `downstream` means no child call.

7. **Epoch is exact.** `cert.epoch` must equal `anchor.epoch`. There is no epoch gossip.

## Cuts relative to the v3 runtime

Left out on purpose, because this slice is the middleware and the certificates, not the rest of the draft:

* shells and any claim that a shell is sandboxed
* SQL statement hash chains
* federation across issuers or administrative domains
* AI self-healing or automatic re-issue
* HSM, TPM, or KMS custody of the root key. v0.2 encrypts the issuer PKCS#8 PEM with a passphrase from the environment. After load, the private key is still in process memory.
* a replay store shared across servers (no Redis, no cluster). SQLite is one file on one machine.
* signing `tools/list` (the call path re-checks the live tool; the listing itself can still lie)

Scope strings are not hierarchical. The draft's sample code, where a signature was checked against a public key taken from the envelope, is not ported.

## Known limits of what v0.2 does check

* Loading the encrypted PEM decrypts the issuer key into process memory. A memory read forges certs. The public PEM is all a verifier should be given.
* SQLite replay state is local. Copying the file to another host copies the nonces; not copying it reopens replays. Two servers do not share it.
* `inspect.getsource` reads the file at the function's line number. A `__code__` patch that leaves that file mapping alone is caught only because `co_code` and `co_consts` are also inside the digest. A change the interpreter does not reflect in those fields is not covered.
* Arguments and schemas must be JCS values. Non-finite floats are rejected. Prefer integers inside the I-JSON range (±(2^53−1)); `rfc8785` refuses integers a float64 cannot round-trip.
* `MCPServer.middleware` is provisional in mcp 2.3.0, and the live function is read from `_tool_manager`. A later SDK can move either one.
* After a verified hop is accepted, a later policy failure (for example a poisoned tool) has already consumed the nonce. The client must sign a new hop. The tool still does not run.
* Clock rollback can make a purged nonce acceptable again on a newly signed hop. The old envelope still fails if it is outside the freshness window. Hop `issued_at` may sit at most 30 seconds in the future. Receipts still use their own 60 second skew and 5 minute age.
