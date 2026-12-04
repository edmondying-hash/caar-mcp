# Function calling (0.6.0)

Plain LLM function calling, with no MCP session. A process registers Python functions, an issuer pins each function's binding digest in a CapCert, and three checks use that pin:

1. **Before model exposure, on the host that has the code.** `verify_tool_list` refuses a tool definition whose name, description, or JSON Schema does not match the digest. That is the listing gap in the white paper (section 9.2): v0.2 MCP only recomputes the digest when the tool is called, so a model can still read a poisoned `tools/list`.
2. **Before model exposure, at a gateway that does not host the code.** Each tool service publishes a signed manifest. `verify_published_tool_list` checks the model-facing list against that manifest.
3. **At call time.** The caller signs a hop over the model's parsed arguments. `FunctionVerifier` checks the hop, then the live function against the CapCert pin and, when a manifest was published, against that manifest. Only then does it call the function. The response carries a receipt over the argument digest and the result digest.

No code in this package calls OpenAI, Anthropic, or any other model API. Those names are the JSON shapes below. `examples/function_calling.py`, `examples/gateway_manifests.py`, and the tests use fixtures.

MCP `tools/list` is unchanged. This check applies to functions registered with `FunctionRegistry`.

## Who can run the listing check

The binding digest is `tool_binding_digest` from `caar_mcp.binding` (`caar.tool-binding/v0`). It covers the function name, description, JSON Schema, source text, bytecode, and a canonical fingerprint (`consts_sha256`) of recursive `CodeType` metadata (`co_code`, `co_consts`, `co_names`, `co_freevars`, `co_cellvars`, `co_varnames`), `__defaults__`, `__kwdefaults__`, and `__closure__` cells.

`verify_tool_list` recomputes it from the definition's name, description, and schema plus the registered callable. That path is for the process that holds the functions.

A gateway that does not host the functions uses a signed tool manifest instead. The service puts the code commitment (the three hashes inside the binding document) in the manifest and signs it. The gateway rebuilds `caar.tool-binding/v0` from the model-facing name, description, and schema plus that commitment, and compares the result to the CapCert pin. It never sees the callable. `examples/gateway_manifests.py` is two services and one gateway.

## CapCert

`issue_function_capcert` signs a normal `caar.capcert/v0` document.

| CapCert field | Function-calling meaning |
| --- | --- |
| `allowed_tools` | Function names the subject may call or serve |
| `tool_digests` | `tool_binding_digest` of each function at issue time |
| `allowed_scopes` | Exact scope strings. `ledger` does not imply `ledger.read` |
| `subject_public_key` | The only key that may sign hops (caller) or receipts/manifests (server) |
| `role` | `"server"` (default of `issue_function_capcert`) or `"caller"`. Enforced on hops, servers, and manifests (`role_violation` on mismatch) |
| `anchor` | Optional. `ten` or `chain:<registry-id>`. Omitted means `ten`. Pass `anchor=` to `issue_function_capcert` to include it. Unknown or unaccepted anchors are `anchor_not_accepted` |
| `issuer_party_id` | Optional. Party that owns the issuer key. Must equal `issuer_id`. Omitted means `issuer_id` is that party |

Issue one cert for the function runtime (`role="server"`) and one for the caller (`role="caller"`). Both pin the same digests. A later edit to the description, schema, source, bytecode, symbol/variable tables, defaults, nested code, or closure cells changes the live digest. The cert keeps the old pin.

## Tool lists

`registry.export(format=...)` builds the provider payload. Do not send that list until `verify_tool_list(defs, capcert, registry=..., anchor=...)` returns. `registry.expose(...)` is export plus that check, limited to names on the cert.

OpenAI-style, the only keys allowed:

```json
{
  "type": "function",
  "function": {
    "name": "ledger_balance",
    "description": "Posted balance for a demo account.",
    "parameters": {"type": "object", "properties": {"account": {"type": "string"}}}
  }
}
```

Anthropic-style, the only keys allowed:

```json
{
  "name": "ledger_balance",
  "description": "Posted balance for a demo account.",
  "input_schema": {"type": "object", "properties": {"account": {"type": "string"}}}
}
```

`parameters` and `input_schema` are the same JSON Schema object that went into the binding digest. An extra key (`strict`, `cache_control`, a hidden property) is `tool_poisoned`, because the model would see bytes the digest does not pin. A name that is not in `allowed_tools` is `scope_violation`. Unknown `format` values are `malformed`.

The check hashes the definition it was given, not a side copy of the description. Editing the exported description or adding a schema field changes the digest. Reordering schema keys does not; the digest is over RFC 8785 bytes.

## Model output to a signed call

The caller parses one tool call and signs. Scopes are chosen by the caller, not taken from the model.

OpenAI chat tool call. `arguments` is a JSON string. The parser also accepts an object when the caller has already decoded it. The hop digests the parsed object either way.

```json
{
  "id": "call_ledger_100",
  "type": "function",
  "function": {
    "name": "ledger_balance",
    "arguments": "{\"account\":\"acct-100\"}"
  }
}
```

Anthropic tool use. `input` is already an object.

```json
{
  "type": "tool_use",
  "id": "toolu_ledger_100",
  "name": "ledger_balance",
  "input": {"account": "acct-100"}
}
```

`parse_model_call` accepts those two objects. It does not accept a whole chat completion. Two argument strings that parse to the same object have the same `args_digest`.

## Call wire

Request `caar.functions/v1`. The hop is a `caar.hop/v1` token, the same format MCP uses, with `ctx = "fn:call"`. `tool` is the function name. `aud` is the target server CapCert's `subject_id` (checked by `FunctionVerifier.dispatch`, raising `audience_mismatch` on cross-server replays). `tdg` is the CapCert pin, copied from the server cert, not recomputed from a function the caller might have swapped. `adg` is SHA-256 of the JCS encoding of `arguments`. `present` carries the caller CapCert by value; it may be omitted once the verifier has cached it (`FunctionCaller(present=False)`).

```json
{
  "v": "caar.functions/v1",
  "name": "ledger_balance",
  "arguments": {"account": "acct-100"},
  "hop": "<base64url claims>.<base64url signature>",
  "present": {"v": "caar.present/v1", "capcerts": [{}]}
}
```

The decoded claims of that token:

```json
{
  "adg": "<unpadded base64url SHA-256>",
  "alg": "EdDSA",
  "aud": "ledger-server",
  "cap": "<unpadded base64url SHA-256 of JCS(caller CapCert)>",
  "ctx": "fn:call",
  "exp": 1795867260,
  "iat": 1795867200,
  "jti": "<22+ base64url chars>",
  "scp": ["ledger.read"],
  "tdg": "<unpadded base64url SHA-256; same bytes as the hex CapCert pin>",
  "tool": "ledger_balance",
  "v": "caar.hop/v1"
}
```

The signature covers `"caar.hop/v1" || 0x00 || claims_bytes`, where `claims_bytes` must be the exact RFC 8785 encoding. Verification uses the subject key of the CapCert whose digest is `cap`; the token carries no key. `alg` is required and must match that key (a P-256 subject requires `ES256` and CapCert `subject_alg` `ES256`). `issuer_key_id` selects one registered key of the issuing party.

REST clients send the token in the `X-CAAR-Hop` header with `ctx = "http:<METHOD> <target>"`, plus `X-CAAR-Present` on a cold call. `adg` is then unpadded base64url SHA-256 of the raw request body. `verify_request_hop` checks the token, CapCert chain, nonce, audience, method, target, and that body hash without MCP `_meta`. SLH-DSA subjects are not sent or accepted on those headers. Carry them in this function-call body (`hop` and `present`) or in MCP `_meta.caar`.

`FunctionVerifier.dispatch` then:

1. Verifies the hop: strict token encoding and claim allowlist, CapCert by digest from `present` or the verifier's artifact cache (`artifact_unknown` with `missing` otherwise, before the nonce is touched), caller CapCert under the trust anchor (with `expected_role="caller"`), `alg`, signature, `iat` not older than 300 seconds (`stale`) and not more than 30 seconds ahead (`future`), hop expiry, `aud == server["subject_id"]` (`audience_mismatch`), `ctx == "fn:call"`, scopes subset of the caller cert, and `arguments` matching `adg`. The nonce is recorded here (`replay` on a second use), after verifying `nonce_store.window >= freshness_window`. `SqliteNonceStore` survives a new process on the same file. `NonceCache` does not.
2. Requires the function to be registered. A certified name with no callable is `scope_violation`.
3. Requires the function's scopes to be present on the hop. A hop that only carries `ledger.write` for a function that requires `ledger.read` is `scope_violation`. The function does not run.
4. Recomputes the binding digest from the registered name, description, schema, and callable. A mismatch with the server pin, the published manifest (verified with `check_expiry=False` while `server_capcert` stays fully verified), or the hop's `tool_digest` is `tool_poisoned`. This is the code-swap check. It still runs if an earlier listing check saw the original function or if the 1-hour manifest TTL has elapsed.
5. Binds `arguments` against `inspect.signature(fn)` (missing or unexpected argument names fail cleanly with `malformed`), calls `fn(*bound.args, **bound.kwargs)`, and signs a receipt with the server subject key.

A hop that verifies and is then refused has consumed its nonce. Sign a new hop. The function still does not run.

## Receipt and response

The receipt is `caar.receipt/v1`. It binds the call by `hop`, the unpadded base64url SHA-256 of the token, plus `tool_name`, `tool_digest`, and `args_digest`. `result_digest` is the same encoding of the JCS bytes of `caar.result/v0`:

* `content`: one text block. Strings are used as-is. Any other return value must be an RFC 8785 value; the text is its JCS encoding.
* `is_error`: false for a normal return.
* `result_type`: `complete`.
* `structured_content`: `{"result": <return value>}`.

Success response:

```json
{
  "v": "caar.functions/v1",
  "ok": true,
  "name": "ledger_balance",
  "result": "1280.00",
  "is_error": false,
  "receipt": {},
  "server_capcert": {}
}
```

`FunctionCaller.verify_response` checks the server cert against the cert the caller was configured with (JCS digest), verifies the receipt under that cert's subject key, and checks that the receipt's `args_digest` matches the signed arguments and that `result_digest` matches `result`. Changing the result or substituting another call's receipt fails with `receipt_invalid`.

`handle_request` catches `CaarError` and returns:

```json
{
  "v": "caar.functions/v1",
  "ok": false,
  "caar_code": "tool_poisoned",
  "message": "live function does not match the server CapCert binding digest"
}
```

An `artifact_unknown` refusal adds `"missing": ["capcert:<unpadded base64url SHA-256>"]`. Resend with `present`; the `jti` was not spent.

`dispatch` raises instead. Use `dispatch` in process. Use `handle_request` at a boundary.

## Tool manifest

`caar.tool-manifest/v0` is signed by the service CapCert subject key. The signature covers the RFC 8785 bytes of the document with `signature` removed, the same rule as a CapCert and a receipt. Optional `alg` and `signer_key_id` follow the hop rules. `FunctionVerifier.publish_manifest` builds it from the live registry. `GET /manifest` returns that document.

```json
{
  "v": "caar.tool-manifest/v0",
  "service_id": "ledger-service",
  "issued_at": "2026-11-28T12:00:00Z",
  "not_after": "2026-11-28T13:00:00Z",
  "capcert": {},
  "tools": [
    {
      "name": "ledger_balance",
      "description": "Posted balance for a demo account.",
      "input_schema": {"type": "object"},
      "binding_digest": "<sha256 hex>",
      "code_sha256": "<sha256 hex>",
      "bytecode_sha256": "<sha256 hex>",
      "consts_sha256": "<sha256 hex>"
    }
  ],
  "signature": "<base64url>"
}
```

`service_id` is the CapCert `subject_id`. `capcert` is the service certificate, embedded so the gateway can verify the issuer chain without another fetch. `not_after` cannot pass the certificate's `not_after`. Default life is one hour, shortened to the certificate end when that is sooner. `issued_at` more than 30 seconds ahead of the verifier is `manifest_not_yet_valid`. `now >= not_after` is `manifest_expired`.

Each tool entry is sorted by name. `binding_digest` is `tool_binding_digest`. The three `*_sha256` fields are the code commitment inside that digest. Verification recomputes

```text
sha256(JCS({
  v: caar.tool-binding/v0,
  name, description, input_schema,
  code_sha256, bytecode_sha256, consts_sha256
}))
```

and requires it to equal both `binding_digest` and `capcert.tool_digests[name]`. A service that rewrites the description and resigns with its own key still fails that check, because the issuer pin was computed from the original description.

`verify_published_tool_list(defs, manifests, anchor=...)` takes one or more manifests and a model-facing list in either provider shape. For each definition:

* the name must appear in at least one manifest (`unknown_tool` otherwise). Two manifests from replicas of the same `service_id` publishing identical `(service_id, binding_digest, description, input_schema, code_sha256, bytecode_sha256, consts_sha256)` are accepted; conflicting definitions across manifests raise `malformed`
* the description string and the schema (JCS equality) must match the manifest entry (`tool_poisoned`)
* the digest recomputed from those list fields and the manifest's code commitment must match the entry

The CapCert is verified first: issuer key, epoch, revocation (`revoked`), role (`expected_role="server"`, raising `role_violation` for a caller cert or `malformed` if `role` is missing/invalid), and the certificate window (`capcert_expired`, `capcert_not_yet_valid`, `capcert_signature_invalid`, `capcert_key_mismatch`). The manifest signature is then checked under that certificate's subject key (`manifest_signature_invalid`). A bad issuer fails on the certificate, before the manifest signature is treated as the caller's key.

At call time, after `publish_manifest`, `FunctionVerifier` re-verifies the stored manifest with `check_expiry=False` (still enforcing full CapCert validity and revocation) and recomputes the live binding digest, refusing the call when it differs from the published entry (`tool_poisoned`). Valid calls therefore keep working after the 1-hour manifest TTL while `server_capcert` is still valid, yet any code swap after publication is still refused. On `GET /manifest`, `published_manifest(refresh_if_expired=True)` transparently re-signs a fresh manifest if the previous one expired and live code still matches both the CapCert and previous published pin; if live code drifted, `GET /manifest` refuses with HTTP 503 and `caar_code="tool_poisoned"` instead of serving an expired or poisoned manifest.

## Remote boundary

`function_http_server` serves `POST /call` and `GET /manifest` with the stdlib HTTP server. `function_asgi_app` is the same pair of routes as an ASGI callable (returning cleanly on `http.disconnect`). The call body is a JSON encoding of the request above. `GET /manifest` returns the signed manifest (auto-refreshed if expired and clean), 404 with `caar_code: malformed` when nothing has been published, or 503 with `caar_code` when refresh fails (for example `tool_poisoned` or `capcert_expired`). Signatures are over the JCS documents inside the JSON, not over the HTTP bytes, so whitespace in the body does not matter. Call bodies larger than 1 MiB are refused.

This HTTP server does not terminate TLS and does not authenticate the connection. Put it on a network you already trust, or behind TLS. The hop is what tells the function runtime which caller key was used.

## Codes

| `caar_code` | When |
| --- | --- |
| `tool_poisoned` | Listing or manifest description, schema, or binding digest does not match the pin; live function differs from the published manifest or the CapCert |
| `audience_mismatch` | Hop `audience` does not match the verifying server's `subject_id` |
| `role_violation` | CapCert `role` does not match the required role (`caller` vs. `server`) |
| `unknown_tool` | Model-facing name is not in any signed manifest |
| `manifest_signature_invalid` | Manifest signature was not made by the service CapCert subject key |
| `manifest_expired` | Manifest `not_after` has passed |
| `manifest_not_yet_valid` | Manifest `issued_at` is more than 30 seconds ahead |
| `revoked` | Embedded service CapCert id is in the revocation set |
| `capcert_signature_invalid` | Embedded CapCert was not signed by the trust anchor (wrong issuer) |
| `capcert_expired` / `capcert_not_yet_valid` | Embedded CapCert is outside its own window |
| `capcert_key_mismatch` | `service_id` is not the CapCert subject, or a signing key is not that subject |
| `scope_violation` | Function not on the cert, not registered, or hop missing a required scope |
| `replay` | Nonce already recorded |
| `stale` | Hop `issued_at` older than 300 seconds |
| `future` | Hop `issued_at` more than 30 seconds ahead |
| `hop_signature_invalid` | Hop signature was not made by the caller CapCert subject key |
| `args_digest_mismatch` | Request arguments do not match the signed digest |
| `receipt_invalid` | Receipt signature, hop binding, argument digest, or result digest failed |
| `malformed` | Shape the verifier will not interpret, unknown top-level fields, conflicting manifests, `async def` registration, or arguments that do not match the function signature |

## Limits

* `FunctionRegistry` supports synchronous functions only (`async def` is rejected at registration).
* `verify_tool_list` still needs the registered callables. The manifest is what a gateway can check without them. The code commitment in the manifest is a hash of source, bytecode, recursive code metadata, defaults, and closures, not the source text.
* A service that holds its subject key can sign a new manifest, and publication still has to match the issuer pin. A stolen service key plus a stolen issuer key is a full compromise. The gateway does not detect a description that was already poisoned when the issuer signed the digest.
* MCP listings are still unsigned. The manifest is not an MCP `tools/list` signature.
* The digest does not prove what the function does at runtime, and it does not see changes outside source, bytecode, code metadata, defaults, and closure cells (for example mutated module globals or C extensions).
* Argument JSON Schema is part of the digest. The dispatcher checks Python parameter binding (`inspect.signature`) so missing/unexpected keys return `malformed`, but it does not run a full JSON Schema type validator before the call.
* Return values have to be RFC 8785 values (or strings).
* OpenAI `strict` and Anthropic `cache_control` are not signed fields. They are rejected so they are not silently shown to the model.
* Keys, the nonce file, revocation, and epoch have the same limits as v0.2. See `DESIGN.md`. The manifest lifetime is its own `not_after`, not the 300 second hop freshness window. Standalone `verify_receipt` defaults to 60 s future skew; `FunctionCaller` passes its `max_future_skew` (default 30 s).
* Not audited. `generate_private_key()` in the example is not an issuer you should keep.
