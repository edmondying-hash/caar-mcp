# Function calling (v0.3)

Plain LLM function calling, with no MCP session. A process registers Python functions, an issuer pins each function's binding digest in a CapCert, and two checks use that pin:

1. **Before model exposure.** `verify_tool_list` refuses a tool definition whose name, description, or JSON Schema does not match the digest. That is the listing gap in the white paper (section 9.2): v0.2 MCP only recomputes the digest when the tool is called, so a model can still read a poisoned `tools/list`.
2. **At call time.** The caller signs a hop over the model's parsed arguments. `FunctionVerifier` checks the hop, then the live function, and only then calls it. The response carries a receipt over the argument digest and the result digest.

No code in this package calls OpenAI, Anthropic, or any other model API. Those names are the JSON shapes below. `examples/function_calling.py` and the tests use fixtures.

MCP `tools/list` is unchanged. This check applies to functions registered with `FunctionRegistry`.

## Who can run the listing check

The binding digest is `tool_binding_digest` from `caar_mcp.binding` (`caar.tool-binding/v0`). It covers the function name, description, JSON Schema, source text, bytecode, and constants. `verify_tool_list` recomputes it from the definition's name, description, and schema plus the registered callable's code.

The process that is about to send the list to a model has to hold those callables. A gateway that only stores a CapCert and a JSON tool list cannot recompute the code half of the digest, and this prototype will not treat that list as verified. Remote execution is a separate step: the model host signs a hop and posts it to a process that does hold the function.

## CapCert

`issue_function_capcert` signs a normal `caar.capcert/v0` document.

| CapCert field | Function-calling meaning |
| --- | --- |
| `allowed_tools` | Function names the subject may call or serve |
| `tool_digests` | `tool_binding_digest` of each function at issue time |
| `allowed_scopes` | Exact scope strings. `ledger` does not imply `ledger.read` |
| `subject_public_key` | The only key that may sign hops (caller) or receipts (server) |

Issue one cert for the function runtime and one for the caller. Both pin the same digests. A later edit to the description, schema, source, bytecode, or constants changes the live digest. The cert keeps the old pin.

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

Request `caar.functions/v0`. The hop is `caar.hop/v0`, the same envelope MCP uses. `tool_name` is the function name. `tool_digest` is the CapCert pin, copied from the server cert, not recomputed from a function the caller might have swapped. `args_digest` is SHA-256 of the JCS encoding of `arguments`.

```json
{
  "v": "caar.functions/v0",
  "name": "ledger_balance",
  "arguments": {"account": "acct-100"},
  "hop": {
    "v": "caar.hop/v0",
    "hop_id": "...",
    "nonce": "...",
    "issued_at": "2026-11-28T12:00:00Z",
    "expires_at": "2026-11-28T12:01:00Z",
    "capcert": {},
    "tool_name": "ledger_balance",
    "scopes": ["ledger.read"],
    "args_digest": "<sha256 hex>",
    "tool_digest": "<sha256 hex>",
    "downstream": null,
    "parent_hop": null,
    "hop_signature": "<base64url>"
  }
}
```

`hop_signature` is Ed25519 over the RFC 8785 bytes of the hop with that field removed. Verification uses the caller CapCert subject key. A `signer_public_key` on the hop is not the verification key.

`FunctionVerifier.dispatch` then:

1. Verifies the hop: signature, CapCert under the trust anchor, `issued_at` not older than 300 seconds (`stale`) and not more than 30 seconds ahead (`future`), hop expiry, scopes subset of the caller cert, and `arguments` matching `args_digest`. The nonce is recorded here (`replay` on a second use). `SqliteNonceStore` survives a new process on the same file. `NonceCache` does not.
2. Requires the function to be registered. A certified name with no callable is `scope_violation`.
3. Requires the function's scopes to be present on the hop. A hop that only carries `ledger.write` for a function that requires `ledger.read` is `scope_violation`. The function does not run.
4. Recomputes the binding digest from the registered name, description, schema, and callable. A mismatch with the server pin or the hop's `tool_digest` is `tool_poisoned`. This is the code-swap check. It still runs if an earlier listing check saw the original function.
5. Calls `fn(**arguments)` and signs a receipt with the server subject key.

A hop that verifies and is then refused has consumed its nonce. Sign a new hop. The function still does not run.

## Receipt and response

The receipt is `caar.receipt/v0`. `result_digest` is SHA-256 of the JCS encoding of `caar.result/v0`:

* `content`: one text block. Strings are used as-is. Any other return value must be an RFC 8785 value; the text is its JCS encoding.
* `is_error`: false for a normal return.
* `result_type`: `complete`.
* `structured_content`: `{"result": <return value>}`.

Success response:

```json
{
  "v": "caar.functions/v0",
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
  "v": "caar.functions/v0",
  "ok": false,
  "caar_code": "tool_poisoned",
  "message": "live function does not match the server CapCert binding digest"
}
```

`dispatch` raises instead. Use `dispatch` in process. Use `handle_request` at a boundary.

## Remote boundary

`function_http_server` serves `POST /call` with the stdlib HTTP server. `function_asgi_app` is the same contract as an ASGI callable. The body is a JSON encoding of the request above. Signatures are over the JCS documents inside it, not over the HTTP bytes, so whitespace in the HTTP body does not matter. Bodies larger than 1 MiB are refused.

This HTTP server does not terminate TLS and does not authenticate the connection. Put it on a network you already trust, or behind TLS. The hop is what tells the function runtime which caller key was used.

## Codes

No new codes. The function path uses the codes in `caar_mcp.errors`.

| `caar_code` | When |
| --- | --- |
| `tool_poisoned` | Listing digest mismatch, extra listing field, or live function digest mismatch |
| `scope_violation` | Function not on the cert, not registered, or hop missing a required scope |
| `replay` | Nonce already recorded |
| `stale` | `issued_at` older than 300 seconds |
| `future` | `issued_at` more than 30 seconds ahead |
| `hop_signature_invalid` | Hop signature was not made by the caller CapCert subject key |
| `args_digest_mismatch` | Request arguments do not match the signed digest |
| `receipt_invalid` | Receipt signature, hop binding, argument digest, or result digest failed |
| `malformed` | Shape the verifier will not interpret |

## Limits

* The listing check needs the registered callables. It is not a signature over `tools/list` that a stranger can check from the JSON alone.
* MCP listings are still unsigned.
* The digest does not prove what the function does at runtime, and it does not see a change the interpreter does not reflect in source, `co_code`, or `co_consts`.
* Argument JSON Schema is part of the digest. The dispatcher does not run a full JSON Schema validator before the call. It passes the signed object as keyword arguments.
* Return values have to be RFC 8785 values (or strings).
* OpenAI `strict` and Anthropic `cache_control` are not signed fields. They are rejected so they are not silently shown to the model.
* Keys, the nonce file, revocation, and epoch have the same limits as the rest of v0.3. See `DESIGN.md`.
* Not audited. `generate_private_key()` in the example is not an issuer you should keep.
