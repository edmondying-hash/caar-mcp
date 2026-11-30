# CAAR-MCP (TypeScript)

Wire-compatible TypeScript implementation of **CAAR-MCP v0.5.0** (CapCert, signed hops, receipts, MCP middleware, plain LLM function calling, `caar.tool-manifest/v0` signed manifests, and pluggable trust-anchor backends).

Requires **Node.js >= 22.13** (uses built-in `node:crypto`, `node:sqlite`, `node:http`, and Fetch API; the only runtime dependency is `@modelcontextprotocol/sdk`).

## Quickstart

```bash
cd typescript
npm install
npm run build
npm test
```

## Examples

```bash
npx tsx examples/roundtrip.ts
npx tsx examples/function_calling.ts
npx tsx examples/gateway_manifests.ts
npx tsx examples/benchmark.ts
```

## Generate an Encrypted Issuer Key

Writes an AES-256-CBC encrypted PKCS#8 PEM with mode `0o600` (interoperable with Python's `python -m caar_mcp.keygen`) and its public SPKI PEM:

```bash
CAAR_ISSUER_PASSPHRASE="your-passphrase" npm run keygen -- --out issuer.pem
```

## Wire Compatibility with Python

Every wire document (`caar.capcert/v0`, `caar.hop/v0`, `caar.receipt/v0`, `caar.result/v0`, `caar.tool-binding/v0`, `caar.tool-manifest/v0`, `caar.functions/v0`, `caar.mcp/v0`), RFC 8785 (JCS) canonicalization, encrypted PKCS#8 PEM issuer keys, and all 31 `caar_code` error codes match the Python implementation byte-for-byte. A CapCert `anchor` field (`ten` or `chain:<registry-id>`; omitted means `ten`) is part of that wire format. The `ten` anchor is a registry of per-party issuer keys (`alg` defaults to `EdDSA`, optional `key_id`), not one global TEN issuer. Optional `issuer_party_id` names that party and must equal `issuer_id` when set. A single `TrustAnchor` is the one-party case. Cross-language interop is verified automatically in `tests/interop.test.ts`.

### Note on JavaScript Tool Binding

JavaScript/V8 does not expose portable cross-process bytecode or reflective closure frames like CPython's `__code__` / `__closure__`. In `caar.tool-binding/v0`:

- `code_sha256` hashes `Function.prototype.toString.call(fn)` (rejecting native/bound functions).
- `bytecode_sha256` hashes a deterministic normalized JavaScript token stream of the function (comments/whitespace stripped).
- `consts_sha256` hashes a canonical fingerprint of function metadata (`name`, `length`, async/generator flags), extracted literals/identifiers, own property descriptors on the function object, and optional explicit `bindings` passed at registration.

All three hashes are deterministic across processes and Node versions, and fit the exact `caar.tool-binding/v0` schema so Python gateways verify TypeScript manifests and vice versa.
