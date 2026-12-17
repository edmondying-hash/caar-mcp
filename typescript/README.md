# CAAR-MCP (TypeScript)

Wire-compatible TypeScript implementation of **CAAR-MCP 0.7.0** (CapCert, compact `caar.hop/v1` hop tokens with by-digest CapCert and parent references, `ArtifactCache`, receipts, MCP middleware, plain LLM function calling, `caar.tool-manifest/v0` signed manifests, pluggable trust-anchor backends, Ed25519 and ES256 signers, and async nonce stores).

Optional post-quantum algorithms (`ML-DSA-65`, `ML-DSA-65-Ed25519`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`) use `node:crypto` only and need Node 24.7 or later; on older Node they fail closed with `unsupported_alg`. See `PqSigner`, `pqSupported()` and [../docs/pq/POST-QUANTUM.md](../docs/pq/POST-QUANTUM.md).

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

Writes an AES-256-CBC encrypted PKCS#8 PEM with mode `0o600` (interoperable with Python's `python -m caar_mcp.keygen`) and its public SPKI PEM. `--alg ES256` writes a P-256 key. The default is EdDSA.

```bash
CAAR_ISSUER_PASSPHRASE="your-passphrase" npm run keygen -- --out issuer.pem
CAAR_ISSUER_PASSPHRASE="your-passphrase" npm run keygen -- --out issuer-p256.pem --alg ES256
```

## Wire Compatibility with Python

Every wire document matches the Python implementation, including `anchor`, `issuer_party_id`, `alg`, `subject_alg`, `issuer_key_id`, and receipt `server_key_id`. Error codes match, including `alg_mismatch`, `unsupported_alg`, and `unknown_key_id`. Cross-language interop is in `tests/interop.test.ts`, `tests/interop_es256.test.ts`, and `tests/transport.test.ts`.

### Algorithms

`Signer` is `{ keyId: string; alg: "EdDSA" | "ES256"; sign(bytes: Uint8Array): Promise<Uint8Array> }`. An empty `keyId` is omitted from the document. Absent `alg` means EdDSA. A P-256 key requires explicit `ES256`. The public key is the 65-byte uncompressed point `0x04 || X || Y`. The signature is 64-byte JOSE `r || s` with low-S. `issuer_key_id` selects one registered key of the issuing party. `subject_alg` names the subject key. Receipts use `server_key_id`. Manifests use `signer_key_id`. Hops carry `alg` only (required in `caar.hop/v1`).

`AsyncMemoryNonceStore` and `AsyncSqliteNonceStore` return Promises from `checkAndRecord`. `verifyHopAsync` uses them. `PostgresNonceStore` shares one replay state across hosts: pass an injected query executor (anything with `query(text, values)`, e.g. a `node-postgres` client) and it retries transient SQLSTATEs under concurrent bootstrap contention. The sync stores are unchanged. `X-CAAR-Hop` is the REST header form: the token itself (`signRequestHop({method, target, ...})`, `requestHeaders(hop, {present})`, `verifyRequestHop(token, {presentHeader, cache, ...})`). `X-CAAR-Present` carries the CapCerts on a cold call; `acceptPresentation` is the preflight for presentations too large for a header.

### Note on JavaScript Tool Binding

JavaScript/V8 does not expose portable cross-process bytecode or reflective closure frames like CPython's `__code__` / `__closure__`. In `caar.tool-binding/v0`:

- `code_sha256` hashes `Function.prototype.toString.call(fn)` (rejecting native/bound functions).
- `bytecode_sha256` hashes a deterministic normalized JavaScript token stream of the function (comments/whitespace stripped).
- `consts_sha256` hashes a canonical fingerprint of function metadata (`name`, `length`, async/generator flags), extracted literals/identifiers, own property descriptors on the function object, and optional explicit `bindings` passed at registration.

All three hashes are deterministic across processes and Node versions, and fit the exact `caar.tool-binding/v0` schema so Python gateways verify TypeScript manifests and vice versa.

## Hosted issuer

The production CapCert issuer that signs with this package is [https://issuer.caar-mcp.dev](https://issuer.caar-mcp.dev). Public reads are `/health`, `/version`, `/v1/trust`, and `/v1/revocations`. From 0.7.0, pin the party's root key out of band and build the backend from the live `GET /v1/trust` (`caar.ten-trust/v1`):

```ts
import { RootKey, TrustAnchorRegistry, rootedTenBackend } from "caar-mcp";

const root = RootKey.fromJson(pinnedRoot); // { key_id, alg, public_key }
const anchor = new TrustAnchorRegistry([rootedTenBackend(await (await fetch(url)).json(), root, { relationships })]);
```

It checks every delegation (`caar.issuing-delegation/v1`) and root revocation under the pinned root, the 90-day cap, and the issuing-key signatures, and gives each delegated key a validity window that `verifyCapcert` enforces (`delegation_expired`, `delegation_invalid`, `revoked`). `signDelegation`, `signRootRevocation`, `verifyDelegation`, `verifyRootRevocation`, and `verifyTrustDocument` are exported too; the Python package has the same functions in snake case, byte-compatible. The snapshot in the [root README](../README.md) (party `caar-issuer`, epoch `0`, key `ed-2026-11`) is the 0.6.x document, not a pin.
