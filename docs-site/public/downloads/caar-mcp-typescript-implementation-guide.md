# Implementing caar-mcp in TypeScript

caar-mcp 0.7.0 — Apache-2.0 research prototype. Wire-compatible TypeScript
implementation for Node.js 22+: MCP middleware, plain LLM function calling, signed
`caar.tool-manifest/v0` gateway verification, SQLite WAL replay protection, Ed25519
and ES256 signers, async nonce stores, and cross-language Python ↔ TypeScript
interoperability. Every wire document and error code matches the Python package
byte-for-byte; a Python gateway verifies TypeScript manifests and vice versa.

## How attestation works

1. An **issuer** signs **CapCert** documents (`caar.capcert/v0`): capability
   certificates that bind a subject public key to allowed tools, allowed scopes, and
   — for servers — a per-tool binding digest.
2. A **caller** proves it holds the private key named by its CapCert by signing a
   compact hop token (`caar.hop/v1`) for every call.
3. A **server** runs a tool only when the live description, JSON schema, and code
   still match the digest the issuer signed. Any mismatch is refused before the tool
   runs.
4. The server returns a **receipt** signed by its own CapCert subject key over
   "this hop, this tool digest, this argument digest, this result digest".

A passing check does not mean a shell command or a database write is safe, and a
receipt does not mean a human approved the call. This is not the full CAAR runtime.

## Requirements

- **Node.js >= 22.13** (uses built-in `node:crypto`, `node:sqlite`, `node:http`, and
  the Fetch API)
- The only runtime dependency is `@modelcontextprotocol/sdk` (pinned to 1.32.2)
- Post-quantum signers (`ML-DSA-65`, `ML-DSA-65-Ed25519`, `SLH-DSA-*`) use
  `node:crypto` only and need Node 24.7+; on older Node they fail closed with
  `unsupported_alg` (see `PqSigner`, `pqSupported()`)

## Install

The package is not on npm yet. Build from source:

```bash
curl -L https://codeload.github.com/edmondying-hash/caar-mcp/tar.gz/main | tar xz
cd caar-mcp-main/typescript
npm ci
npm run build
npm test
npx tsx examples/roundtrip.ts        # in-memory MCP client + server roundtrip
```

As a dependency of your project, point npm at the built folder:

```json
{ "dependencies": { "caar-mcp": "file:../caar-mcp/typescript" } }
```

then import from `"caar-mcp"` (main: middleware, CapCerts, hops, keys),
`"caar-mcp/functions"` (function calling, manifests), and `"caar-mcp/errors"`.
Inside the repo, the examples import from `../src/index.js` instead.

## 1. Issuer key and trust anchor

```bash
CAAR_ISSUER_PASSPHRASE="your-passphrase" npm run keygen -- --out issuer.pem
CAAR_ISSUER_PASSPHRASE="your-passphrase" npm run keygen -- --out issuer-p256.pem --alg ES256
```

Writes an AES-256-CBC encrypted PKCS#8 PEM with mode `0o600`, interoperable with
Python's `python -m caar_mcp.keygen`, plus the public SPKI PEM. Default algorithm is
EdDSA; `--alg ES256` writes a P-256 key.

```ts
import { TrustAnchor, generatePrivateKey, loadIssuerPrivateKey, loadIssuerPublicKey, publicKeyOf } from "caar-mcp";

// Tests and quickstarts only — keeps the key in process memory.
const issuer = generatePrivateKey();
const anchor = new TrustAnchor("caar-root-demo", publicKeyOf(issuer), 1);

// Production startup path:
const issuerKey = loadIssuerPrivateKey("issuer.pem");       // prompts via passphrase
const publicPem = loadIssuerPublicKey("issuer.pub.pem");
```

A CapCert is accepted only when its `epoch` equals the epoch configured on the trust
anchor. That integer is local configuration; rolling it is how you invalidate old
certs, and every verifier has to move together.

## 2. Attested MCP server and client

The runnable copy is `typescript/examples/roundtrip.ts`. The shape:

```ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  AttestedTools,
  CaarClientMiddleware,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  attachCaarServerMiddleware,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
} from "caar-mcp";

function ledgerBalance(args: Record<string, unknown>): string {
  return args.account === "acct-100" ? "1280.00" : "0.00";
}

const issuer = generatePrivateKey();
const anchor = new TrustAnchor("caar-root-demo", publicKeyOf(issuer), 1);
const serverKey = generatePrivateKey();
const clientKey = generatePrivateKey();

const server = new Server(
  { name: "ledger-demo", version: "0.4.0" },
  { capabilities: { tools: {} } },
);
const attested = new AttestedTools(server);
attested.register({
  name: "ledger_balance",
  description: "Posted balance for a demo account. Not a ledger and not a shell.",
  inputSchema: {
    type: "object",
    properties: { account: { type: "string" } },
    required: ["account"],
    additionalProperties: false,
  },
  scopes: ["ledger.read"],
  fn: ledgerBalance,
});

const digest = attested.digest("ledger_balance");
const serverCert = issueCapcert({
  issuerPrivateKey: issuer,
  issuerId: anchor.issuerId,
  subjectId: "ledger-server",
  subjectPublicKey: publicKeyB64u(serverKey),
  epoch: anchor.epoch,
  notBefore, expiresAt,
  allowedTools: ["ledger_balance"],
  allowedScopes: ["ledger.read"],
  toolDigests: { ledger_balance: digest },
  role: ROLE_SERVER,
});
const clientCert = issueCapcert({
  issuerPrivateKey: issuer,
  issuerId: anchor.issuerId,
  subjectId: "ledger-client",
  subjectPublicKey: publicKeyB64u(clientKey),
  epoch: anchor.epoch,
  notBefore, expiresAt,
  allowedTools: ["ledger_balance"],
  allowedScopes: ["ledger.read"],
  role: ROLE_CALLER,
});

attachCaarServerMiddleware({
  anchor,
  attested,
  serverPrivateKey: serverKey,
  serverCapcert: serverCert,
});

const clientMw = new CaarClientMiddleware({
  privateKey: clientKey,
  capcert: clientCert,
  anchor,
  serverCapcert: serverCert,
});

const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
const client = new Client({ name: "ledger-client", version: "0.4.0" });
await server.connect(serverTransport);
await client.connect(clientTransport);

const result = await clientMw.callTool(
  client,
  "ledger_balance",
  { account: "acct-100" },
  { scopes: ["ledger.read"] },
);
const receipt = result._meta.caar.receipt;
```

Notes:

- The server CapCert pins `attested.digest(name)` per tool through `toolDigests=`.
  JavaScript/V8 does not expose portable cross-process bytecode or reflective closure
  frames like CPython, so in `caar.tool-binding/v0` the TS implementation hashes:
  - `code_sha256`: `Function.prototype.toString.call(fn)` (native/bound rejected)
  - `bytecode_sha256`: a deterministic normalized JavaScript token stream
  - `consts_sha256`: a canonical fingerprint of function metadata, extracted
    literals/identifiers, own property descriptors, and optional explicit `bindings`
- All three are deterministic across processes and Node versions and fit the exact
  `caar.tool-binding/v0` schema, so Python gateways verify TypeScript manifests and
  vice versa.
- On the wire the client sends `params._meta.caar = { v: "caar.mcp/v1", hop, present? }`;
  the server answers with `result._meta.caar.receipt` and the server CapCert.
- Errors are `CaarError` subclasses (`ToolPoisoned`, `ReplayError`,
  `AudienceMismatch`, `RoleViolation`, `ArgsDigestMismatch`, ...) whose `.code`
  matches the Python `caar_code` strings exactly.

## 3. Plain LLM function calling

The runnable copy is `typescript/examples/function_calling.ts`.

```ts
import {
  ANTHROPIC_FORMAT,
  FunctionCaller,
  FunctionRegistry,
  FunctionVerifier,
  OPENAI_FORMAT,
  ROLE_CALLER,
  ROLE_SERVER,
  generatePrivateKey,
  issueFunctionCapcert,
  postFunctionCall,
  publicKeyB64u,
  publicKeyOf,
  startFunctionHttpServer,
  verifyToolList,
} from "caar-mcp/functions"; // + "caar-mcp" for keys/anchor

const registry = new FunctionRegistry();
registry.register(ledgerBalance, {
  name: "ledger_balance",
  description: "Posted balance for a demo account.",
  parameters: SCHEMA,
  scopes: ["ledger.read"],
});

const serverCert = issueFunctionCapcert(registry, {
  issuerPrivateKey: issuer,
  issuerId: anchor.issuerId,
  subjectId: "ledger-server",
  subjectPublicKey: publicKeyB64u(serverKey),
  epoch: 1,
  notBefore, expiresAt,
  role: ROLE_SERVER,
});
const callerCert = issueFunctionCapcert(registry, { /* ... role: ROLE_CALLER ... */ });

// Safe to place in a model request; raises ToolPoisoned on a poisoned description.
const openaiDefs = registry.expose(serverCert, { anchor, format: OPENAI_FORMAT });
const anthropicDefs = registry.expose(serverCert, { anchor, format: ANTHROPIC_FORMAT });

const verifier = new FunctionVerifier({
  registry, anchor, serverPrivateKey: serverKey, serverCapcert: serverCert,
});
const caller = new FunctionCaller({
  privateKey: callerKey, capcert: callerCert, anchor, serverCapcert: serverCert,
});

const srv = await startFunctionHttpServer(verifier);
const req = caller.signCall("ledger_balance", { account: "acct-100" }, ["ledger.read"]);
const [status, body] = await postFunctionCall(srv.url, req);
const receipt = caller.verifyResponse(body, req);
```

- `verifyToolList(defs, serverCert, { registry, anchor, format })` refuses a poisoned
  description or schema **before** the list is shown to a model, when the host has
  the code.
- A host without the code checks the list against the service's signed manifest
  (`GET /manifest`): `verifyPublishedToolList`. Identical replica manifests for the
  same `service_id` are accepted; conflicts are rejected. The call path still
  recomputes the live digest at call time, so a post-publication code swap is
  refused before the function runs.

## 4. REST hop transport

REST callers that are not MCP put the token in `X-CAAR-Hop`; `adg` is SHA-256 of the
raw request body and `ctx` binds `http:<METHOD> <target>`. `X-CAAR-Present` carries
the CapCerts on a cold call; `acceptPresentation` is the preflight for presentations
too large for a header budget.

API: `signRequestHop({ method, target, ... })`, `requestHeaders(hop, { present })`,
`verifyRequestHop(token, { presentHeader, cache, ... })`. See
`typescript/examples/rest_hop.ts`.

## 5. Trust-anchor backends and the hosted issuer

The production issuer is https://issuer.caar-mcp.dev (public reads: `/health`,
`/version`, `/v1/trust`, `/v1/revocations`). From 0.7.0 the anchor is the party's
root key, pinned out of band; build the backend from the live trust document:

```ts
import { RootKey, TrustAnchorRegistry, rootedTenBackend } from "caar-mcp";

const root = RootKey.fromJson(pinnedRoot); // { key_id, alg, public_key }
const anchor = new TrustAnchorRegistry([
  rootedTenBackend(await (await fetch(url)).json(), root, { relationships }),
]);
```

`rootedTenBackend` accepts only issuing keys the root delegated (30 days by default,
never more than 90) and not revoked, and gives each delegated key a validity window
that `verifyCapcert` enforces (`delegation_expired`, `delegation_invalid`, `revoked`).
A bare `TrustAnchor` is the one-party case; a `TrustAnchorRegistry` can accept any of
a set of backends or require a call to present every one of them. One issuer public
key cannot be trusted by two backends.

## 6. Nonce stores and freshness

- `MemoryNonceStore` / `AsyncMemoryNonceStore`: RAM only.
- `SqliteNonceStore` / `AsyncSqliteNonceStore`: `node:sqlite` WAL, primary key on the
  nonce, survives process restarts on that file; one process per file relies on
  SQLite's lock, not on a cluster.
- `PostgresNonceStore`: pass an injected query executor (anything with
  `query(text, values)`, e.g. a `node-postgres` client) to share one replay state
  across hosts; it retries transient SQLSTATEs under concurrent bootstrap contention.
- Hops older than 300 s are `stale`; more than 30 s ahead are `future`. CapCert
  validity windows default to 24 hours. Revocation is a JSON set of cert ids, checked
  after the signature (`revoked`).

## 7. Production checklist

- **Root key custody.** Load the issuer private key from the encrypted PEM
  (`loadIssuerPrivateKey`); do not use `generatePrivateKey()` on server start. A
  remote signer implements the `Signer` interface
  (`{ keyId, alg, sign(bytes) }`) and is called through the async signing API.
- **Roles and audience.** Explicit `ROLE_SERVER` / `ROLE_CALLER` on every CapCert;
  hop `aud` bound to the target server's `subjectId`.
- **Scopes.** Membership is exact string equality; a downstream hop may only narrow
  the parent grant.
- **Receipts.** A receipt attests this process's server key signed the digests after
  the checks above. It does not mean a human approved the call or that the host is
  uncompromised.

## More reading

- `typescript/README.md` — package overview and wire compatibility matrix
- `DESIGN.md` — design decisions and deliberate cuts from the v3 draft
- `docs/FUNCTIONS.md` — function-calling wire format
- `docs/whitepaper/WHITEPAPER.md` / `.pdf` — the white paper
- `docs/pq/POST-QUANTUM.md` — post-quantum sizes, header limits, rollout plan
- `SECURITY.md` — supported versions and private vulnerability reporting
- `issuer/README.md` — the hosted CapCert issuer (Railway-oriented)