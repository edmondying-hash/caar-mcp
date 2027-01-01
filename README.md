# caar-mcp

Prototype library (0.7.0) for two slices of CAAR attestation: **MCP tool calls** and **plain LLM function calls**. Both use **CapCert**, **compact signed hop tokens** (`caar.hop/v1`), and **receipts**. A tool service also publishes a **signed tool manifest** so a gateway can check a model-facing tool list without hosting the function. Signatures are Ed25519 by default. ES256 (P-256, low-S) is available through the same `Signer` interface. A verifier can use more than one trust-anchor backend.

White paper: [docs/whitepaper/WHITEPAPER.md](docs/whitepaper/WHITEPAPER.md) and [docs/whitepaper/WHITEPAPER.pdf](docs/whitepaper/WHITEPAPER.pdf). Function-calling wire format: [docs/FUNCTIONS.md](docs/FUNCTIONS.md). SOP-governed AI ERP framework papers: [docs/erp/](docs/erp/).

This is a 0.7.0 research prototype, not audited. 0.7.0 adds a two-tier root for issuer keys (`caar.ten-trust/v1`; see "Two-tier root" in [DESIGN.md](DESIGN.md)). 0.6.0 replaced the v0 hop envelope with the `caar.hop/v1` token and does not accept v0 (see "Hop v1" in [DESIGN.md](DESIGN.md)). Report a vulnerability privately; see [SECURITY.md](SECURITY.md).

A caller proves it holds the private key named by an issuer-signed CapCert. The hop signature is checked against that key. The server runs a tool or function only when the live description, JSON schema, and code still match the digest the issuer signed. The server then returns a receipt signed by its own CapCert subject key.

On MCP, attestation sits in the official `_meta.caar` field. The package uses the `mcp` Python SDK as a dependency and does not fork the protocol. Function calling does not use MCP. The host that has the code checks the tool list against the binding digest before the list can be sent to a model. A gateway that does not have the code checks the same list against a manifest the tool service signed. That is the listing gap v0.2 leaves open for `tools/list`.

## What this is not

This is not the full CAAR runtime. There is no shell sandbox, no SQL hash chain, no federation, and no AI self-healing. A passing test here does not mean a shell command or a database write is safe.

It does not call OpenAI, Anthropic, or any other model API. Tests and the examples use fixture tool calls in those providers' JSON shapes.

It is also not a production authority service. See the checklist below.

## Install and test

Python 3.11+. Direct dependencies are pinned in `pyproject.toml` (`cryptography`, `rfc8785`, `mcp`).

```bash
pip install -e ".[dev]"
pytest
PYTHONPATH=src python examples/roundtrip.py
PYTHONPATH=src python examples/function_calling.py
PYTHONPATH=src python examples/gateway_manifests.py
PYTHONPATH=src python examples/benchmark.py
```

`pytest` runs the attack and hardening tests: description, schema, and code tampering (including `co_names`, defaults, nested code, and closures), cross-server hop replay (`audience_mismatch`), role separation (`role_violation`), replay (including 20-process concurrent SQLite), scope and downstream violations, expired CapCerts, a hop signed by a key that is not the CapCert subject, strict field allowlists, and manifest checks (unknown tool, bad signature, expired/refresh, replicas, revoked, wrong issuer). `examples/roundtrip.py` connects an in-process MCP client and server, calls one demo tool, and prints the receipt. It does not open a port. `examples/function_calling.py` checks an OpenAI-style and an Anthropic-style tool list, posts one signed call to a localhost function boundary, and prints two refused attacks. `examples/gateway_manifests.py` checks one tool list against manifests from two services and refuses a poisoned description. `examples/benchmark.py` measures median and p99 latency for sign + verify + receipt (`MemoryNonceStore` and `SqliteNonceStore`) and gateway manifest verification. Neither function-calling example calls a model.

## Issuer key

Verifiers need the issuer **public** PEM only. The private key stays in an encrypted PKCS#8 file. The passphrase is `CAAR_ISSUER_PASSPHRASE`, not an argument.

```bash
CAAR_ISSUER_PASSPHRASE='...' python -m caar_mcp.keygen --out issuer.pem --public issuer.pub.pem
```

```python
from caar_mcp import TrustAnchor, load_issuer_public_key

anchor = TrustAnchor("caar-root", load_issuer_public_key("issuer.pub.pem"), epoch=1)
```

`generate_private_key()` still exists for tests and `examples/roundtrip.py`. It keeps the key in process memory and is not the startup path for a server. `python -m caar_mcp.keygen --alg ES256` writes a P-256 key instead. The default remains EdDSA.

## Signers and algorithms

`Ed25519Signer` and `ES256Signer` implement `Signer`: `algorithm`, `key_id`, `public_key()`, and `sign(payload) -> bytes`. Pass either a signer or a `cryptography` private key to `issue_capcert`, `sign_hop`, `sign_receipt`, and `sign_tool_manifest`. A signer whose `sign` returns an awaitable is used through `issue_capcert_async`, `sign_hop_async`, `sign_receipt_async`, `sign_tool_manifest_async`, and `verify_hop_async`.

Absent `alg` means EdDSA, so previously signed objects still verify. An ES256 document always carries `alg: "ES256"`. The verifier uses the trusted key's algorithm and rejects a mismatch (`alg_mismatch`) or any other value, including `none` (`unsupported_alg`). ES256 public keys are the 65-byte uncompressed P-256 point. Signatures are 64-byte JOSE `r || s` with low-S. High-S is rejected.

Post-quantum signing is optional and off by default: `ML-DSA-65`, the composite `ML-DSA-65-Ed25519` (both need only `cryptography`), and experimental `SLH-DSA-SHA2-128s` / `SLH-DSA-SHA2-128f` (`pip install 'caar-mcp[slh-dsa]'`). Use `MLDSA65Signer`, `MLDSA65Ed25519Signer` or `SLHDSASigner(alg=...)` through the same `Signer` interface. An SLH-DSA subject key needs `issue_capcert(..., subject_alg=...)` because its 32 bytes look like Ed25519. Exact encodings are in [DESIGN.md](DESIGN.md); sizes, header limits and the rollout plan are in [docs/pq/POST-QUANTUM.md](docs/pq/POST-QUANTUM.md).

`TrustAnchor(..., key_id="current", keys=(TrustAnchorKey(next_public, "next"),))` holds more than one issuer key. `issuer_key_id` on a CapCert selects one of them. It is not trusted by itself. An unknown id is `unknown_key_id`. Hops, receipts, and manifests may carry `signer_key_id` as a signed hint. The subject public key inside the CapCert remains the verification key.

`AsyncMemoryNonceStore` and `AsyncSqliteNonceStore` implement `AsyncNonceStore.check_and_record`. The SQLite store runs the existing sync store with `asyncio.to_thread`. `PostgresNonceStore` is a sync store that takes an injected DB-API connection or psycopg 3 pool (`pip install 'caar-mcp[postgres]'`), so several hosts can share one replay state. `verify_hop` and the sync stores are unchanged. `SyncNonceStoreAdapter` wraps a sync store for `verify_hop_async`.

## Wire it into a server and a client

The runnable copy is `examples/roundtrip.py`. The shape is:

```python
from mcp import Client
from mcp.server import MCPServer

from caar_mcp import (
    AttestedTools,
    CaarClientMiddleware,
    TrustAnchor,
    caar_server_middleware,
    issue_capcert,
)

server = MCPServer("ledger-demo", version="0.1.0")
attested = AttestedTools(server)

@attested.tool("ledger.read", description="Posted balance for a demo account.")
def ledger_balance(account: str) -> str:
    ...

# Issue server_cert (pins attested.digest(name)) and client_cert
# from a TrustAnchor whose public key never travels inside the cert.
server.middleware.append(
    caar_server_middleware(
        anchor=anchor,
        attested=attested,
        server_private_key=server_key,
        server_capcert=server_cert,
        # nonce_cache=SqliteNonceStore("caar-nonces.sqlite"),
        # revoked=load_revocation_list("revoked.json"),
    )
)

client_mw = CaarClientMiddleware(
    private_key=client_key,
    capcert=client_cert,
    anchor=anchor,
    server_capcert=server_cert,
)
async with Client(server) as client:
    result = await client_mw.call_tool(
        client, "ledger_balance", {"account": "acct-100"}, scopes=["ledger.read"]
    )
    receipt = result.meta["caar"]["receipt"]
```

On the wire the client sends `params._meta.caar = {v: "caar.mcp/v1", hop: <token>, present?}`. `present` carries the CapCerts (and parent tokens) by value; the server caches them after a successful verify (`artifact_cache=`), so a client may send `present=False` once the server has seen them, and a cold server answers `artifact_unknown` with `data["missing"]` instead of running anything. The server answers with `result._meta.caar.receipt` and the server CapCert. `Client.call_tool(..., meta=)` and `MCPServer(middleware=[...])` are the SDK's own hooks. `Server.middleware` is marked provisional in mcp 2.3; this package is pinned to that version because it reads the live tool from `MCPServer._tool_manager`.

Catch `mcp.shared.exceptions.MCPError` inside the client context. `data["caar_code"]` is the stable reason (`tool_poisoned`, `audience_mismatch`, `role_violation`, `replay`, `stale`, `future`, `revoked`, `capcert_expired`, `capcert_not_yet_valid`, `capcert_key_mismatch`, `anchor_not_accepted`, `anchor_key_conflict`, `anchor_cache_stale`, `issuer_party_mismatch`, `alg_mismatch`, `unsupported_alg`, `unknown_key_id`, and the others in `caar_mcp.errors`).

A CapCert may name its trust-anchor backend in `anchor` (`ten`, or `chain:<registry-id>`). Omitting the field means `ten`, and `issue_capcert` leaves it off unless you pass `anchor`, so existing certificates still verify. The `ten` backend is a registry of per-party issuer keys. Each key has `alg` (`EdDSA` or `ES256`) and an optional `key_id`. `issuer_key_id` selects one of that party's keys and is not a key itself. The registered key's `alg` is what verification uses. `issuer_id` is the issuing party. Optional `issuer_party_id` must name that same party. A bare `TrustAnchor` is the one-party case. A `TrustAnchorRegistry` can accept any of a set of backends or require a call to present every one of them. One issuer public key cannot be trusted by two backends. See [DESIGN.md](DESIGN.md).

REST callers that are not MCP put the token in `X-CAAR-Hop`. `adg` is SHA-256 of the raw request body and `ctx` binds `http:<METHOD> <target>`. The first request to a cold server adds `X-CAAR-Present` (base64url of the presentation) when it fits the 7680-byte header budget, or posts the presentation to a preflight endpoint that calls `accept_presentation`. After that, the token alone is enough. `sign_request_hop(method=, target=)`, `request_headers`, `decode_hop_header`, and `verify_request_hop(present_header=, cache=)` are the transport-agnostic API. `examples/rest_hop.py` is a two-request sketch. A warm hop header line is 552 bytes with an Ed25519 subject and about 4.9 KB with ML-DSA-65 at depth 1 (621 bytes and about 5.0 KB once a parent digest is present). SLH-DSA subjects (about 11 KB) are body-only: the HTTP header path refuses them, and MCP `_meta` or the function-call body carries them.

## Function calling

The runnable copy is `examples/function_calling.py`. The wire format and the OpenAI and Anthropic JSON shapes are in [docs/FUNCTIONS.md](docs/FUNCTIONS.md). The shape is:

```python
from caar_mcp import (
    FunctionCaller,
    FunctionRegistry,
    FunctionVerifier,
    TrustAnchor,
    issue_function_capcert,
)

registry = FunctionRegistry()

@registry.attested_function(
    "ledger.read",
    description="Posted balance for a demo account.",
    parameters={"type": "object", "properties": {"account": {"type": "string"}}},
)
def ledger_balance(account: str) -> str:
    ...

# Issue server_cert and caller_cert. Both pin registry.digest(name).
defs = registry.expose(server_cert, anchor=anchor, format="openai")
# defs is safe to place in a model request. "anthropic" is the other format.
# A poisoned description or a hidden schema field raises tool_poisoned here.

caller = FunctionCaller(
    private_key=caller_key, capcert=caller_cert, anchor=anchor, server_capcert=server_cert
)
verifier = FunctionVerifier(
    registry=registry, anchor=anchor, server_private_key=server_key, server_capcert=server_cert
)
request = caller.sign_model_call(model_tool_call, scopes=["ledger.read"])
response = verifier.dispatch(request)
receipt = caller.verify_response(response, request=request)
```

`verifier.handle_request(request)` is the same check as a dict in, dict out, for a process boundary. `function_http_server` and `function_asgi_app` in `caar_mcp.functions` are that function behind stdlib HTTP and ASGI. They do not terminate TLS.

The local listing check needs the registered function objects, because the digest includes the code. A gateway uses `verify_published_tool_list` and the service's signed manifest (`GET /manifest` on the same HTTP and ASGI apps). The manifest carries the code commitment so the gateway can recompute the binding digest without the callable. See [docs/FUNCTIONS.md](docs/FUNCTIONS.md). MCP `tools/list` is still not signed.

```python
from caar_mcp import verify_published_tool_list

manifest = verifier.publish_manifest()
verify_published_tool_list(openai_or_anthropic_defs, [manifest], anchor=anchor)
```

A hop's signed `issued_at` must be no older than 300 seconds and no more than 30 seconds ahead. CapCerts carry signed `not_before` and `not_after` (default life 24 hours). `expires_at` is the same instant, still accepted. `revoked.json` is either `{"revoked": ["cert-id"]}` or a JSON list of ids.

## Production checklist

* **Root key custody.** Load the issuer private key from the encrypted PEM (created atomically with `0o600` permissions by `caar_mcp.keygen`). Do not call `generate_private_key()` on server start. The passphrase is an environment variable; the process still sees the decrypted key in memory after load. A remote signer implements `Signer` and is called through the async signing API. The shipped signers are in-process. The server receipt key is a separate subject key and has the same limit.

* **Roles and audience.** Every CapCert requires an explicit `role="server"` or `role="caller"` (`malformed` if absent/invalid, `role_violation` on mismatch). Every hop requires `aud` bound to the target server's `subject_id` so a captured hop cannot be replayed against another server (`audience_mismatch`).

* **Replay store.** `SqliteNonceStore` records nonces in a local SQLite file (WAL, primary key on the nonce, indexed `issued_at`, reusable lock-guarded connection) and rejects a replay after a process restart on that file. `NonceCache` / `MemoryNonceStore` is still RAM only. `AsyncSqliteNonceStore` and `AsyncMemoryNonceStore` keep that contract for `verify_hop_async`. `PostgresNonceStore` shares one replay state across hosts: pass a DB-API connection (psycopg 2/3) or a psycopg 3 pool, and its `INSERT ... ON CONFLICT DO NOTHING` against the nonce primary key lets exactly one concurrent writer win on every host; rows older than the freshness window are pruned. The driver stays optional (`pip install 'caar-mcp[postgres]'`), so the library itself has no database dependency. `verify_hop` refuses a store whose `.window` is shorter than `freshness_window`. The SQLite file is only as durable as the disk it sits on, and two processes on one file rely on SQLite's lock, not on a cluster.

* **Freshness.** Hops older than 300 seconds are `stale`. Hops more than 30 seconds in the future are `future`. Standalone `verify_receipt` defaults to 60 seconds future skew and 5 minutes age; `CaarClientMiddleware` and `FunctionCaller` pass their configured `max_future_skew` (default 30 seconds). The nonce store only has to keep nonces inside the hop freshness window. CapCert `not_after` is a separate, longer limit (default 24 hours) and uses `capcert_expired` / `capcert_not_yet_valid`. Revocation is a JSON set of cert ids, checked after the signature, code `revoked`.

* **Epoch.** A CapCert is accepted only when its `epoch` equals the epoch configured on the `TrustAnchor`. That integer is local configuration, not a distributed clock. Rolling it is how you invalidate old certs, and every verifier has to move together.

* **Tool binding.** One SHA-256 covers the JCS encoding of name, description, JSON schema, source text (`inspect.getsource`), bytecode (`co_code`), and a canonical fingerprint (`consts_sha256`) covering recursive `CodeType` metadata (`co_code`, `co_consts`, `co_names`, `co_freevars`, `co_cellvars`, `co_varnames`), `__defaults__`, `__kwdefaults__`, and `__closure__` cells. Changing any of those changes the digest. This is not a measured boot. MCP `tools/list` is not signed; a listing can still display a lie, and the MCP call is refused when the live tool does not match the server CapCert. For plain function calling, `verify_tool_list` refuses a poisoned description or schema before that list is shown to a model when the host has the code. A gateway checks the list against a signed manifest instead (accepting identical replica manifests for the same `service_id` and rejecting conflicts). The call path still recomputes the live digest, including against the published manifest (without breaking calls when the 1-hour manifest TTL elapses while `server_capcert` is valid), so a code swap after publication is refused before the function runs.

* **Scopes.** Membership is exact string equality. `ledger` does not imply `ledger.read`. A downstream hop may only narrow the parent grant.

* **Canonicalization.** Signatures use RFC 8785 (`rfc8785`), not `json.dumps(..., sort_keys=True)`. Those two encodings differ for keys above U+FFFF.

* **What a receipt means.** It means this process's server key signed "this hop, this tool digest, this argument digest, this result digest" after the checks above. It does not mean a human approved the call, that the host is uncompromised, or that another machine would agree.

Details and the deliberate cuts from the v3 draft are in `DESIGN.md`.

## TypeScript implementation

A wire-compatible TypeScript implementation for Node.js 22+ (with `@modelcontextprotocol/sdk` middleware, plain function calling, signed `caar.tool-manifest/v0` gateway verification, SQLite WAL replay protection, Ed25519 and ES256 signers, async nonce stores, encrypted PKCS#8 PEM keygen, and cross-language Python ↔ TypeScript interoperability tests) lives in [`typescript/`](typescript/README.md).

## CapCert issuer

[`issuer/`](issuer/README.md) is a Railway-oriented HTTP service that issues `caar.capcert/v0` certificates for one TEN party. TEN pins the party's root key once and builds its `TenTrustBackend` from `GET /v1/trust` with `rootedTenBackend`, which accepts only issuing keys the root delegated (30 days by default, never more than 90) and not revoked. It passes `GET /v1/revocations` into `verifyCapcert`. Issuance is authenticated (API key plus proof of possession of the subject key) and denied unless a per-client policy allows the subject, role, scopes, tools, and TTL. Production loads encrypted issuer keys from the environment and stores clients, certificates, revocations, and the audit log in Postgres. Demo mode, including toy `echo` / `time` / `add` tools, stays off unless it is selected explicitly. Admin calls are limited to a short, operator-configured window with TOTP; misuse is routed to a separate decoy service ([`decoy/`](decoy/README.md)) and alerted. The issuer README has the local run, the Railway settings, the root ceremony runbook, and the exact values TEN has to pin.

## Hosted CapCert issuer

The production issuer is [https://issuer.caar-mcp.dev](https://issuer.caar-mcp.dev). If that name does not resolve, the same service is at [https://caar-issuer-production.up.railway.app](https://caar-issuer-production.up.railway.app).

Public reads, no credentials:

* [https://issuer.caar-mcp.dev/health](https://issuer.caar-mcp.dev/health)
* [https://issuer.caar-mcp.dev/version](https://issuer.caar-mcp.dev/version)
* [https://issuer.caar-mcp.dev/v1/trust](https://issuer.caar-mcp.dev/v1/trust)
* [https://issuer.caar-mcp.dev/v1/revocations](https://issuer.caar-mcp.dev/v1/revocations)

Up to 0.6.x, `GET /v1/trust` was the trust anchor. From 0.7.0 the anchor is the party's root key, pinned out of band, and `/v1/trust` carries the root-signed delegations. The 0.6.x document published at the time of this note names:

| Field | Value |
| --- | --- |
| `party_id` | `caar-issuer` |
| `epoch` | `0` |
| `key_id` | `ed-2026-11` |
| `alg` | `EdDSA` |
| `public_key` | `PYQkT519shx-JbQY6Tna7d_etkbjw3Q2bXu8IaU-9xk` |

`public_key` is the unpadded base64url Ed25519 key `PartyIssuerKey` accepts. This table is a snapshot, not the pin. Issuance is not one of these public routes.

## Try it: public demo issuer

A separate demo issuer is at [https://demo.caar-mcp.dev](https://demo.caar-mcp.dev). If that name does not resolve, the same service is at [https://caar-issuer-demo-production.up.railway.app](https://caar-issuer-demo-production.up.railway.app). It is not the production issuer above. It only serves the toy tools.

The demo's issuer key and its root (`demo-root`, in the `root` object of [https://demo.caar-mcp.dev/v1/trust](https://demo.caar-mcp.dev/v1/trust)) are ephemeral and change on every restart. Since 0.7.0 the examples check the `caar.ten-trust/v1` trust document against a root pin in `CAAR_ROOT_PIN` (JSON `{ "key_id", "alg", "public_key" }`, copied from `.root` in `GET /v1/trust`). Leaving it unset means trust on first use: the example trusts the root it was just served and prints a warning with that root's SHA-256 fingerprint. The fingerprint is also in the issuer's startup log (`issuer_root_ephemeral`, `root_public_key_sha256`), so you can compare the two. The [issuer README](issuer/README.md#try-it-public-demo-issuer) has the details.

Certificates from this demo use:

| Field | Value |
| --- | --- |
| party | `caar-demo` |
| epoch | `1` |
| subject | `demo-caller` |
| tools | `echo`, `time`, `add` |
| scope | `demo.echo` |
| TTL | at most 600 seconds |
| audience | `caar-demo-server` |

The API key below is a **public demo-only key**. It can only issue 10-minute certificates for those toy tools. It never works against the production issuer, and it may be rotated at any time.

```text
demo-public-mVjFxEtoHBWoQQbSbVZCLBEULWetDbo2FIJ_7FOJyDI
```

Node.js 22.13 or newer:

```bash
curl -L https://codeload.github.com/edmondying-hash/caar-mcp/tar.gz/main | tar xz
cd caar-mcp-main/typescript && npm ci && npm run build
cd ../issuer && npm ci
export ISSUER_URL=https://demo.caar-mcp.dev
export API_KEY=demo-public-mVjFxEtoHBWoQQbSbVZCLBEULWetDbo2FIJ_7FOJyDI
npx tsx examples/demo-call.ts
```

`demo-call.ts` should print a successful echo, then a rejected replay, then a rejected tamper. The first line also shows the header sizes:

```text
warning: no CAAR_ROOT_PIN; trust on first use of the root served by this issuer (demo-root EdDSA sha256=...)
success 200 {"text":"hello"} (X-CAAR-Hop 543 B, X-CAAR-Present 859 B in header)
replay 400 replay
tamper 400 args_digest_mismatch
```

On the post-quantum preview, presentations for PQ subjects are too large for one header line; `demo-call.ts` then sends them first to `POST /demo/present` (`SUBJECT_ALG=ML-DSA-65`).

The same shell can ask for a short caller CapCert and verify it against the trust document just fetched:

```bash
SUBJECT_ID=demo-caller SCOPES=demo.echo TOOLS=echo npx tsx examples/issue-capcert.ts
```

Questions and feedback: [GitHub issues](https://github.com/edmondying-hash/caar-mcp/issues).

## Security

Supported versions and private vulnerability reports are in [SECURITY.md](SECURITY.md). Do not file security reports as public GitHub issues.
