# Implementing caar-mcp in Python

caar-mcp 0.7.0 — Apache-2.0 research prototype. This guide shows how to build an
attested MCP tool server and an attested caller in Python, plus plain LLM function
calling over an HTTP boundary. The TypeScript implementation is wire-compatible with
everything here (see the TypeScript guide for the matching code).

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
receipt does not mean a human approved the call. This is not the full CAAR runtime:
no shell sandbox, no SQL hash chain, no federation.

## Requirements

- Python 3.11+
- Direct dependencies (pinned in `pyproject.toml`): `cryptography`, `rfc8785`
  (RFC 8785 / JCS canonicalization), `mcp` (pinned to 2.3.0 — the package reads the
  live tool from `MCPServer._tool_manager`)

## Install

The package is not on PyPI yet. Install from GitHub:

```bash
pip install "caar-mcp @ git+https://github.com/edmondying-hash/caar-mcp.git@main"
```

Or for development:

```bash
git clone https://github.com/edmondying-hash/caar-mcp.git
cd caar-mcp
pip install -e ".[dev]"
pytest                                              # attack and hardening tests
PYTHONPATH=src python examples/roundtrip.py         # in-process MCP client + server
```

Optional extras: `pip install 'caar-mcp[postgres]'` (PostgresNonceStore),
`pip install 'caar-mcp[slh-dsa]'` (experimental SLH-DSA signers).

## 1. Issuer key and trust anchor

```bash
CAAR_ISSUER_PASSPHRASE='...' python -m caar_mcp.keygen --out issuer.pem --public issuer.pub.pem
```

- The private key is written as an AES-256-CBC encrypted PKCS#8 PEM, atomically with
  `0o600` permissions. The passphrase comes from the `CAAR_ISSUER_PASSPHRASE`
  environment variable, never from an argument.
- `--alg ES256` writes a P-256 key instead; the default is EdDSA (Ed25519).
- Verifiers need the issuer **public** PEM only.

```python
from caar_mcp import TrustAnchor, load_issuer_public_key

anchor = TrustAnchor("caar-root", load_issuer_public_key("issuer.pub.pem"), epoch=1)
```

- `generate_private_key()` exists for tests and quickstarts. It keeps the key in
  process memory and is **not** the startup path for a server.
- A CapCert is accepted only when its `epoch` equals the epoch configured on the
  trust anchor. That integer is local configuration; rolling it is how you invalidate
  old certs, and every verifier has to move together.

## 2. Attested MCP server and client

The runnable copy is `examples/roundtrip.py`. The shape:

```python
from mcp import Client
from mcp.server import MCPServer

from caar_mcp import (
    AttestedTools,
    CaarClientMiddleware,
    TrustAnchor,
    caar_server_middleware,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
)

server = MCPServer("ledger-demo", version="0.2.0")
attested = AttestedTools(server)

@attested.tool("ledger.read", description="Posted balance for a demo account.")
def ledger_balance(account: str) -> str:
    ...

digest = attested.digest("ledger_balance")
server_cert = issue_capcert(
    issuer_private_key=issuer,
    issuer_id=anchor.issuer_id,
    subject_id="ledger-server",
    subject_public_key=public_key_b64u(server_key),
    epoch=anchor.epoch,
    not_before=not_before,
    expires_at=expires_at,
    allowed_tools=["ledger_balance"],
    allowed_scopes=["ledger.read"],
    tool_digests={"ledger_balance": digest},
    role="server",
)
client_cert = issue_capcert(
    issuer_private_key=issuer,
    issuer_id=anchor.issuer_id,
    subject_id="ledger-client",
    subject_public_key=public_key_b64u(client_key),
    epoch=anchor.epoch,
    not_before=not_before,
    expires_at=expires_at,
    allowed_tools=["ledger_balance"],
    allowed_scopes=["ledger.read"],
    role="caller",
)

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

Notes:

- The server CapCert pins `attested.digest(name)` per tool through `tool_digests=`.
  The digest covers the JCS encoding of name, description, JSON schema, source text
  (`inspect.getsource`), bytecode (`co_code`), and a canonical fingerprint
  (`consts_sha256`) covering recursive `CodeType` metadata, defaults, and closure
  cells. Changing any of those changes the digest.
- On the wire the client sends `params._meta.caar = {v: "caar.mcp/v1", hop, present?}`.
  `present` carries the CapCerts (and parent tokens) by value; the server caches them
  after a successful verify (`artifact_cache=`), so a client may send `present=False`
  once the server has seen them, and a cold server answers `artifact_unknown` with
  `data["missing"]` instead of running anything.
- The server answers with `result._meta.caar.receipt` and the server CapCert.
- Catch `mcp.shared.exceptions.MCPError` inside the client context.
  `data["caar_code"]` is the stable reason (table below).
- Every CapCert requires an explicit `role="server"` or `role="caller"`; every hop
  binds `aud` to the target server's `subject_id`, so a captured hop cannot be
  replayed against another server.

## 3. Plain LLM function calling

No MCP involved. The runnable copy is `examples/function_calling.py`; the wire format
and the OpenAI / Anthropic JSON shapes are in `docs/FUNCTIONS.md`.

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

- `verifier.handle_request(request)` is the same check as a dict in, dict out, for a
  process boundary.
- `function_http_server` and `function_asgi_app` in `caar_mcp.functions` put that
  function behind stdlib HTTP and ASGI. They do not terminate TLS.
- A host that has the code checks the tool list with `verify_tool_list` before the
  list is shown to a model.

## 4. Gateway manifest verification

A gateway that does **not** have the code checks the same list against a manifest the
tool service signed (`caar.tool-manifest/v0`):

```python
from caar_mcp import verify_published_tool_list

manifest = verifier.publish_manifest()
verify_published_tool_list(openai_or_anthropic_defs, [manifest], anchor=anchor)
```

The same HTTP and ASGI apps serve `GET /manifest`. The manifest carries the code
commitment so the gateway can recompute the binding digest without the callable.
Identical replica manifests for the same `service_id` are accepted; conflicts are
rejected. The call path still recomputes the live digest at call time, so a code swap
after publication is refused before the function runs.

## 5. REST hop transport

REST callers that are not MCP put the token in `X-CAAR-Hop`. `adg` is SHA-256 of the
raw request body and `ctx` binds `http:<METHOD> <target>`. The first request to a cold
server adds `X-CAAR-Present` (base64url of the presentation) when it fits the
7680-byte header budget, or posts the presentation to a preflight endpoint that calls
`accept_presentation`. After that, the token alone is enough.

API: `sign_request_hop(method=, target=)`, `request_headers`, `decode_hop_header`,
`verify_request_hop(present_header=, cache=)`. See `examples/rest_hop.py` for a
two-request sketch. A warm hop header line is 552 bytes with an Ed25519 subject and
about 4.9 KB with ML-DSA-65 at depth 1.

## 6. Error codes

`data["caar_code"]` (Python) / `err.code` (TypeScript) is stable across languages:

| Code | Meaning |
| --- | --- |
| `tool_poisoned` | live tool does not match the digest the issuer signed |
| `audience_mismatch` | hop `aud` is not this server's `subject_id` |
| `role_violation` | CapCert role does not match the call direction |
| `replay` | nonce already recorded |
| `stale` | hop older than the freshness window (300 s default) |
| `future` | hop more than 30 s ahead |
| `revoked` | cert id is in the revocation list |
| `capcert_expired` / `capcert_not_yet_valid` | CapCert validity window |
| `capcert_key_mismatch` | hop signed by a key that is not the CapCert subject |
| `anchor_not_accepted` / `anchor_key_conflict` / `anchor_cache_stale` | trust-anchor backend problems |
| `issuer_party_mismatch` | `issuer_party_id` does not name the issuing party |
| `alg_mismatch` / `unsupported_alg` / `unknown_key_id` | algorithm and key selection |
| `args_digest_mismatch` | arguments do not match the signed digest |
| `artifact_unknown` | cold server missing presented CapCerts |

The full list is in `caar_mcp.errors` / `typescript/src/errors.ts`.

## 7. Algorithms

- `Ed25519Signer` and `ES256Signer` implement `Signer`: `algorithm`, `key_id`,
  `public_key()`, `sign(payload) -> bytes`. Absent `alg` means EdDSA, so previously
  signed objects still verify. The verifier rejects an algorithm mismatch
  (`alg_mismatch`) or any other value, including `none` (`unsupported_alg`).
- ES256 public keys are the 65-byte uncompressed P-256 point; signatures are 64-byte
  JOSE `r || s` with low-S (high-S is rejected).
- Post-quantum signing is optional and off by default: `ML-DSA-65`, the composite
  `ML-DSA-65-Ed25519` (both need only `cryptography`), and experimental
  `SLH-DSA-SHA2-128s` / `SLH-DSA-SHA2-128f` (`pip install 'caar-mcp[slh-dsa]'`).
- Signatures use RFC 8785 (JCS) canonicalization, not `json.dumps(..., sort_keys=True)`
  — those two encodings differ for keys above U+FFFF.

## 8. Production checklist

- **Root key custody.** Load the issuer private key from the encrypted PEM; do not
  call `generate_private_key()` on server start. Use a remote signer implementing
  `Signer` through the async signing API for hardware/KMS custody.
- **Roles and audience.** Explicit `role` on every CapCert; `aud` bound to the target
  server's `subject_id`.
- **Replay store.** `MemoryNonceStore` (RAM), `SqliteNonceStore` (one file, survives
  restarts, single host), `PostgresNonceStore` (shared across hosts;
  `INSERT ... ON CONFLICT DO NOTHING` lets exactly one concurrent writer win).
- **Freshness.** Hops older than 300 s are `stale`; more than 30 s ahead are `future`.
  CapCert `not_before` / `not_after` default to a 24-hour life.
- **Epoch.** CapCert `epoch` must equal the anchor's epoch; roll them together.
- **Scopes.** Membership is exact string equality; a downstream hop may only narrow
  the parent grant.
- **Receipts.** A receipt attests this process's server key signed the digests after
  the checks above. It does not mean a human approved the call or that the host is
  uncompromised.

## More reading

- `DESIGN.md` — design decisions and deliberate cuts from the v3 draft
- `docs/FUNCTIONS.md` — function-calling wire format
- `docs/whitepaper/WHITEPAPER.md` / `.pdf` — the white paper
- `docs/pq/POST-QUANTUM.md` — post-quantum sizes, header limits, rollout plan
- `SECURITY.md` — supported versions and private vulnerability reporting
- `issuer/README.md` — the hosted CapCert issuer (Railway-oriented)