# caar-mcp

Prototype library (v0.2) for one slice of CAAR on MCP: **CapCert**, **signed hop envelopes**, and **receipts**.

White paper: [docs/whitepaper/WHITEPAPER.md](docs/whitepaper/WHITEPAPER.md) and [docs/whitepaper/WHITEPAPER.pdf](docs/whitepaper/WHITEPAPER.pdf).

This is a v0.2 research prototype, not audited.

A caller proves it holds the private key named by an issuer-signed CapCert. The hop signature is checked against that key. The server runs a tool only when the live description, JSON schema, and code still match the digest the issuer signed. The server then returns a receipt signed by its own CapCert subject key. Attestation sits in the official MCP `_meta.caar` field. The package uses the `mcp` Python SDK as a dependency and does not fork the protocol.

## What this is not

This is not the full CAAR runtime. There is no shell sandbox, no SQL hash chain, no federation, and no AI self-healing. A passing test here does not mean a shell command or a database write is safe.

It is also not a production authority service. See the checklist below.

## Install and test

Python 3.11+. Direct dependencies are pinned in `pyproject.toml` (`cryptography`, `rfc8785`, `mcp`).

```bash
pip install -e ".[dev]"
pytest
PYTHONPATH=src python examples/roundtrip.py
```

`pytest` runs the attack tests: description, schema, and code tampering, replay, scope and downstream violations, expired CapCerts, and a hop signed by a key that is not the CapCert subject. `examples/roundtrip.py` connects an in-process MCP client and server, calls one demo tool, and prints the receipt. It does not open a port.

## Issuer key

Verifiers need the issuer **public** PEM only. The private key stays in an encrypted PKCS#8 file. The passphrase is `CAAR_ISSUER_PASSPHRASE`, not an argument.

```bash
CAAR_ISSUER_PASSPHRASE='...' python -m caar_mcp.keygen --out issuer.pem --public issuer.pub.pem
```

```python
from caar_mcp import TrustAnchor, load_issuer_public_key

anchor = TrustAnchor("caar-root", load_issuer_public_key("issuer.pub.pem"), epoch=1)
```

`generate_private_key()` still exists for tests and `examples/roundtrip.py`. It keeps the key in process memory and is not the startup path for a server.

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

On the wire the client sends `params._meta.caar.hop`. The server answers with `result._meta.caar.receipt` and the server CapCert. `Client.call_tool(..., meta=)` and `MCPServer(middleware=[...])` are the SDK's own hooks. `Server.middleware` is marked provisional in mcp 2.3; this package is pinned to that version because it reads the live tool from `MCPServer._tool_manager`.

Catch `mcp.shared.exceptions.MCPError` inside the client context. `data["caar_code"]` is the stable reason (`tool_poisoned`, `replay`, `stale`, `future`, `revoked`, `capcert_expired`, `capcert_not_yet_valid`, `capcert_key_mismatch`, and the others in `caar_mcp.errors`).

A hop's signed `issued_at` must be no older than 300 seconds and no more than 30 seconds ahead. CapCerts carry signed `not_before` and `not_after` (default life 24 hours). `expires_at` is the same instant, still accepted. `revoked.json` is either `{"revoked": ["cert-id"]}` or a JSON list of ids.

## Production checklist

* **Root key custody.** Load the issuer private key from the encrypted PEM. Do not call `generate_private_key()` on server start. The passphrase is an environment variable; the process still sees the decrypted key in memory after load. An HSM, TPM, or KMS for that root key is still out of scope. The server receipt key is a separate subject key and has the same limit.

* **Replay store.** `SqliteNonceStore` records nonces in a local SQLite file (WAL, primary key on the nonce) and rejects a replay after a process restart on that file. `NonceCache` / `MemoryNonceStore` is still RAM only. Neither store is shared across servers. A shared Redis (or anything like it) is out of scope. The file is only as durable as the disk it sits on, and two processes on one file rely on SQLite's lock, not on a cluster.

* **Freshness.** Hops older than 300 seconds are `stale`. Hops more than 30 seconds in the future are `future`. The nonce store only has to keep nonces inside that window. CapCert `not_after` is a separate, longer limit (default 24 hours) and uses `capcert_expired` / `capcert_not_yet_valid`. Revocation is a JSON set of cert ids, checked after the signature, code `revoked`.

* **Epoch.** A CapCert is accepted only when its `epoch` equals the epoch configured on the `TrustAnchor`. That integer is local configuration, not a distributed clock. Rolling it is how you invalidate old certs, and every verifier has to move together.

* **Tool binding.** One SHA-256 covers the JCS encoding of name, description, JSON schema, source text (`inspect.getsource`), bytecode (`co_code`), and a fingerprint of `co_consts`. Changing any of those changes the digest. This is not a measured boot. `tools/list` is not signed; a listing can still display a lie. The call is refused when the live tool does not match the server CapCert.

* **Scopes.** Membership is exact string equality. `ledger` does not imply `ledger.read`. A downstream hop may only narrow the parent grant.

* **Canonicalization.** Signatures use RFC 8785 (`rfc8785`), not `json.dumps(..., sort_keys=True)`. Those two encodings differ for keys above U+FFFF.

* **What a receipt means.** It means this process's server key signed "this hop, this tool digest, this argument digest, this result digest" after the checks above. It does not mean a human approved the call, that the host is uncompromised, or that another machine would agree.

Details and the deliberate cuts from the v3 draft are in `DESIGN.md`.
