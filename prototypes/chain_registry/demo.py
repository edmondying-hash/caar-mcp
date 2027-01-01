"""One signed tool call through a registry nobody controls. Run from the repo root:

    PYTHONPATH=src python prototypes/chain_registry/demo.py

The ledger is simulated in this process. Keys are made here and thrown away.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import registry as reg
import witness as wit
from caar_mcp import (
    AcceptAnyOf,
    FunctionCaller,
    FunctionRegistry,
    FunctionVerifier,
    TenTrustBackend,
    TrustAnchor,
    TrustAnchorRegistry,
    generate_private_key,
    issue_function_capcert,
    public_key_b64u,
)
from caar_mcp.errors import CaarError
from caar_mcp.keys import load_public_key, sign_bytes, verify_bytes
from caar_mcp.signer import MLDSA65Ed25519Signer as PQ, MLDSA65Signer

DELAY = timedelta(days=2)


def main() -> None:
    now = datetime.now(timezone.utc)
    start = now - DELAY - timedelta(minutes=1)
    ledger, docs = reg.Ledger(), {}

    functions = FunctionRegistry()
    functions.attested_function(
        "ledger.read", name="ledger_balance", description="Posted balance for a demo account.",
        parameters={"type": "object", "properties": {"account": {"type": "string"}}, "required": ["account"], "additionalProperties": False},
    )(lambda account: "1280.00" if account == "acct-100" else "0.00")

    def party(*issuer_keys: object) -> reg.Party:
        return reg.Party(
            ledger, docs, root=PQ(), guardians=[PQ() for _ in range(5)], threshold=3, delay=DELAY,
            writer=generate_private_key(), now=start, issuer_keys=issuer_keys,
        )

    # 1. Each company runs its own ceremony once.
    issuing, caller_key, server_key = PQ(), PQ(), PQ()
    issuer, receiver = party(issuing), party()
    print(f"1. issuer   {issuer.id[:22]}...  (its id is a hash; nobody assigned it)")
    print(f"   receiver {receiver.id[:22]}...")

    # 2. The receiver decides whom that issuer may vouch for.
    for name, key, role in (("agent", caller_key, "caller"), ("tool-server", server_key, "server")):
        receiver.by_root("grant.add", {
            "issuer_party": issuer.id, "subject_id": name, "subject_public_key": public_key_b64u(key.public_key()),
            "role": role, "scopes": ["ledger.read"], "tools": ["ledger_balance"],
        }, start)
    ledger.tick(now - timedelta(seconds=5))
    print("2. receiver trusts the issuer for two identities; active after a 2-day public wait")

    # 3. The verifier syncs from three nodes. The central issuer stays as a fallback.
    backend = reg.SyncedRegistryBackend(
        "proto", party=receiver.id, own_key=public_key_b64u(receiver.root.public_key()), nodes=3, quorum=2, max_age=timedelta(minutes=10),
    )
    sync = lambda: backend.sync([list(ledger.entries)] * 3, docs)  # noqa: E731
    sync()
    ten_key = generate_private_key()
    ten = TenTrustBackend(TrustAnchor("current-issuer", ten_key.public_key(), epoch=1))
    trust = TrustAnchorRegistry([ten, backend], policy=AcceptAnyOf(frozenset({"ten", "chain:proto"})))

    def connect(issuer_key: object, issuer_id: str, anchor: str | None) -> tuple[FunctionCaller, FunctionVerifier]:
        hint = reg.key_id(public_key_b64u(issuing.public_key())) if anchor else None
        certs = {
            role: issue_function_capcert(
                functions, issuer_private_key=issuer_key, issuer_id=issuer_id, issuer_key_id=hint, anchor=anchor, epoch=1,
                subject_id=name, subject_public_key=public_key_b64u(key.public_key()), role=role,
                not_before=now - timedelta(seconds=1), lifetime=timedelta(hours=1),
            )
            for name, key, role in (("agent", caller_key, "caller"), ("tool-server", server_key, "server"))
        }
        return (
            FunctionCaller(private_key=caller_key, capcert=certs["caller"], anchor=trust, server_capcert=certs["server"]),
            FunctionVerifier(registry=functions, anchor=trust, server_private_key=server_key, server_capcert=certs["server"]),
        )

    def call(caller: FunctionCaller, verifier: FunctionVerifier) -> str:
        request = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
        response = verifier.dispatch(request)
        caller.verify_response(response, request=request)
        return str(response["result"])

    chain = connect(issuing, issuer.id, "chain:proto")
    print(f"3. tool call, every signature post-quantum: result {call(*chain)}, receipt verified")

    # 4. The issuing key is stolen. Three of five guardians revoke it.
    issuer.by_guardians("key.revoke", {"public_key": public_key_b64u(issuing.public_key())}, now - timedelta(seconds=2))
    ledger.tick(now - timedelta(seconds=1))
    sync()
    try:
        call(*chain)
    except CaarError as exc:
        print(f"4. three guardians revoke the stolen key: next call refused ({exc.code})")
    else:
        raise SystemExit("a revoked key was accepted")

    # 5. Certificates from the current issuer still work.
    print(f"5. fallback, certificates from the current issuer: result {call(*connect(ten_key, 'current-issuer', None))}")

    # 6. Four witnesses sign the log's height and head. Any three are enough.
    log = [reg.entry_to_wire(entry) for entry in ledger.entries]
    log_id = wit.entry_hash(log[0])
    keys = {f"witness{n}": MLDSA65Signer() for n in range(1, 5)}
    stores = {name: wit.MemoryStore() for name in keys}

    def raw(text: str) -> bytes:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

    def witness(name: str, entries: list) -> dict:
        sign = lambda message: raw(sign_bytes(keys[name], message))  # noqa: E731
        return wit.run_once(name=name, log_id=log_id, entries=entries, store=stores[name], sign=sign, now=now)

    def check(name: str):
        public = load_public_key(public_key_b64u(keys[name].public_key()), alg=keys[name].alg)

        def verify(message: bytes, signature: bytes) -> bool:
            verify_bytes(public, base64.urlsafe_b64encode(signature).rstrip(b"=").decode(), message, kind="root")
            return True

        return verify

    pages = [witness(name, log) for name in keys]
    height, _ = wit.agreed(log, pages[:3], log_id=log_id, witnesses={name: check(name) for name in keys}, quorum=3, now=now)
    print(f"6. one witness is down, three of four still vouch for all {height} log entries")
    try:
        witness("witness1", log[:-2])  # the revocation is cut out of the log
    except wit.LogRewritten as exc:
        print(f"   the revocation is removed from the log: witness refuses ({exc})")
    else:
        raise SystemExit("a witness signed a rewritten log")

    sizes = {doc["kind"]: reg.document_size(doc) for doc in docs.values()}
    print("record sizes (bytes): " + ", ".join(f"{kind} {size}" for kind, size in sizes.items()) + "; on the ledger: 32 each")


if __name__ == "__main__":
    main()
