"""Emit CAAR-MCP artefacts signed by the Python package for independent verifiers."""
import json, os, sys
from datetime import datetime, timedelta, timezone
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "src"))
os.chdir(HERE)
from cryptography.hazmat.primitives.asymmetric import mldsa
from caar_mcp import issue_capcert, public_key_b64u, ROLE_CALLER, generate_private_key
from caar_mcp.canonical import canonicalize
from caar_mcp.keys import b64u_encode
from caar_mcp.pq import MLDSA65Ed25519PrivateKey, SLHDSAPrivateKey
from caar_mcp.signer import SLHDSASigner

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
out = []
seed = bytes(range(32))
issuers = {
    "ML-DSA-65": mldsa.MLDSA65PrivateKey.from_seed_bytes(seed),
    "ML-DSA-65-Ed25519": MLDSA65Ed25519PrivateKey.from_private_bytes(seed + bytes(range(32, 64))),
    "SLH-DSA-SHA2-128s": SLHDSAPrivateKey.generate("SLH-DSA-SHA2-128s"),
    "SLH-DSA-SHA2-128f": SLHDSAPrivateKey.generate("SLH-DSA-SHA2-128f"),
}
for alg, key in issuers.items():
    cert = issue_capcert(
        issuer_private_key=key, issuer_id="caar-root", subject_id="agent",
        subject_public_key=public_key_b64u(generate_private_key()), epoch=1,
        not_before=NOW, not_after=NOW + timedelta(hours=24),
        allowed_tools=["ledger_balance"], allowed_scopes=["ledger.read"], role=ROLE_CALLER,
        tool_digests={"ledger_balance": "ab" * 32},
    )
    body = {k: v for k, v in cert.items() if k != "signature"}
    entry = {"alg": alg, "pub": public_key_b64u(key), "msg": b64u_encode(canonicalize(body)), "sig": cert["signature"]}
    if alg.startswith("ML-DSA"):
        entry["seed_hex"] = (seed if alg == "ML-DSA-65" else seed + bytes(range(32, 64))).hex()
    out.append(entry)
json.dump(out, open("python_vectors.json", "w"), indent=1)
print("wrote", len(out))
