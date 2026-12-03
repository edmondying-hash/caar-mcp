"""Measure CapCert / hop / X-CAAR-Hop sizes and sign/verify timings per algorithm.

Run: python examples/pq_sizes.py [--json out.json]
SLH-DSA rows need the optional extra: pip install 'caar-mcp[slh-dsa]'.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone

from caar_mcp import (
    ROLE_CALLER,
    NonceCache,
    TrustAnchor,
    encode_hop_header,
    issue_capcert,
    public_key_b64u,
    sign_hop,
    verify_hop,
)
from caar_mcp.canonical import canonicalize
from caar_mcp.keys import sign_bytes, verify_bytes
from caar_mcp.pq import slhdsa_available
from caar_mcp.signer import (
    ES256Signer,
    Ed25519Signer,
    MLDSA65Ed25519Signer,
    MLDSA65Signer,
    SLHDSASigner,
)

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
DIGEST = "ab" * 32
NGINX_DEFAULT = 8 * 1024  # large_client_header_buffers 4 8k: one header line must fit in 8 KiB
NODE_DEFAULT = 16 * 1024  # --max-http-header-size default (all headers together)


def make(alg: str):
    return {
        "EdDSA": Ed25519Signer,
        "ES256": ES256Signer,
        "ML-DSA-65": MLDSA65Signer,
        "ML-DSA-65-Ed25519": MLDSA65Ed25519Signer,
        "SLH-DSA-SHA2-128s": lambda: SLHDSASigner(alg="SLH-DSA-SHA2-128s"),
        "SLH-DSA-SHA2-128f": lambda: SLHDSASigner(alg="SLH-DSA-SHA2-128f"),
    }[alg]()


def cert_for(issuer, subject, *, tools=("ledger_balance",)):
    return issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="agent",
        subject_public_key=public_key_b64u(subject),
        subject_alg=subject.alg,
        epoch=1,
        not_before=NOW - timedelta(minutes=1),
        not_after=NOW + timedelta(hours=24),
        allowed_tools=list(tools),
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
        tool_digests={t: DIGEST for t in tools},
    )


def chain(issuer_alg: str, subject_alg: str, depth: int):
    issuer = make(issuer_alg)
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    parent = None
    for level in range(depth):
        subject = make(subject_alg)
        cert = cert_for(issuer, subject)
        downstream = (
            {"allowed_tools": ["ledger_balance"], "allowed_scopes": ["ledger.read"]} if level < depth - 1 else None
        )
        parent = sign_hop(
            private_key=subject,
            capcert=cert,
            anchor=anchor,
            tool_name="ledger_balance",
            scopes=["ledger.read"],
            arguments={"account": "acct-100"},
            tool_digest=DIGEST,
            audience="ledger",
            now=NOW,
            ttl=timedelta(seconds=300 - level),
            downstream=downstream,
            parent_hop=parent,
        )
    return anchor, cert, parent


def timing(alg: str, n: int) -> dict:
    signer = make(alg)
    payload = b"x" * 600  # about one canonical hop body
    sign_ms, verify_ms = [], []
    public = signer.public_key()
    for _ in range(n):
        t = time.perf_counter()
        sig = sign_bytes(signer, payload)
        sign_ms.append((time.perf_counter() - t) * 1e3)
        t = time.perf_counter()
        verify_bytes(public, sig, payload, kind="hop")
        verify_ms.append((time.perf_counter() - t) * 1e3)
    return {"sign_ms_median": round(statistics.median(sign_ms), 3), "verify_ms_median": round(statistics.median(verify_ms), 3)}


def main() -> None:
    algs = ["EdDSA", "ES256", "ML-DSA-65", "ML-DSA-65-Ed25519"]
    if slhdsa_available():
        algs += ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"]
    rows = []
    combos = [(a, "EdDSA") for a in algs] + [(a, a) for a in algs if a != "EdDSA"]
    combos += [("ML-DSA-65-Ed25519", "EdDSA"), ("SLH-DSA-SHA2-128s", "ML-DSA-65")] if slhdsa_available() else []
    seen = set()
    for issuer_alg, subject_alg in combos:
        if (issuer_alg, subject_alg) in seen:
            continue
        seen.add((issuer_alg, subject_alg))
        for depth in (1, 2, 4):
            anchor, cert, hop = chain(issuer_alg, subject_alg, depth)
            if depth == 1:
                verify_hop(hop, anchor=anchor, now=NOW, nonce_cache=NonceCache())
            header = encode_hop_header(hop)
            rows.append(
                {
                    "issuer_alg": issuer_alg,
                    "subject_alg": subject_alg,
                    "chain_depth": depth,
                    "capcert_json_bytes": len(canonicalize(cert)),
                    "hop_json_bytes": len(canonicalize(hop)),
                    "x_caar_hop_header_bytes": len(header),
                    "fits_nginx_8k": len(header) + len("X-CAAR-Hop: ") <= NGINX_DEFAULT,
                    "fits_node_16k": len(header) + 400 <= NODE_DEFAULT,
                }
            )
    timings = {alg: timing(alg, 5 if alg == "SLH-DSA-SHA2-128s" else 50) for alg in algs}
    out = {"rows": rows, "timings": timings}
    if "--json" in sys.argv:
        with open(sys.argv[sys.argv.index("--json") + 1], "w") as handle:
            json.dump(out, handle, indent=1)
    print(f"{'issuer':<20}{'subject':<20}{'depth':>5}{'cert':>8}{'hop':>8}{'header':>9}  nginx8k node16k")
    for r in rows:
        print(
            f"{r['issuer_alg']:<20}{r['subject_alg']:<20}{r['chain_depth']:>5}{r['capcert_json_bytes']:>8}"
            f"{r['hop_json_bytes']:>8}{r['x_caar_hop_header_bytes']:>9}  {str(r['fits_nginx_8k']):<7}{r['fits_node_16k']}"
        )
    print()
    for alg, t in timings.items():
        print(f"{alg:<20} sign {t['sign_ms_median']:>9.3f} ms   verify {t['verify_ms_median']:>7.3f} ms")


if __name__ == "__main__":
    main()
