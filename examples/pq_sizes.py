"""Measure v1 hop header sizes and sign/verify timings per algorithm.

Hot path: a warm verifier needs only ``X-CAAR-Hop``. Cold path: the first call
also carries the presentation, as ``X-CAAR-Present`` when it fits one header
line, otherwise as a one-time preflight body (no header cost).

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
    CTX_MCP,
    PRESENT_HEADER,
    ROLE_CALLER,
    NonceCache,
    TrustAnchor,
    encode_present_header,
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
NGINX_LINE = 8 * 1024  # large_client_header_buffers 4 8k: one header line must fit in 8 KiB
NODE_TOTAL = 16 * 1024  # Node --max-http-header-size default (all headers together)
OTHER_HEADERS = 400  # request line, Host, Content-Type, Content-Length, ...
HOP_FIELD = len("X-CAAR-Hop: \r\n")
PRESENT_FIELD = len(f"{PRESENT_HEADER}: \r\n")


def make(alg: str):
    return {
        "EdDSA": Ed25519Signer,
        "ES256": ES256Signer,
        "ML-DSA-65": MLDSA65Signer,
        "ML-DSA-65-Ed25519": MLDSA65Ed25519Signer,
        "SLH-DSA-SHA2-128s": lambda: SLHDSASigner(alg="SLH-DSA-SHA2-128s"),
        "SLH-DSA-SHA2-128f": lambda: SLHDSASigner(alg="SLH-DSA-SHA2-128f"),
    }[alg]()


def cert_for(issuer, subject, *, level: int):
    return issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id=f"agent-{level}",
        subject_public_key=public_key_b64u(subject),
        subject_alg=subject.alg,
        epoch=1,
        not_before=NOW - timedelta(minutes=1),
        not_after=NOW + timedelta(hours=24),
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
        tool_digests={"ledger_balance": DIGEST},
    )


def chain(issuer_alg: str, subject_alg: str, depth: int):
    """``depth`` hops in a chain; the leaf is what the measured server receives."""
    issuer = make(issuer_alg)
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    hop = None
    for level in range(depth):
        subject = make(subject_alg)
        cert = cert_for(issuer, subject, level=level)
        last = level == depth - 1
        hop = sign_hop(
            private_key=subject,
            capcert=cert,
            anchor=anchor,
            tool_name="ledger_balance",
            scopes=["ledger.read"],
            arguments={"account": "acct-100"},
            tool_digest=DIGEST,
            audience="ledger" if last else f"agent-{level + 1}",
            ctx=CTX_MCP,
            now=NOW,
            ttl=timedelta(seconds=300 - level),
            downstream=None if last else {"tools": ["ledger_balance"], "scopes": ["ledger.read"]},
            parent=hop,
        )
    return anchor, cert, hop


def timing(alg: str, n: int) -> dict:
    signer = make(alg)
    payload = b"x" * 600  # about one canonical v1 claims object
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


def row(issuer_alg: str, subject_alg: str, depth: int) -> dict:
    anchor, cert, hop = chain(issuer_alg, subject_alg, depth)
    verify_hop(
        hop.token,
        anchor=anchor,
        now=NOW,
        nonce_cache=NonceCache(),
        expected_audience="ledger",
        expected_ctx=CTX_MCP,
        arguments={"account": "acct-100"},
        presentation=hop.presentation(),
    )
    hop_line = HOP_FIELD + len(hop.token)
    present_value = encode_present_header(hop.presentation())
    present_line = PRESENT_FIELD + len(present_value)
    present_fits = present_line <= NGINX_LINE and hop_line + present_line + OTHER_HEADERS <= NODE_TOTAL
    cold_total = hop_line + (present_line if present_fits else 0) + OTHER_HEADERS
    return {
        "issuer_alg": issuer_alg,
        "subject_alg": subject_alg,
        "chain_depth": depth,
        "capcert_json_bytes": len(canonicalize(cert)),
        "claims_json_bytes": len(canonicalize(hop.claims)),
        "x_caar_hop_bytes": len(hop.token),
        "hot_line_bytes": hop_line,
        "hot_fits_nginx_8k": hop_line <= NGINX_LINE,
        "hot_total_bytes": hop_line + OTHER_HEADERS,
        "hot_fits_node_16k": hop_line + OTHER_HEADERS <= NODE_TOTAL,
        "presentation_json_bytes": len(canonicalize(hop.presentation())),
        "x_caar_present_bytes": len(present_value),
        "cold_carrier": "header" if present_fits else "preflight",
        "cold_total_header_bytes": cold_total,
        "cold_fits_node_16k": cold_total <= NODE_TOTAL,
    }


def main() -> None:
    subjects = ["EdDSA", "ML-DSA-65", "ML-DSA-65-Ed25519"]
    if slhdsa_available():
        subjects.append("SLH-DSA-SHA2-128s")
    combos = [("EdDSA", s) for s in subjects] + [("ML-DSA-65-Ed25519", s) for s in subjects]
    rows = [row(i, s, d) for i, s in combos for d in (1, 2, 4)]
    algs = ["EdDSA", "ES256", "ML-DSA-65", "ML-DSA-65-Ed25519"] + (
        ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f"] if slhdsa_available() else []
    )
    timings = {alg: timing(alg, 5 if alg == "SLH-DSA-SHA2-128s" else 50) for alg in algs}
    out = {
        "limits": {"nginx_line": NGINX_LINE, "node_total": NODE_TOTAL, "other_headers_assumed": OTHER_HEADERS},
        "rows": rows,
        "timings": timings,
    }
    if "--json" in sys.argv:
        with open(sys.argv[sys.argv.index("--json") + 1], "w") as handle:
            json.dump(out, handle, indent=1)
    print(f"{'issuer':<19}{'subject':<19}{'d':>2}{'hop hdr':>9}{'8k':>4}{'present':>9}{'cold':>10}{'cold tot':>10}{'16k':>5}")
    for r in rows:
        print(
            f"{r['issuer_alg']:<19}{r['subject_alg']:<19}{r['chain_depth']:>2}{r['hot_line_bytes']:>9}"
            f"{'ok' if r['hot_fits_nginx_8k'] else 'NO':>4}{r['x_caar_present_bytes']:>9}{r['cold_carrier']:>10}"
            f"{r['cold_total_header_bytes']:>10}{'ok' if r['cold_fits_node_16k'] else 'NO':>5}"
        )
    print()
    for alg, t in timings.items():
        print(f"{alg:<20} sign {t['sign_ms_median']:>9.3f} ms   verify {t['verify_ms_median']:>7.3f} ms")


if __name__ == "__main__":
    main()
