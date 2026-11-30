"""Reproducible microbenchmark for CAAR-MCP signing, verification, and manifests.

Run from the repo root:

    PYTHONPATH=src python examples/benchmark.py

Measures median and p99 wall-clock latency (milliseconds) for:
1. Full attested call (sign hop + verify hop & live digest + sign/verify receipt)
   using MemoryNonceStore.
2. Same full attested call using SqliteNonceStore (WAL on local disk).
3. Gateway manifest verification (verify_published_tool_list, no callables).

All keys are ephemeral demo keys in process memory. No network or LLM calls.
"""

from __future__ import annotations

import argparse
import platform
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from caar_mcp import (
    ES256Signer,
    FunctionCaller,
    FunctionRegistry,
    FunctionVerifier,
    MemoryNonceStore,
    ROLE_CALLER,
    ROLE_SERVER,
    SqliteNonceStore,
    TrustAnchor,
    generate_private_key,
    issue_function_capcert,
    public_key_b64u,
    verify_published_tool_list,
)

SCHEMA = {
    "type": "object",
    "properties": {"account": {"type": "string"}},
    "required": ["account"],
    "additionalProperties": False,
}


def ledger_balance(account: str) -> str:
    """Posted balance for a demo account."""
    return "1280.00" if account == "acct-100" else "0.00"


def _percentile(sorted_samples: list[float], pct: float) -> float:
    if not sorted_samples:
        return 0.0
    idx = int(round((pct / 100.0) * (len(sorted_samples) - 1)))
    idx = max(0, min(idx, len(sorted_samples) - 1))
    return sorted_samples[idx]


def _measure(fn, *, warmup: int, iterations: int) -> tuple[float, float]:
    for _ in range(warmup):
        fn()
    samples_ms: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        samples_ms.append(elapsed_ms)
    samples_ms.sort()
    return statistics.median(samples_ms), _percentile(samples_ms, 99.0)


def main() -> None:
    parser = argparse.ArgumentParser(description="CAAR-MCP microbenchmark")
    parser.add_argument("--iterations", type=int, default=500, help="measured iterations per benchmark")
    parser.add_argument("--warmup", type=int, default=20, help="warmup iterations per benchmark")
    args = parser.parse_args()

    now = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
    clock = lambda: now  # noqa: E731

    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
    )(ledger_balance)

    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root-bench", issuer.public_key(), epoch=1)
    server_key = generate_private_key()
    caller_key = generate_private_key()
    not_before = now - timedelta(minutes=1)
    expires_at = now + timedelta(hours=24)

    server_cert = issue_function_capcert(
        registry,
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        role=ROLE_SERVER,
    )
    caller_cert = issue_function_capcert(
        registry,
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="ledger-client",
        subject_public_key=public_key_b64u(caller_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        role=ROLE_CALLER,
    )
    caller = FunctionCaller(
        private_key=caller_key,
        capcert=caller_cert,
        anchor=anchor,
        server_capcert=server_cert,
        now=clock,
    )

    mem_verifier = FunctionVerifier(
        registry=registry,
        anchor=anchor,
        server_private_key=server_key,
        server_capcert=server_cert,
        nonce_store=MemoryNonceStore(max_entries=max(10_000, args.iterations + args.warmup + 100), now=clock),
        now=clock,
    )

    def mem_roundtrip() -> None:
        req = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
        resp = mem_verifier.dispatch(req)
        caller.verify_response(resp, request=req)

    mem_med, mem_p99 = _measure(mem_roundtrip, warmup=args.warmup, iterations=args.iterations)

    es_issuer = ES256Signer()
    es_anchor = TrustAnchor("caar-root-bench", es_issuer.public_key(), epoch=1)
    es_server = ES256Signer()
    es_caller = ES256Signer()
    es_server_cert = issue_function_capcert(
        registry,
        issuer_private_key=es_issuer,
        issuer_id=es_anchor.issuer_id,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(es_server),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        role=ROLE_SERVER,
    )
    es_caller_cert = issue_function_capcert(
        registry,
        issuer_private_key=es_issuer,
        issuer_id=es_anchor.issuer_id,
        subject_id="ledger-client",
        subject_public_key=public_key_b64u(es_caller),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        role=ROLE_CALLER,
    )
    es_caller_api = FunctionCaller(
        private_key=es_caller,
        capcert=es_caller_cert,
        anchor=es_anchor,
        server_capcert=es_server_cert,
        now=clock,
    )
    es_verifier = FunctionVerifier(
        registry=registry,
        anchor=es_anchor,
        server_private_key=es_server,
        server_capcert=es_server_cert,
        nonce_store=MemoryNonceStore(max_entries=max(10_000, args.iterations + args.warmup + 100), now=clock),
        now=clock,
    )

    def es_roundtrip() -> None:
        req = es_caller_api.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
        resp = es_verifier.dispatch(req)
        es_caller_api.verify_response(resp, request=req)

    es_med, es_p99 = _measure(es_roundtrip, warmup=args.warmup, iterations=args.iterations)

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "bench_nonces.sqlite"
        with SqliteNonceStore(db_path, now=clock) as sql_store:
            sql_verifier = FunctionVerifier(
                registry=registry,
                anchor=anchor,
                server_private_key=server_key,
                server_capcert=server_cert,
                nonce_store=sql_store,
                now=clock,
            )

            def sql_roundtrip() -> None:
                req = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
                resp = sql_verifier.dispatch(req)
                caller.verify_response(resp, request=req)

            sql_med, sql_p99 = _measure(sql_roundtrip, warmup=args.warmup, iterations=args.iterations)

    manifest = mem_verifier.publish_manifest()
    defs = registry.export(format="openai")

    def manifest_verify() -> None:
        verify_published_tool_list(defs, [manifest], anchor=anchor, format="openai", now=now)

    man_med, man_p99 = _measure(manifest_verify, warmup=args.warmup, iterations=args.iterations)

    print(
        f"CAAR-MCP microbenchmark | Python {sys.version.split()[0]} | "
        f"{platform.system()} {platform.machine()} | "
        f"warmup={args.warmup} iterations={args.iterations}"
    )
    print(f"sign+verify+receipt (MemoryNonceStore, Ed25519): median={mem_med:.3f} ms  p99={mem_p99:.3f} ms")
    print(f"sign+verify+receipt (MemoryNonceStore, ES256):   median={es_med:.3f} ms  p99={es_p99:.3f} ms")
    print(f"sign+verify+receipt (SqliteNonceStore): median={sql_med:.3f} ms  p99={sql_p99:.3f} ms")
    print(f"gateway manifest verify (1 tool):       median={man_med:.3f} ms  p99={man_p99:.3f} ms")


if __name__ == "__main__":
    main()
