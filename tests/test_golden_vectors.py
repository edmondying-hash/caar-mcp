"""Shared golden vectors: the same file is loaded by the TypeScript suite."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from caar_mcp import (
    CTX_MCP,
    ROLE_CALLER,
    ROLE_SERVER,
    MemoryNonceStore,
    TrustAnchor,
    issue_capcert,
    sign_hop,
    verify_capcert,
    verify_hop,
    verify_receipt,
)
from caar_mcp.canonical import canonicalize, json_digest, sha256_hex
from caar_mcp.functions.manifest import binding_digest_from_commitment
from caar_mcp.keys import load_public_key
from caar_mcp.receipt import result_digest_from_wire

VECTORS = json.loads((Path(__file__).parent / "vectors" / "caar_golden_v0.json").read_text(encoding="utf-8"))


def _seed(value: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(value + "=="))


def _unsigned(document: dict) -> dict:
    return {key: value for key, value in document.items() if key != "signature"}


def _now() -> datetime:
    return datetime.fromisoformat(VECTORS["now"].replace("Z", "+00:00"))


def test_canonical_json_vectors_match() -> None:
    for item in VECTORS["canonical"]:
        encoded = canonicalize(item["input"]).decode("utf-8")
        assert encoded == item["jcs"]
        assert sha256_hex(encoded.encode("utf-8")) == item["sha256"]


def test_binding_commitment_vectors_match() -> None:
    binding = VECTORS["binding"]
    assert (
        binding_digest_from_commitment(**binding["inputs"], runtime=binding["runtime"])
        == binding["digest_with_runtime"]
    )
    assert binding_digest_from_commitment(**binding["inputs"]) == binding["digest_legacy"]


def test_capcert_vectors_verify_and_issuance_is_reproducible() -> None:
    now = _now()
    issuer_key = _seed(VECTORS["test_keys_only"]["issuer_seed"])
    anchor = TrustAnchor(
        VECTORS["issuer_id"],
        load_public_key(VECTORS["issuer_public_key"]),
        VECTORS["epoch"],
    )
    for name, role in (("capcert", ROLE_CALLER), ("server_capcert", ROLE_SERVER)):
        vector = VECTORS[name]
        document = vector["document"]
        verified = verify_capcert(
            document,
            anchor,
            now,
            expected_role=role,
            tool_name="ledger_balance" if role == ROLE_SERVER else None,
        )
        assert canonicalize(_unsigned(document)).decode("utf-8") == vector["canonical_body"]
        assert json_digest(_unsigned(document)) == vector["digest"]
        assert verified["cert_id"] == document["cert_id"]

    caller = VECTORS["capcert"]["document"]
    reissued = issue_capcert(
        issuer_private_key=issuer_key,
        issuer_id=anchor.issuer_id,
        subject_id=caller["subject_id"],
        subject_public_key=caller["subject_public_key"],
        epoch=caller["epoch"],
        not_before=datetime.fromisoformat(caller["not_before"]),
        expires_at=datetime.fromisoformat(caller["expires_at"]),
        allowed_tools=caller["allowed_tools"],
        allowed_scopes=caller["allowed_scopes"],
        role=caller["role"],
        cert_id=caller["cert_id"],
    )
    assert reissued == caller


def test_hop_vector_verifies_and_reproduces_the_same_token() -> None:
    now = _now()
    anchor = TrustAnchor(
        VECTORS["issuer_id"],
        load_public_key(VECTORS["issuer_public_key"]),
        VECTORS["epoch"],
    )
    hop = VECTORS["hop"]
    assert canonicalize(hop["claims"]).decode("utf-8") == hop["claims_canonical"]
    verified = verify_hop(
        hop["token"],
        anchor=anchor,
        now=now,
        nonce_cache=MemoryNonceStore(now=lambda: now),
        arguments=hop["arguments"],
        presentation=hop["presentation"],
        expected_ctx=CTX_MCP,
        expected_audience="ledger-server",
    )
    assert verified.digest == hop["token_digest"]
    assert verified.claims == hop["claims"]

    resigned = sign_hop(
        private_key=_seed(VECTORS["test_keys_only"]["caller_seed"]),
        capcert=VECTORS["capcert"]["document"],
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments=hop["arguments"],
        tool_digest=VECTORS["binding"]["digest_with_runtime"],
        now=now,
        ttl=timedelta(seconds=60),
        audience="ledger-server",
        ctx=CTX_MCP,
        nonce=hop["claims"]["jti"],
    )
    assert resigned.token == hop["token"]


def test_receipt_vector_verifies_and_matches_canonical_body() -> None:
    now = _now()
    receipt_vector = VECTORS["receipt"]
    document = receipt_vector["document"]
    assert canonicalize(_unsigned(document)).decode("utf-8") == receipt_vector["canonical_body"]
    assert result_digest_from_wire(VECTORS["result"]) == VECTORS["result_digest"]
    body = verify_receipt(
        document,
        server_subject_public_key=VECTORS["server_capcert"]["document"]["subject_public_key"],
        server_cert_id="golden-server-cert",
        hop=VECTORS["hop"]["token"],
        result_digest=VECTORS["result_digest"],
        now=now,
    )
    assert body["tool_name"] == "ledger_balance"
    assert body["status"] == "ok"
