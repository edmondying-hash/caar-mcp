"""Receipts signed by the server CapCert subject key.

The signature covers the hop id, nonce, tool digest, argument digest, and a
digest of the tool result. It does not cover ``_meta``, so attaching the
receipt cannot change the bytes it signs.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from caar_mcp.canonical import canonicalize, json_digest
from caar_mcp.errors import Malformed, ReceiptInvalid
from caar_mcp.hop import VerifiedHop
from caar_mcp.keys import load_public_key, public_key_b64u, same_digest, same_public_key, sign_bytes, verify_bytes
from caar_mcp.timeutil import ensure_utc, format_time, parse_time, utc_now

RECEIPT_VERSION = "caar.receipt/v0"
RESULT_VERSION = "caar.result/v0"


def result_material(
    *,
    content: list[Any],
    is_error: bool,
    result_type: str,
    structured_content: Any,
) -> dict[str, Any]:
    if not isinstance(content, list):
        raise Malformed("tool result content must be a list")
    if not isinstance(result_type, str) or not result_type:
        raise Malformed("tool result type must be a non-empty string")
    return {
        "v": RESULT_VERSION,
        "content": content,
        "is_error": bool(is_error),
        "result_type": result_type,
        "structured_content": structured_content,
    }


def result_digest_from_wire(result: dict[str, Any]) -> str:
    if not isinstance(result, dict):
        raise Malformed("tool result must be an object")
    content = result.get("content")
    return json_digest(
        result_material(
            content=[] if content is None else content,
            is_error=bool(result.get("isError", False)),
            result_type=result.get("resultType") or "complete",
            structured_content=result.get("structuredContent"),
        )
    )


def result_digest_from_client(result: Any) -> str:
    """Digest a ``CallToolResult`` the same way the server digested the wire form."""
    content = [
        block.model_dump(mode="json", by_alias=True, exclude_none=True) for block in result.content
    ]
    return json_digest(
        result_material(
            content=content,
            is_error=bool(result.is_error),
            result_type=result.result_type or "complete",
            structured_content=result.structured_content,
        )
    )


def sign_receipt(
    *,
    private_key: Ed25519PrivateKey,
    server_subject_public_key: str,
    server_cert_id: str,
    hop: VerifiedHop,
    result: dict[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]:
    if not same_public_key(server_subject_public_key, public_key_b64u(private_key)):
        raise ReceiptInvalid("receipt signing key is not the server CapCert subject")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    status = "error" if result.get("isError") else "ok"
    body: dict[str, Any] = {
        "v": RECEIPT_VERSION,
        "receipt_id": str(uuid.uuid4()),
        "hop_id": hop.hop_id,
        "nonce": hop.nonce,
        "tool_name": hop.tool_name,
        "tool_digest": hop.tool_digest,
        "args_digest": hop.args_digest,
        "result_digest": result_digest_from_wire(result),
        "status": status,
        "issued_at": format_time(now),
        "server_cert_id": server_cert_id,
    }
    signed = dict(body)
    signed["signature"] = sign_bytes(private_key, canonicalize(body))
    return signed


def verify_receipt(
    receipt: dict[str, Any],
    *,
    server_subject_public_key: str,
    server_cert_id: str,
    hop: dict[str, Any],
    result_digest: str,
    now: datetime | None = None,
    max_age: timedelta = timedelta(minutes=5),
    max_future_skew: timedelta = timedelta(seconds=60),
) -> dict[str, Any]:
    """Verify a receipt under the pinned server subject key, not a key from the receipt."""
    if not isinstance(receipt, dict):
        raise Malformed("receipt must be an object")
    signature = receipt.get("signature")
    if not isinstance(signature, str):
        raise Malformed("receipt signature is missing")
    body = {key: value for key, value in receipt.items() if key != "signature"}
    if body.get("v") != RECEIPT_VERSION:
        raise Malformed("unsupported receipt version")
    for field in ("receipt_id", "hop_id", "nonce", "tool_name", "server_cert_id", "status"):
        if not isinstance(body.get(field), str) or not body[field]:
            raise Malformed(f"receipt {field} must be a non-empty string")
    if body["status"] not in ("ok", "error"):
        raise Malformed("receipt status must be ok or error")
    verify_bytes(
        load_public_key(server_subject_public_key),
        signature,
        canonicalize(body),
        kind="receipt",
    )
    if body["server_cert_id"] != server_cert_id:
        raise ReceiptInvalid("receipt server_cert_id does not match the pinned CapCert")
    if body["hop_id"] != hop.get("hop_id") or body["nonce"] != hop.get("nonce"):
        raise ReceiptInvalid("receipt is not bound to this hop")
    if body["tool_name"] != hop.get("tool_name"):
        raise ReceiptInvalid("receipt tool_name does not match the hop")
    if not same_digest(body["tool_digest"], hop.get("tool_digest", "")):
        raise ReceiptInvalid("receipt tool_digest does not match the hop")
    if not same_digest(body["args_digest"], hop.get("args_digest", "")):
        raise ReceiptInvalid("receipt args_digest does not match the hop")
    if not same_digest(body["result_digest"], result_digest):
        raise ReceiptInvalid("receipt result_digest does not match the tool result")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    issued_at = parse_time(body["issued_at"], what="issued_at")
    if issued_at > now + max_future_skew or issued_at < now - max_age:
        raise ReceiptInvalid("receipt issued_at is outside the accepted window")
    return body
