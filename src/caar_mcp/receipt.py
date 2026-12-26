"""Receipts signed by the server CapCert subject key.

The signature covers the unpadded base64url SHA-256 of the exact hop token that authorized
the call (``hop``), the tool name, tool digest, argument digest, and a digest of
the tool result. Binding the whole token also binds its ``aud``, ``ctx``,
``jti``, CapCert digest and parent digest. It does not cover ``_meta``, so attaching the
receipt cannot change the bytes it signs. Absent ``alg`` means EdDSA.
``server_key_id`` is the receipt signer's key id. It is a hint, not a verification key.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from caar_mcp.canonical import canonicalize, digest_b64u_ok, json_digest_b64u
from caar_mcp.errors import Malformed, ReceiptInvalid
from caar_mcp.events import EventCallback, emit
from caar_mcp.hop import SignedHop, VerifiedHop, decode_token
from caar_mcp.present import token_digest
from caar_mcp.keys import (
    bind_algorithm,
    load_public_key,
    public_key_b64u,
    same_digest,
    same_public_key,
    sign_bytes,
    sign_bytes_async,
    verify_bytes,
)
from caar_mcp.signer import as_signer, signature_claims
from caar_mcp.timeutil import ensure_utc, format_time, parse_time, utc_now

RECEIPT_VERSION = "caar.receipt/v1"
RESULT_VERSION = "caar.result/v0"
_RECEIPT_REQUIRED = frozenset(
    {
        "v",
        "receipt_id",
        "hop",
        "tool_name",
        "tool_digest",
        "args_digest",
        "result_digest",
        "status",
        "issued_at",
        "server_cert_id",
    }
)
_RECEIPT_OPTIONAL = frozenset({"alg", "server_key_id"})
_RECEIPT_ALLOWED = _RECEIPT_REQUIRED | _RECEIPT_OPTIONAL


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
    return json_digest_b64u(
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
    return json_digest_b64u(
        result_material(
            content=content,
            is_error=bool(result.is_error),
            result_type=result.result_type or "complete",
            structured_content=result.structured_content,
        )
    )


def sign_receipt(
    *,
    private_key: object,
    server_subject_public_key: str,
    server_cert_id: str,
    hop: VerifiedHop,
    result: dict[str, Any],
    now: datetime | None = None,
    include_alg: bool | None = None,
    server_key_id: str | None = None,
) -> dict[str, Any]:
    body = _receipt_body(
        private_key=private_key,
        server_subject_public_key=server_subject_public_key,
        server_cert_id=server_cert_id,
        hop=hop,
        result=result,
        now=now,
        include_alg=include_alg,
        server_key_id=server_key_id,
    )
    signed = dict(body)
    signed["signature"] = sign_bytes(as_signer(private_key), canonicalize(body))
    return signed


async def sign_receipt_async(
    *,
    private_key: object,
    server_subject_public_key: str,
    server_cert_id: str,
    hop: VerifiedHop,
    result: dict[str, Any],
    now: datetime | None = None,
    include_alg: bool | None = None,
    server_key_id: str | None = None,
) -> dict[str, Any]:
    """Async ``sign_receipt``. The signer may implement ``sign_async``."""
    body = _receipt_body(
        private_key=private_key,
        server_subject_public_key=server_subject_public_key,
        server_cert_id=server_cert_id,
        hop=hop,
        result=result,
        now=now,
        include_alg=include_alg,
        server_key_id=server_key_id,
    )
    signed = dict(body)
    signed["signature"] = await sign_bytes_async(as_signer(private_key), canonicalize(body))
    return signed


def _receipt_body(
    *,
    private_key: object,
    server_subject_public_key: str,
    server_cert_id: str,
    hop: VerifiedHop,
    result: dict[str, Any],
    now: datetime | None,
    include_alg: bool | None,
    server_key_id: str | None,
) -> dict[str, Any]:
    signer = as_signer(private_key)
    if not same_public_key(server_subject_public_key, public_key_b64u(signer)):
        raise ReceiptInvalid("receipt signing key is not the server CapCert subject")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    status = "error" if result.get("isError") else "ok"
    body: dict[str, Any] = {
        "v": RECEIPT_VERSION,
        "receipt_id": str(uuid.uuid4()),
        "hop": hop.digest,
        "tool_name": hop.tool_name,
        "tool_digest": hop.tool_digest,
        "args_digest": hop.args_digest,
        "result_digest": result_digest_from_wire(result),
        "status": status,
        "issued_at": format_time(now),
        "server_cert_id": server_cert_id,
    }
    body.update(
        signature_claims(
            signer,
            include_alg=include_alg,
            key_id=server_key_id,
            key_id_field="server_key_id",
        )
    )
    return body


def verify_receipt(
    receipt: dict[str, Any],
    *,
    server_subject_public_key: str,
    server_cert_id: str,
    hop: SignedHop | VerifiedHop | str,
    result_digest: str,
    server_subject_alg: str | None = None,
    now: datetime | None = None,
    max_age: timedelta = timedelta(minutes=5),
    max_future_skew: timedelta = timedelta(seconds=60),
    on_event: EventCallback | None = None,
) -> dict[str, Any]:
    receipt_id = receipt.get("receipt_id") if isinstance(receipt, dict) else None
    try:
        result = _verify_receipt(
            receipt, server_subject_public_key=server_subject_public_key,
            server_cert_id=server_cert_id, hop=hop, result_digest=result_digest,
            server_subject_alg=server_subject_alg, now=now, max_age=max_age,
            max_future_skew=max_future_skew,
        )
    except Exception as exc:
        emit(
            on_event, "receipt_rejected",
            code=getattr(exc, "code", "error"), message=str(exc), receipt_id=receipt_id,
        )
        raise
    emit(
        on_event, "receipt_verified",
        receipt_id=result.get("receipt_id"), tool_name=result.get("tool_name"),
        status=result.get("status"), server_cert_id=result.get("server_cert_id"),
    )
    return result


def _verify_receipt(
    receipt: dict[str, Any],
    *,
    server_subject_public_key: str,
    server_cert_id: str,
    hop: SignedHop | VerifiedHop | str,
    result_digest: str,
    server_subject_alg: str | None = None,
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
    unknown = set(body) - _RECEIPT_ALLOWED
    if unknown:
        raise Malformed(f"receipt has unknown fields: {', '.join(sorted(unknown))}")
    missing = _RECEIPT_REQUIRED - set(body)
    if missing:
        raise Malformed(f"receipt is missing required fields: {', '.join(sorted(missing))}")
    if body.get("v") != RECEIPT_VERSION:
        raise Malformed("unsupported receipt version")
    if "alg" in body and not isinstance(body["alg"], str):
        raise Malformed("alg must be a string")
    if "server_key_id" in body:
        key_id = body["server_key_id"]
        if not isinstance(key_id, str) or not key_id:
            raise Malformed("server_key_id must be a non-empty string")
    # Pass ``server_subject_alg`` (the server CapCert's subject_alg) for an
    # SLH-DSA server key; other algorithms are typed by length.
    server_key = load_public_key(server_subject_public_key, alg=server_subject_alg)
    bind_algorithm(body, server_key)
    for field in ("receipt_id", "tool_name", "server_cert_id", "status"):
        if not isinstance(body.get(field), str) or not body[field]:
            raise Malformed(f"receipt {field} must be a non-empty string")
    for field in ("hop", "tool_digest", "args_digest", "result_digest"):
        if not digest_b64u_ok(body.get(field)):
            raise Malformed(f"receipt {field} must be unpadded base64url SHA-256")
    if body["status"] not in ("ok", "error"):
        raise Malformed("receipt status must be ok or error")
    verify_bytes(
        server_key,
        signature,
        canonicalize(body),
        kind="receipt",
    )
    if body["server_cert_id"] != server_cert_id:
        raise ReceiptInvalid("receipt server_cert_id does not match the pinned CapCert")
    token = hop if isinstance(hop, str) else getattr(hop, "token", None)
    if not isinstance(token, str):
        raise Malformed("hop must be a token, SignedHop or VerifiedHop")
    claims = decode_token(token)[0]
    if not same_digest(body["hop"], token_digest(token)):
        raise ReceiptInvalid("receipt is not bound to this hop")
    if body["tool_name"] != claims["tool"]:
        raise ReceiptInvalid("receipt tool_name does not match the hop")
    if not same_digest(body["tool_digest"], claims["tdg"]):
        raise ReceiptInvalid("receipt tool_digest does not match the hop")
    if not same_digest(body["args_digest"], claims["adg"]):
        raise ReceiptInvalid("receipt args_digest does not match the hop")
    if not same_digest(body["result_digest"], result_digest):
        raise ReceiptInvalid("receipt result_digest does not match the tool result")
    now = utc_now() if now is None else ensure_utc(now, what="now")
    issued_at = parse_time(body["issued_at"], what="issued_at")
    if issued_at > now + max_future_skew or issued_at < now - max_age:
        raise ReceiptInvalid("receipt issued_at is outside the accepted window")
    return body
