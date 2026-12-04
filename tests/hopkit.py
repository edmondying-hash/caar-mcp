"""Helpers for v1 hop tests: sign, verify, and forge tokens."""

from __future__ import annotations

import json
from typing import Any

from caar_mcp import (
    CTX_MCP,
    NonceCache,
    ROLE_CALLER,
    SignedHop,
    TrustAnchor,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
    sign_hop,
    tool_binding_digest,
    verify_hop,
)
from caar_mcp.canonical import canonicalize
from caar_mcp.hop import SIGNING_PREFIX
from caar_mcp.keys import b64u_decode, b64u_encode, sign_bytes

# A SHA-256 that is not the ledger pin, in the hop's unpadded base64url encoding.
ALT_TDG = b64u_encode(bytes.fromhex("cd" * 32))
from tests.conftest import NOW, ledger_balance, window

AUD = "ledger-server"
ARGS = {"account": "acct-100"}


def ledger_digest() -> str:
    return tool_binding_digest(
        name="ledger_balance",
        description="Posted balance for a demo account.",
        input_schema={"type": "object"},
        fn=ledger_balance,
    )


def materials(epoch: int = 1, *, subject=None, subject_alg: str | None = None, subject_id: str = "caller"):
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=epoch)
    subject = subject if subject is not None else generate_private_key()
    cert = caller_cert(issuer, subject, epoch=epoch, subject_alg=subject_alg, subject_id=subject_id)
    return issuer, anchor, subject, cert, cert["tool_digests"]["ledger_balance"]


def caller_cert(issuer, subject, *, epoch: int = 1, subject_alg: str | None = None, subject_id: str = "caller", **kw):
    not_before, expires_at = window(NOW)
    fields: dict[str, Any] = dict(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id=subject_id,
        subject_public_key=public_key_b64u(subject),
        epoch=epoch,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance", "admin_wipe"],
        allowed_scopes=["ledger.read", "ledger.write"],
        tool_digests={"ledger_balance": ledger_digest()},
        role=ROLE_CALLER,
    )
    if subject_alg is not None:
        fields["subject_alg"] = subject_alg
    fields.update(kw)
    return issue_capcert(**fields)


def mint(subject, cert, anchor, **kwargs) -> SignedHop:
    fields: dict[str, Any] = dict(
        private_key=subject,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments=ARGS,
        tool_digest=cert["tool_digests"].get("ledger_balance") or ledger_digest(),
        audience=AUD,
        ctx=CTX_MCP,
        now=NOW,
    )
    fields.update(kwargs)
    return sign_hop(**fields)


def check(hop: SignedHop | str, anchor, **kwargs):
    """verify_hop with test defaults. A SignedHop brings its own presentation."""
    token = hop.token if isinstance(hop, SignedHop) else hop
    fields: dict[str, Any] = dict(
        anchor=anchor,
        now=NOW,
        nonce_cache=NonceCache(),
        expected_audience=AUD,
        expected_ctx=CTX_MCP,
    )
    if "body" not in kwargs:
        fields["arguments"] = ARGS
    if isinstance(hop, SignedHop) and "presentation" not in kwargs:
        fields["presentation"] = hop.presentation()
    fields.update(kwargs)
    return verify_hop(token, **fields)


def claims_of(token: str) -> dict[str, Any]:
    return json.loads(b64u_decode(token.split(".")[0], what="claims"))


def tamper(token: str, **changes: Any) -> str:
    """Change claims without re-signing. ``None`` deletes a claim."""
    claims = claims_of(token)
    for key, value in changes.items():
        if value is None:
            claims.pop(key, None)
        else:
            claims[key] = value
    return f"{b64u_encode(canonicalize(claims))}.{token.split('.')[1]}"


def forge(token: str, key, *, prefix: bytes = SIGNING_PREFIX, **changes: Any) -> str:
    """Change claims and re-sign with ``key`` (the subject key for a 'valid' re-sign)."""
    claims = claims_of(tamper(token, **changes))
    raw = canonicalize(claims)
    return f"{b64u_encode(raw)}.{sign_bytes(key, prefix + raw)}"
