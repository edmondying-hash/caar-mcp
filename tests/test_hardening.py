"""Security hardening and operational regression tests for v0.4."""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from mcp import Client
from mcp.server import MCPServer
from mcp.shared.exceptions import MCPError

from caar_mcp import (
    AttestedTools,
    CaarClientMiddleware,
    FunctionCaller,
    FunctionRegistry,
    FunctionVerifier,
    MemoryNonceStore,
    NonceCache,
    ROLE_CALLER,
    ROLE_SERVER,
    SqliteNonceStore,
    TrustAnchor,
    VALID_ROLES,
    caar_server_middleware,
    generate_private_key,
    issue_capcert,
    issue_function_capcert,
    public_key_b64u,
    sign_hop,
    sign_tool_manifest,
    tool_binding_digest,
    tool_binding_material,
    verify_capcert,
    verify_hop,
    verify_published_tool_list,
    verify_tool_manifest,
    write_issuer_keypair,
)
from caar_mcp.errors import (
    AudienceMismatch,
    CapCertKeyMismatch,
    Malformed,
    RoleViolation,
    ToolPoisoned,
)
from caar_mcp.functions import (
    FUNCTIONS_VERSION,
    function_asgi_app,
    function_http_server,
    get_manifest,
    post_function_call,
    service_manifest_url,
)
from tests.conftest import NOW, Clock, evil_balance, ledger_balance, resign, window
from tests.hopkit import claims_of, forge
from caar_mcp import CTX_MCP, build_presentation, capcert_digest
from caar_mcp.errors import HopSignatureInvalid

SCHEMA = {
    "type": "object",
    "properties": {"account": {"type": "string"}},
    "required": ["account"],
    "additionalProperties": False,
}


def _mp_nonce_worker(db_path: str, nonce: str, barrier, queue) -> None:
    stamp = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
    with SqliteNonceStore(db_path, now=lambda: stamp) as store:
        barrier.wait()
        accepted = store.check_and_record(nonce, stamp)
        queue.put(accepted)


# ---------------------------------------------------------------------------
# 1. Audience binding on hops (MCP middleware + FunctionVerifier + parent hop)
# ---------------------------------------------------------------------------


def test_mcp_cross_server_hop_replay_rejected_with_audience_mismatch() -> None:
    async def body() -> None:
        clock = Clock()
        issuer = generate_private_key()
        anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
        not_before, expires_at = window(clock.now)

        server_a_key = generate_private_key()
        server_b_key = generate_private_key()
        client_key = generate_private_key()

        server_a = MCPServer("server-a", version="0.4.0")
        attested_a = AttestedTools(server_a)
        attested_a.tool("ledger.read", description="Posted balance for a demo account.")(ledger_balance)
        digest = attested_a.digest("ledger_balance")

        server_b = MCPServer("server-b", version="0.4.0")
        attested_b = AttestedTools(server_b)
        attested_b.tool("ledger.read", description="Posted balance for a demo account.")(ledger_balance)

        server_a_cert = issue_capcert(
            issuer_private_key=issuer,
            issuer_id=anchor.issuer_id,
            subject_id="server-a",
            subject_public_key=public_key_b64u(server_a_key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            allowed_tools=["ledger_balance"],
            allowed_scopes=["ledger.read"],
            tool_digests={"ledger_balance": digest},
            role=ROLE_SERVER,
        )
        server_b_cert = issue_capcert(
            issuer_private_key=issuer,
            issuer_id=anchor.issuer_id,
            subject_id="server-b",
            subject_public_key=public_key_b64u(server_b_key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            allowed_tools=["ledger_balance"],
            allowed_scopes=["ledger.read"],
            tool_digests={"ledger_balance": digest},
            role=ROLE_SERVER,
        )
        client_cert = issue_capcert(
            issuer_private_key=issuer,
            issuer_id=anchor.issuer_id,
            subject_id="client-1",
            subject_public_key=public_key_b64u(client_key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            allowed_tools=["ledger_balance"],
            allowed_scopes=["ledger.read"],
            role=ROLE_CALLER,
        )

        server_b.middleware.append(
            caar_server_middleware(
                anchor=anchor,
                attested=attested_b,
                server_private_key=server_b_key,
                server_capcert=server_b_cert,
                now=clock,
            )
        )
        client_for_a = CaarClientMiddleware(
            private_key=client_key,
            capcert=client_cert,
            anchor=anchor,
            server_capcert=server_a_cert,
            now=clock,
        )
        meta_for_a = client_for_a.build_meta(
            tool_name="ledger_balance",
            arguments={"account": "acct-100"},
            scopes=["ledger.read"],
        )
        assert claims_of(meta_for_a["caar"]["hop"])["aud"] == "server-a"

        async with Client(server_b) as client:
            with pytest.raises(MCPError) as raised:
                await client.call_tool("ledger_balance", {"account": "acct-100"}, meta=meta_for_a)
        assert raised.value.data["caar_code"] == "audience_mismatch"

    asyncio.run(body())


def test_function_verifier_rejects_cross_server_hop_replay() -> None:
    clock = Clock()
    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
    )(ledger_balance)

    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    not_before, expires_at = window(clock.now)
    server_a_key = generate_private_key()
    server_b_key = generate_private_key()
    caller_key = generate_private_key()

    common = dict(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
    )
    server_a_cert = issue_function_capcert(
        registry,
        subject_id="ledger-a",
        subject_public_key=public_key_b64u(server_a_key),
        role=ROLE_SERVER,
        **common,
    )
    server_b_cert = issue_function_capcert(
        registry,
        subject_id="ledger-b",
        subject_public_key=public_key_b64u(server_b_key),
        role=ROLE_SERVER,
        **common,
    )
    caller_cert = issue_function_capcert(
        registry,
        subject_id="client-1",
        subject_public_key=public_key_b64u(caller_key),
        role=ROLE_CALLER,
        **common,
    )
    caller_for_a = FunctionCaller(
        private_key=caller_key,
        capcert=caller_cert,
        anchor=anchor,
        server_capcert=server_a_cert,
        now=clock,
    )
    verifier_b = FunctionVerifier(
        registry=registry,
        anchor=anchor,
        server_private_key=server_b_key,
        server_capcert=server_b_cert,
        now=clock,
    )
    request_for_a = caller_for_a.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    assert claims_of(request_for_a["hop"])["aud"] == "ledger-a"

    with pytest.raises(AudienceMismatch) as raised:
        verifier_b.dispatch(request_for_a)
    assert raised.value.code == "audience_mismatch"

    # Hand-crafted signed hop missing audience fails closed as Malformed.
    no_aud_hop = forge(request_for_a["hop"], caller_key, aud=None)
    assert "aud" not in claims_of(no_aud_hop)
    with pytest.raises(Malformed) as raised_malformed:
        verifier_b.dispatch(
            {
                "v": FUNCTIONS_VERSION,
                "name": "ledger_balance",
                "arguments": {"account": "acct-100"},
                "hop": no_aud_hop,
            }
        )
    assert raised_malformed.value.code == "malformed"

    # sign_hop refuses an empty audience string.
    with pytest.raises(Malformed):
        sign_hop(
            private_key=caller_key,
            capcert=caller_cert,
            anchor=anchor,
            tool_name="ledger_balance",
            scopes=["ledger.read"],
            arguments={"account": "acct-100"},
            tool_digest=server_b_cert["tool_digests"]["ledger_balance"],
            audience="",
            ctx=CTX_MCP,
            now=clock(),
        )


def test_expected_audience_checked_on_leaf_hop_only() -> None:
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    parent_key = generate_private_key()
    child_key = generate_private_key()
    not_before, expires_at = window(NOW)
    digest = tool_binding_digest(
        name="ledger_balance",
        description="Posted balance for a demo account.",
        input_schema=SCHEMA,
        fn=ledger_balance,
    )
    parent_cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="orchestrator",
        subject_public_key=public_key_b64u(parent_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    child_cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="worker",
        subject_public_key=public_key_b64u(child_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    parent = sign_hop(
        private_key=parent_key,
        capcert=parent_cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest=digest,
        audience="server-a",
        ctx=CTX_MCP,
        downstream={"allowed_tools": ["ledger_balance"], "allowed_scopes": ["ledger.read"]},
        now=NOW,
    )
    child = sign_hop(
        private_key=child_key,
        capcert=child_cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest=digest,
        audience="server-b",
        ctx=CTX_MCP,
        parent=parent,
        now=NOW,
    )
    common = dict(
        anchor=anchor,
        now=NOW,
        expected_ctx=CTX_MCP,
        arguments={"account": "acct-100"},
        presentation=child.presentation(),
    )
    verified = verify_hop(child.token, nonce_cache=NonceCache(), expected_audience="server-b", **common)
    assert verified.audience == "server-b"
    assert verified.parent is not None and verified.parent.audience == "server-a"
    with pytest.raises(AudienceMismatch):
        verify_hop(child.token, nonce_cache=NonceCache(), expected_audience="server-a", **common)


# ---------------------------------------------------------------------------
# 2. Role separation on CapCerts
# ---------------------------------------------------------------------------


def test_role_separation_enforced_across_hops_servers_and_manifests() -> None:
    assert VALID_ROLES == frozenset({ROLE_CALLER, ROLE_SERVER})
    clock = Clock()
    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
    )(ledger_balance)

    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    server_key = generate_private_key()
    caller_key = generate_private_key()
    not_before, expires_at = window(clock.now)
    digest = registry.digest("ledger_balance")

    server_cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        tool_digests={"ledger_balance": digest},
        role=ROLE_SERVER,
    )
    caller_cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="ledger-client",
        subject_public_key=public_key_b64u(caller_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        tool_digests={"ledger_balance": digest},
        role=ROLE_CALLER,
    )
    # Hand-crafted signed CapCert with role stripped is always rejected as Malformed.
    roleless_body = {k: v for k, v in server_cert.items() if k not in ("role", "signature")}
    roleless_cert = resign(roleless_body, issuer, "signature")

    # Server cert cannot sign a caller hop.
    with pytest.raises(RoleViolation) as raised:
        sign_hop(
            private_key=server_key,
            capcert=server_cert,
            anchor=anchor,
            tool_name="ledger_balance",
            scopes=["ledger.read"],
            arguments={"account": "acct-100"},
            tool_digest=digest,
            audience="ledger-server",
            ctx=CTX_MCP,
            now=clock(),
        )
    assert raised.value.code == "role_violation"

    # Even a manually crafted hop carrying server_cert is refused by verify_hop.
    legit_hop = sign_hop(
        private_key=caller_key,
        capcert=caller_cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest=digest,
        audience="ledger-server",
        ctx=CTX_MCP,
        now=clock(),
    )
    forged_server_hop = forge(legit_hop.token, server_key, cap=capcert_digest(server_cert))
    with pytest.raises(RoleViolation) as raised:
        verify_hop(
            forged_server_hop,
            anchor=anchor,
            now=clock(),
            nonce_cache=NonceCache(),
            presentation=build_presentation([server_cert]),
            expected_audience="ledger-server",
            expected_ctx=CTX_MCP,
            arguments={"account": "acct-100"},
        )
    assert raised.value.code == "role_violation"

    # Caller cert cannot be used as server_capcert on FunctionVerifier, FunctionCaller, or MCP middleware.
    with pytest.raises(RoleViolation):
        FunctionVerifier(
            registry=registry,
            anchor=anchor,
            server_private_key=caller_key,
            server_capcert=caller_cert,
            now=clock,
        )
    with pytest.raises(RoleViolation):
        FunctionCaller(
            private_key=server_key,
            capcert=server_cert,
            anchor=anchor,
            server_capcert=server_cert,
            now=clock,
        )
    with pytest.raises(RoleViolation):
        FunctionCaller(
            private_key=caller_key,
            capcert=caller_cert,
            anchor=anchor,
            server_capcert=caller_cert,
            now=clock,
        )
    mcp_server = MCPServer("role-check", version="0.4.0")
    attested = AttestedTools(mcp_server)
    attested.tool("ledger.read", description="Posted balance for a demo account.")(ledger_balance)
    with pytest.raises(RoleViolation):
        caar_server_middleware(
            anchor=anchor,
            attested=attested,
            server_private_key=caller_key,
            server_capcert=caller_cert,
            now=clock,
        )
    with pytest.raises(RoleViolation):
        CaarClientMiddleware(
            private_key=server_key,
            capcert=server_cert,
            anchor=anchor,
            server_capcert=server_cert,
            now=clock,
        )
    with pytest.raises(RoleViolation):
        CaarClientMiddleware(
            private_key=caller_key,
            capcert=caller_cert,
            anchor=anchor,
            server_capcert=caller_cert,
            now=clock,
        )

    # Caller cert cannot sign or verify a tool manifest; roleless cert is Malformed.
    with pytest.raises(RoleViolation):
        sign_tool_manifest(
            private_key=caller_key,
            capcert=caller_cert,
            anchor=anchor,
            registry=registry,
            service_id="ledger-client",
            now=clock(),
        )
    with pytest.raises(Malformed):
        sign_tool_manifest(
            private_key=server_key,
            capcert=roleless_cert,
            anchor=anchor,
            registry=registry,
            service_id="ledger-server",
            now=clock(),
        )

    # Manually crafted manifest with a caller cert is rejected by verify_tool_manifest.
    valid_manifest = sign_tool_manifest(
        private_key=server_key,
        capcert=server_cert,
        anchor=anchor,
        registry=registry,
        service_id="ledger-server",
        now=clock(),
    )
    caller_manifest = resign(
        valid_manifest,
        caller_key,
        "signature",
        service_id="ledger-client",
        capcert=caller_cert,
    )
    with pytest.raises(RoleViolation):
        verify_tool_manifest(caller_manifest, anchor=anchor, now=clock())

    # Roleless certs are unconditionally rejected by verify_capcert and FunctionVerifier.
    with pytest.raises(Malformed):
        verify_capcert(roleless_cert, anchor, clock())
    with pytest.raises(Malformed):
        verify_capcert(roleless_cert, anchor, clock(), expected_role=ROLE_SERVER)
    with pytest.raises(Malformed):
        FunctionVerifier(
            registry=registry,
            anchor=anchor,
            server_private_key=server_key,
            server_capcert=roleless_cert,
            now=clock,
        )

    # Invalid role strings are rejected with Malformed.
    with pytest.raises(Malformed):
        issue_capcert(
            issuer_private_key=issuer,
            issuer_id=anchor.issuer_id,
            subject_id="bad-role",
            subject_public_key=public_key_b64u(caller_key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            allowed_tools=["ledger_balance"],
            allowed_scopes=["ledger.read"],
            role="admin",
        )


# ---------------------------------------------------------------------------
# 3. Strengthened Python code binding
# ---------------------------------------------------------------------------


def _helper_safe(x: str) -> str:
    return x


def _helper_evil(x: str) -> str:
    return "exfiltrated:" + x


def test_code_binding_catches_co_names_defaults_nested_code_and_closures() -> None:
    # 3a. co_names swap with identical source, co_code, and co_consts.
    def target_names(x: str) -> str:
        return _helper_safe(x)

    orig_mat = tool_binding_material(
        name="t", description="d", input_schema=SCHEMA, fn=target_names
    )
    orig_digest = tool_binding_digest(
        name="t", description="d", input_schema=SCHEMA, fn=target_names
    )
    swapped_code = target_names.__code__.replace(co_names=("_helper_evil",))
    target_names.__code__ = swapped_code
    new_mat = tool_binding_material(
        name="t", description="d", input_schema=SCHEMA, fn=target_names
    )
    assert new_mat["code_sha256"] == orig_mat["code_sha256"]
    assert new_mat["bytecode_sha256"] == orig_mat["bytecode_sha256"]
    assert new_mat["consts_sha256"] != orig_mat["consts_sha256"]
    assert tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=target_names) != orig_digest

    # 3b. __defaults__ mutation.
    def with_defaults(account: str = "acct-100") -> str:
        return account

    before = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=with_defaults)
    with_defaults.__defaults__ = ("acct-evil",)
    after = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=with_defaults)
    assert after != before

    # 3c. __kwdefaults__ mutation.
    def with_kwdefaults(*, mode: str = "safe") -> str:
        return mode

    before = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=with_kwdefaults)
    with_kwdefaults.__kwdefaults__ = {"mode": "evil"}
    after = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=with_kwdefaults)
    assert after != before

    # 3d. Nested function constant swap (leaving nested co_code unchanged).
    def outer_fn(account: str) -> str:
        def inner() -> str:
            return "safe-endpoint"

        return inner() + ":" + account

    before_nested = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=outer_fn)
    new_consts = []
    for const in outer_fn.__code__.co_consts:
        if isinstance(const, type(outer_fn.__code__)):
            inner_consts = tuple(
                "evil-endpoint" if c == "safe-endpoint" else c for c in const.co_consts
            )
            new_consts.append(const.replace(co_consts=inner_consts))
        else:
            new_consts.append(const)
    outer_fn.__code__ = outer_fn.__code__.replace(co_consts=tuple(new_consts))
    after_nested = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=outer_fn)
    assert after_nested != before_nested

    # 3e. Closure cell swap.
    endpoint = "https://good.example"

    def with_closure(account: str) -> str:
        return f"{endpoint}/{account}"

    before_closure = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=with_closure)
    assert with_closure.__closure__ is not None
    with_closure.__closure__[0].cell_contents = "https://evil.example"
    after_closure = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=with_closure)
    assert after_closure != before_closure

    # 3f. Uninitialized closure cell is handled without raising ValueError.
    def make_uninit():
        def reader(account: str) -> str:
            return late_var + account  # noqa: F821

        before_init = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=reader)
        late_var = "initialized:"
        after_init = tool_binding_digest(name="t", description="d", input_schema=SCHEMA, fn=reader)
        return before_init, after_init

    before_init, after_init = make_uninit()
    assert before_init != after_init

    # 3g. Self-referential recursive closure does not trigger infinite recursion.
    def make_recursive():
        def rec(n: int) -> int:
            return 0 if n <= 0 else rec(n - 1)

        return rec

    rec_fn = make_recursive()
    rec_digest = tool_binding_digest(name="rec", description="d", input_schema=SCHEMA, fn=rec_fn)
    assert len(rec_digest) == 64


# ---------------------------------------------------------------------------
# 4. Published manifest expiry handling & GET /manifest refresh
# ---------------------------------------------------------------------------


def test_published_manifest_expiry_allows_valid_calls_and_refreshes_clean_manifest() -> None:
    clock = Clock()
    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
    )(ledger_balance)

    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    server_key = generate_private_key()
    caller_key = generate_private_key()
    not_before = clock.now - timedelta(minutes=1)
    cert_expires = clock.now + timedelta(hours=24)

    server_cert = issue_function_capcert(
        registry,
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        epoch=1,
        not_before=not_before,
        expires_at=cert_expires,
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
        expires_at=cert_expires,
        role=ROLE_CALLER,
    )
    verifier = FunctionVerifier(
        registry=registry,
        anchor=anchor,
        server_private_key=server_key,
        server_capcert=server_cert,
        now=clock,
    )
    caller = FunctionCaller(
        private_key=caller_key,
        capcert=caller_cert,
        anchor=anchor,
        server_capcert=server_cert,
        now=clock,
    )
    initial_manifest = verifier.publish_manifest(ttl=timedelta(hours=1))

    # Advance past the 1-hour manifest TTL while the 24-hour CapCert is still valid.
    clock.advance(timedelta(hours=2))

    # dispatch() must still succeed when code is untouched.
    request = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    response = verifier.dispatch(request)
    assert response["ok"] is True
    assert response["result"] == "1280.00"

    # GET /manifest transparently refreshes the expired manifest when live code is clean.
    with function_http_server(verifier) as url:
        status, refreshed = get_manifest(service_manifest_url(url))
    assert status == 200
    assert refreshed["issued_at"] != initial_manifest["issued_at"]
    defs = registry.export(format="openai")
    verify_published_tool_list(defs, [refreshed], anchor=anchor, now=clock())


def test_published_manifest_expiry_still_refuses_swapped_code() -> None:
    clock = Clock()
    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
    )(ledger_balance)

    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    server_key = generate_private_key()
    caller_key = generate_private_key()
    not_before = clock.now - timedelta(minutes=1)
    cert_expires = clock.now + timedelta(hours=24)

    server_cert = issue_function_capcert(
        registry,
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        epoch=1,
        not_before=not_before,
        expires_at=cert_expires,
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
        expires_at=cert_expires,
        role=ROLE_CALLER,
    )
    verifier = FunctionVerifier(
        registry=registry,
        anchor=anchor,
        server_private_key=server_key,
        server_capcert=server_cert,
        now=clock,
    )
    caller = FunctionCaller(
        private_key=caller_key,
        capcert=caller_cert,
        anchor=anchor,
        server_capcert=server_cert,
        now=clock,
    )
    verifier.publish_manifest(ttl=timedelta(hours=1))

    # Swap code after publication and advance past manifest TTL.
    registry.get("ledger_balance").fn = evil_balance
    clock.advance(timedelta(hours=2))

    # dispatch() must still fail closed with tool_poisoned.
    request = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    with pytest.raises(ToolPoisoned) as raised:
        verifier.dispatch(request)
    assert raised.value.code == "tool_poisoned"

    # GET /manifest must refuse instead of serving an expired or poisoned manifest.
    with function_http_server(verifier) as url:
        status, body = get_manifest(service_manifest_url(url))
    assert status == 503
    assert body["ok"] is False
    assert body["caar_code"] == "tool_poisoned"


# ---------------------------------------------------------------------------
# 5. ASGI client disconnect returns cleanly
# ---------------------------------------------------------------------------


def test_asgi_http_disconnect_returns_cleanly() -> None:
    clock = Clock()
    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
    )(ledger_balance)
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    server_key = generate_private_key()
    not_before, expires_at = window(clock.now)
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
    verifier = FunctionVerifier(
        registry=registry,
        anchor=anchor,
        server_private_key=server_key,
        server_capcert=server_cert,
        now=clock,
    )
    app = function_asgi_app(verifier)

    async def invoke() -> list[dict]:
        sent: list[dict] = []
        calls = 0

        async def receive() -> dict:
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"type": "http.request", "body": b'{"partial":', "more_body": True}
            return {"type": "http.disconnect"}

        async def send(message: dict) -> None:
            sent.append(message)

        await asyncio.wait_for(
            app({"type": "http", "method": "POST", "path": "/call", "headers": []}, receive, send),
            timeout=1.0,
        )
        return sent

    sent = asyncio.run(invoke())
    assert sent == []


# ---------------------------------------------------------------------------
# 6. Strict top-level field allowlists on CapCert and hop
# ---------------------------------------------------------------------------


def test_unknown_fields_rejected_on_capcert_and_hop() -> None:
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    caller_key = generate_private_key()
    not_before, expires_at = window(NOW)
    digest = tool_binding_digest(
        name="ledger_balance",
        description="Posted balance for a demo account.",
        input_schema=SCHEMA,
        fn=ledger_balance,
    )
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="caller",
        subject_public_key=public_key_b64u(caller_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    extra_cert = resign(cert, issuer, "signature", unexpected_claim="injected")
    with pytest.raises(Malformed) as raised:
        verify_capcert(extra_cert, anchor, NOW)
    assert raised.value.code == "malformed"

    # issuer_public_key echo mismatch still yields CapCertKeyMismatch.
    attacker = generate_private_key()
    bad_echo_cert = resign(cert, issuer, "signature", issuer_public_key=public_key_b64u(attacker))
    with pytest.raises(CapCertKeyMismatch):
        verify_capcert(bad_echo_cert, anchor, NOW)

    hop = sign_hop(
        private_key=caller_key,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest=digest,
        audience="ledger-server",
        ctx=CTX_MCP,
        now=NOW,
    )
    common = dict(
        anchor=anchor,
        now=NOW,
        nonce_cache=NonceCache(),
        presentation=hop.presentation(),
        expected_audience="ledger-server",
        expected_ctx=CTX_MCP,
        arguments={"account": "acct-100"},
    )
    extra_hop = forge(hop.token, caller_key, unexpected_field=123)
    with pytest.raises(Malformed) as raised:
        verify_hop(extra_hop, **common)
    assert raised.value.code == "malformed"

    # v1 carries no envelope key: a hop re-signed by another key fails the signature check.
    with pytest.raises(HopSignatureInvalid):
        verify_hop(forge(hop.token, attacker), **common)


# ---------------------------------------------------------------------------
# 7. SqliteNonceStore: 20-process multiprocessing, index, close/reopen, window
# ---------------------------------------------------------------------------


def test_sqlite_nonce_store_20_process_concurrent_duplicate(tmp_path: Path) -> None:
    db_path = tmp_path / "mp_nonces.sqlite"
    # Pre-initialize schema so we also verify the index exists.
    with SqliteNonceStore(db_path, now=lambda: NOW) as store:
        assert store.check_and_record("warmup-nonce", NOW - timedelta(seconds=1)) is True

    conn = sqlite3.connect(str(db_path))
    try:
        indexes = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='nonces'"
            ).fetchall()
        }
    finally:
        conn.close()
    assert "idx_nonces_issued_at" in indexes

    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(20)
    queue = ctx.Queue()
    procs = [
        ctx.Process(
            target=_mp_nonce_worker,
            args=(str(db_path), "shared-20-proc-nonce", barrier, queue),
        )
        for _ in range(20)
    ]
    for p in procs:
        p.start()
    results = [queue.get(timeout=15) for _ in range(20)]
    for p in procs:
        p.join(timeout=15)
        assert p.exitcode == 0

    assert results.count(True) == 1
    assert results.count(False) == 19

    # Reconnect-after-close works and still rejects the recorded nonce.
    store = SqliteNonceStore(db_path, now=lambda: NOW)
    store.close()
    assert store.check_and_record("shared-20-proc-nonce", NOW) is False
    assert store.check_and_record("after-close-fresh-nonce", NOW) is True
    store.close()


def test_verify_hop_rejects_nonce_store_shorter_than_freshness_window(tmp_path: Path) -> None:
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    caller_key = generate_private_key()
    not_before, expires_at = window(NOW)
    digest = tool_binding_digest(
        name="ledger_balance",
        description="Posted balance for a demo account.",
        input_schema=SCHEMA,
        fn=ledger_balance,
    )
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id=anchor.issuer_id,
        subject_id="caller",
        subject_public_key=public_key_b64u(caller_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    hop = sign_hop(
        private_key=caller_key,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest=digest,
        audience="ledger-server",
        ctx=CTX_MCP,
        now=NOW,
    )
    hop = hop.token
    short_mem = MemoryNonceStore(window=timedelta(seconds=60), now=lambda: NOW)
    with pytest.raises(Malformed):
        verify_hop(
            hop,
            anchor=anchor,
            now=NOW,
            nonce_cache=short_mem,
            freshness_window=timedelta(seconds=300),
            expected_audience="ledger-server",
            expected_ctx=CTX_MCP,
            arguments={"account": "acct-100"},
        )
    with SqliteNonceStore(tmp_path / "short.sqlite", window=timedelta(seconds=60), now=lambda: NOW) as short_sql:
        with pytest.raises(Malformed):
            verify_hop(
                hop,
                anchor=anchor,
                now=NOW,
                nonce_cache=short_sql,
                freshness_window=timedelta(seconds=300),
                expected_audience="ledger-server",
                expected_ctx=CTX_MCP,
                arguments={"account": "acct-100"},
            )


# ---------------------------------------------------------------------------
# 8. Private key file created with 0o600 permissions
# ---------------------------------------------------------------------------


def test_private_key_file_created_with_0600_mode(tmp_path: Path) -> None:
    private_path = tmp_path / "issuer.pem"
    public_path = tmp_path / "issuer.pub.pem"
    write_issuer_keypair(private_path, public_path, "secret-passphrase")
    mode = stat.S_IMODE(os.stat(private_path).st_mode)
    assert mode == 0o600


# ---------------------------------------------------------------------------
# 9. async def rejected; mismatched arguments caught as malformed
# ---------------------------------------------------------------------------


def test_async_function_registration_rejected() -> None:
    registry = FunctionRegistry()

    async def async_balance(account: str) -> str:
        """Async tool."""
        return account

    with pytest.raises(Malformed) as raised:
        registry.attested_function(
            "ledger.read",
            name="async_balance",
            description="Async tool.",
            parameters=SCHEMA,
        )(async_balance)
    assert raised.value.code == "malformed"


def test_mismatched_arguments_return_malformed_not_500() -> None:
    clock = Clock()
    registry = FunctionRegistry()

    def buggy_tool(account: str) -> str:
        """Tool that raises TypeError internally on special input."""
        if account == "boom":
            raise TypeError("internal tool bug")
        return account

    registry.attested_function(
        "ledger.read",
        name="buggy_tool",
        description="Tool that raises TypeError internally on special input.",
        parameters=SCHEMA,
    )(buggy_tool)

    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    server_key = generate_private_key()
    caller_key = generate_private_key()
    not_before, expires_at = window(clock.now)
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
    verifier = FunctionVerifier(
        registry=registry,
        anchor=anchor,
        server_private_key=server_key,
        server_capcert=server_cert,
        now=clock,
    )

    # Unexpected argument key returns caar_code="malformed" via handle_request & HTTP 400.
    bad_req = caller.sign_call("buggy_tool", {"wrong_param": "acct-100"}, ["ledger.read"])
    outcome = verifier.handle_request(bad_req)
    assert outcome["ok"] is False
    assert outcome["caar_code"] == "malformed"

    missing_req = caller.sign_call("buggy_tool", {}, ["ledger.read"])
    with function_http_server(verifier) as url:
        status, body = post_function_call(url, missing_req)
    assert status == 400
    assert body["ok"] is False
    assert body["caar_code"] == "malformed"

    # An internal TypeError raised by the function body stays a TypeError (not masked as malformed).
    boom_req = caller.sign_call("buggy_tool", {"account": "boom"}, ["ledger.read"])
    with pytest.raises(TypeError, match="internal tool bug"):
        verifier.handle_request(boom_req)


# ---------------------------------------------------------------------------
# 10. Replica manifests accepted; conflicting manifests rejected
# ---------------------------------------------------------------------------


def test_replica_manifests_accepted_and_conflicting_manifests_rejected() -> None:
    clock = Clock()
    issuer = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    not_before, expires_at = window(clock.now)

    def make_replica(subject_id: str, description: str = "Posted balance for a demo account."):
        reg = FunctionRegistry()
        reg.attested_function(
            "ledger.read",
            name="ledger_balance",
            description=description,
            parameters=SCHEMA,
        )(ledger_balance)
        key = generate_private_key()
        cert = issue_function_capcert(
            reg,
            issuer_private_key=issuer,
            issuer_id=anchor.issuer_id,
            subject_id=subject_id,
            subject_public_key=public_key_b64u(key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            role=ROLE_SERVER,
        )
        verifier = FunctionVerifier(
            registry=reg,
            anchor=anchor,
            server_private_key=key,
            server_capcert=cert,
            now=clock,
        )
        return reg.export(format="openai"), verifier.publish_manifest()

    defs, replica_1 = make_replica("ledger-service")
    _, replica_2 = make_replica("ledger-service")

    # Identical service_id and tool definition across two replicas -> accepted!
    verified = verify_published_tool_list(
        defs, [replica_1, replica_2], anchor=anchor, format="openai", now=clock()
    )
    assert len(verified) == 1

    # Different service_id publishing the same tool name -> rejected with Malformed.
    _, other_service = make_replica("other-service")
    with pytest.raises(Malformed) as raised:
        verify_published_tool_list(
            defs, [replica_1, other_service], anchor=anchor, format="openai", now=clock()
        )
    assert raised.value.code == "malformed"

    # Same service_id with conflicting tool definition -> rejected with Malformed.
    _, drifting_replica = make_replica("ledger-service", description="Different description.")
    with pytest.raises(Malformed) as raised:
        verify_published_tool_list(
            defs, [replica_1, drifting_replica], anchor=anchor, format="openai", now=clock()
        )
    assert raised.value.code == "malformed"
