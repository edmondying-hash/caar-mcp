"""Trust-anchor backends: TEN compatibility, a second cache, policy, staleness."""

from __future__ import annotations

import asyncio
import copy
from datetime import timedelta

import pytest
from mcp import Client
from mcp.shared.exceptions import MCPError

from caar_mcp import (
    AcceptAnyOf,
    AcceptTenOnly,
    AttestedTools,
    CachedGrant,
    CachedIssuer,
    CachedRegistryBackend,
    CaarClientMiddleware,
    FunctionCaller,
    FunctionRegistry,
    FunctionVerifier,
    PartyIssuerKey,
    RequireAll,
    ROLE_CALLER,
    ROLE_SERVER,
    TenRelationship,
    TenTrustBackend,
    TrustAnchor,
    TrustAnchorRegistry,
    caar_server_middleware,
    generate_private_key,
    issue_capcert,
    issue_function_capcert,
    public_key_b64u,
    sign_hop,
    verify_capcert,
    verify_published_tool_list,
)
from caar_mcp.errors import (
    AnchorCacheStale,
    AnchorKeyConflict,
    AnchorNotAccepted,
    CapCertEpochMismatch,
    CapCertKeyMismatch,
    CapCertRevoked,
    IssuerPartyMismatch,
    Malformed,
    RoleViolation,
    ScopeViolation,
)
from caar_mcp.nonce import NonceCache
from mcp.server import MCPServer

from tests.conftest import NOW, Clock, ledger_balance, reset_calls, resign, window
from tests.hopkit import claims_of, forge
from caar_mcp import CTX_MCP, build_presentation, capcert_digest
from caar_mcp.errors import ArtifactUnknown

SCHEMA = {
    "type": "object",
    "properties": {"account": {"type": "string"}},
    "required": ["account"],
    "additionalProperties": False,
}


def _chain_registry(
    issuer,
    grants: list[CachedGrant],
    *,
    policy,
    synced_at=NOW,
    max_age: timedelta = timedelta(minutes=5),
    ten: TrustAnchor | None = None,
    tool_policies=None,
    registry_id: str = "demo",
    epoch: int = 1,
):
    backend = CachedRegistryBackend(
        registry_id,
        issuers=[CachedIssuer("chain-root", public_key_b64u(issuer), epoch)],
        grants=grants,
        synced_at=synced_at,
        max_age=max_age,
    )
    backends = [backend]
    if ten is not None:
        backends.insert(0, TenTrustBackend(ten))
    registry = TrustAnchorRegistry(backends, policy=policy, tool_policies=tool_policies)
    return backend, registry


def _grant(issuer, subject_id: str, subject_key, role: str) -> CachedGrant:
    return CachedGrant(
        public_key_b64u(issuer),
        subject_id,
        public_key_b64u(subject_key),
        role,
        frozenset({"ledger.read"}),
        frozenset({"ledger_balance"}),
    )


def _cert(issuer, issuer_id: str, subject_id: str, subject_key, role: str, **kwargs):
    not_before, expires_at = window(NOW)
    fields = dict(
        issuer_private_key=issuer,
        issuer_id=issuer_id,
        subject_id=subject_id,
        subject_public_key=public_key_b64u(subject_key),
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=role,
    )
    fields.update(kwargs)
    return issue_capcert(**fields)


def test_missing_anchor_stays_ten_and_explicit_ten_verifies() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    cert = _cert(issuer, "caar-root", "subject", subject, ROLE_CALLER)
    assert "anchor" not in cert
    verified = verify_capcert(cert, anchor, NOW)
    assert "anchor" not in verified
    explicit = _cert(issuer, "caar-root", "subject", subject, ROLE_CALLER, anchor="ten")
    assert verify_capcert(explicit, anchor, NOW)["anchor"] == "ten"


def test_unknown_anchor_kind_is_rejected() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    cert = _cert(issuer, "caar-root", "subject", subject, ROLE_CALLER)
    forged = resign(cert, issuer, "signature", anchor="eth:1")
    with pytest.raises(AnchorNotAccepted) as raised:
        verify_capcert(forged, anchor, NOW)
    assert raised.value.code == "anchor_not_accepted"
    empty = resign(cert, issuer, "signature", anchor="chain:")
    with pytest.raises(AnchorNotAccepted):
        verify_capcert(empty, anchor, NOW)


def test_default_policy_rejects_a_chain_anchor() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    anchor = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    cert = _cert(issuer, "caar-root", "subject", subject, ROLE_CALLER, anchor="chain:demo")
    with pytest.raises(AnchorNotAccepted) as raised:
        verify_capcert(cert, anchor, NOW)
    assert raised.value.code == "anchor_not_accepted"


def test_cached_backend_verifies_and_rejects_a_self_signed_issuer() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    attacker = generate_private_key()
    _backend, registry = _chain_registry(
        issuer,
        [_grant(issuer, "subject", subject, ROLE_CALLER)],
        policy=AcceptAnyOf(frozenset({"chain:demo"})),
    )
    cert = _cert(issuer, "chain-root", "subject", subject, ROLE_CALLER, anchor="chain:demo")
    verified = verify_capcert(cert, registry, NOW, expected_role=ROLE_CALLER)
    assert verified["anchor"] == "chain:demo"

    forged = resign(
        _cert(attacker, "chain-root", "subject", subject, ROLE_CALLER, anchor="chain:demo"),
        attacker,
        "signature",
        issuer_public_key=public_key_b64u(attacker),
    )
    with pytest.raises(CapCertKeyMismatch):
        verify_capcert(forged, registry, NOW)

    with pytest.raises(CapCertEpochMismatch):
        verify_capcert(
            _cert(issuer, "chain-root", "subject", subject, ROLE_CALLER, anchor="chain:demo", epoch=2),
            registry,
            NOW,
        )
    with pytest.raises(RoleViolation):
        verify_capcert(cert, registry, NOW, expected_role=ROLE_SERVER)
    narrow = CachedGrant(
        public_key_b64u(issuer),
        "subject",
        public_key_b64u(subject),
        ROLE_CALLER,
        frozenset({"other"}),
        frozenset({"ledger_balance"}),
    )
    backend, strict = _chain_registry(issuer, [narrow], policy=AcceptAnyOf(frozenset({"chain:demo"})))
    del backend
    with pytest.raises(ScopeViolation):
        verify_capcert(cert, strict, NOW)


def test_cache_staleness_fails_closed() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    backend, registry = _chain_registry(
        issuer,
        [_grant(issuer, "subject", subject, ROLE_CALLER)],
        policy=AcceptAnyOf(frozenset({"chain:demo"})),
        max_age=timedelta(seconds=30),
    )
    cert = _cert(issuer, "chain-root", "subject", subject, ROLE_CALLER, anchor="chain:demo")
    verify_capcert(cert, registry, NOW)
    verify_capcert(cert, registry, NOW + timedelta(seconds=30))
    with pytest.raises(AnchorCacheStale) as raised:
        verify_capcert(cert, registry, NOW + timedelta(seconds=31))
    assert raised.value.code == "anchor_cache_stale"
    backend.update_snapshot(synced_at=NOW + timedelta(seconds=5))
    with pytest.raises(AnchorCacheStale):
        verify_capcert(cert, registry, NOW)


def test_same_issuer_key_cannot_sit_on_two_backends() -> None:
    issuer = generate_private_key()
    subject = generate_private_key()
    ten = TrustAnchor("caar-root", issuer.public_key(), epoch=1)
    with pytest.raises(AnchorKeyConflict) as raised:
        _chain_registry(
            issuer,
            [_grant(issuer, "subject", subject, ROLE_CALLER)],
            policy=AcceptAnyOf(frozenset({"ten", "chain:demo"})),
            ten=ten,
        )
    assert raised.value.code == "anchor_key_conflict"

    other = generate_private_key()
    backend, registry = _chain_registry(
        other,
        [_grant(other, "subject", subject, ROLE_CALLER)],
        policy=AcceptAnyOf(frozenset({"ten", "chain:demo"})),
        ten=ten,
    )
    cert = _cert(issuer, "caar-root", "subject", subject, ROLE_CALLER)
    verify_capcert(cert, registry, NOW)
    backend.update_snapshot(
        issuers=[
            CachedIssuer("chain-root", public_key_b64u(other), 1),
            CachedIssuer("caar-root", public_key_b64u(issuer), 1),
        ]
    )
    with pytest.raises(AnchorKeyConflict):
        verify_capcert(cert, registry, NOW)


def test_require_all_needs_every_anchor_on_the_hop() -> None:
    ten_key = generate_private_key()
    chain_key = generate_private_key()
    caller = generate_private_key()
    ten = TrustAnchor("caar-root", ten_key.public_key(), epoch=1)
    _backend, registry = _chain_registry(
        chain_key,
        [_grant(chain_key, "caller", caller, ROLE_CALLER)],
        policy=RequireAll(frozenset({"ten", "chain:demo"})),
        ten=ten,
    )
    ten_cert = _cert(ten_key, "caar-root", "caller", caller, ROLE_CALLER)
    chain_cert = _cert(chain_key, "chain-root", "caller", caller, ROLE_CALLER, anchor="chain:demo")
    digest = "ab" * 32
    with pytest.raises(AnchorNotAccepted):
        sign_hop(
            private_key=caller,
            capcert=ten_cert,
            anchor=registry,
            tool_name="ledger_balance",
            scopes=["ledger.read"],
            arguments={"account": "acct-100"},
            tool_digest=digest,
            audience="ledger-server",
            ctx=CTX_MCP,
            now=NOW,
        )
    hop = sign_hop(
        private_key=caller,
        capcert=ten_cert,
        anchor=registry,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        arguments={"account": "acct-100"},
        tool_digest=digest,
        audience="ledger-server",
        ctx=CTX_MCP,
        now=NOW,
        backing_capcerts=[chain_cert],
    )
    assert claims_of(hop.token)["bck"] == [capcert_digest(chain_cert)]
    from caar_mcp import verify_hop

    common = dict(
        anchor=registry,
        now=NOW,
        nonce_cache=NonceCache(),
        record_nonce=False,
        expected_audience="ledger-server",
        expected_ctx=CTX_MCP,
        arguments={"account": "acct-100"},
    )
    verified = verify_hop(hop.token, presentation=hop.presentation(), **common)
    assert verified.tool_name == "ledger_balance"
    # Without the backing cert in the presentation the verifier asks for it.
    with pytest.raises(ArtifactUnknown):
        verify_hop(hop.token, presentation=build_presentation([ten_cert]), **common)
    stripped = forge(hop.token, caller, bck=None)
    with pytest.raises(AnchorNotAccepted) as raised:
        verify_hop(stripped, presentation=hop.presentation(), **common)
    assert raised.value.code == "anchor_not_accepted"


def test_ten_registry_binds_each_capcert_to_the_party_that_owns_the_key() -> None:
    party_a = generate_private_key()
    party_b = generate_private_key()
    subject = generate_private_key()
    parties = [
        PartyIssuerKey("pty_a", public_key_b64u(party_a), epoch=1, key_id="a-1"),
        PartyIssuerKey("pty_b", public_key_b64u(party_b), epoch=1, key_id="b-1"),
    ]
    assert parties[0].alg == "EdDSA"
    backend = TenTrustBackend(parties=parties)
    registry = TrustAnchorRegistry([backend])
    cert = _cert(
        party_a,
        "pty_a",
        "subject",
        subject,
        ROLE_CALLER,
        issuer_party_id="pty_a",
    )
    verified = verify_capcert(cert, registry, NOW, expected_role=ROLE_CALLER)
    assert verified["issuer_party_id"] == "pty_a"

    stolen = resign(
        _cert(party_b, "pty_a", "subject", subject, ROLE_CALLER, issuer_party_id="pty_a"),
        party_b,
        "signature",
        issuer_public_key=public_key_b64u(party_b),
    )
    with pytest.raises(IssuerPartyMismatch) as raised:
        verify_capcert(stolen, registry, NOW)
    assert raised.value.code == "issuer_party_mismatch"

    revoked = TenTrustBackend(
        parties=[
            PartyIssuerKey("pty_a", public_key_b64u(party_a), epoch=1, key_id="a-1", revoked=True),
            parties[1],
        ]
    )
    with pytest.raises(CapCertRevoked):
        verify_capcert(cert, TrustAnchorRegistry([revoked]), NOW)

    narrow = TenTrustBackend(
        parties=parties,
        relationships=[
            TenRelationship(
                "pty_a",
                "subject",
                public_key_b64u(subject),
                ROLE_CALLER,
                frozenset({"other"}),
                frozenset({"ledger_balance"}),
            )
        ],
    )
    with pytest.raises(ScopeViolation):
        verify_capcert(cert, TrustAnchorRegistry([narrow]), NOW)
    allowed = TenTrustBackend(
        parties=parties,
        relationships=[
            TenRelationship(
                "pty_a",
                "subject",
                public_key_b64u(subject),
                ROLE_CALLER,
                frozenset({"ledger.read"}),
                frozenset({"ledger_balance"}),
            )
        ],
    )
    assert verify_capcert(cert, TrustAnchorRegistry([allowed]), NOW)["subject_id"] == "subject"

    from caar_mcp import generate_es256_private_key

    p256 = generate_es256_private_key()
    es_key = PartyIssuerKey("pty_a", public_key_b64u(p256), epoch=1, alg="ES256", key_id="es-1")
    assert es_key.alg == "ES256"
    with pytest.raises(Malformed):
        PartyIssuerKey("pty_a", public_key_b64u(party_a), epoch=1, alg="ES256")
    with pytest.raises(Malformed):
        TenTrustBackend(
            parties=[
                PartyIssuerKey("pty_a", public_key_b64u(party_a), epoch=1),
                PartyIssuerKey("pty_b", public_key_b64u(party_a), epoch=1),
            ]
        )

    # A single TrustAnchor is still one party. Certificates without issuer_party_id verify.
    anchor = TrustAnchor("caar-root", party_a.public_key(), epoch=1)
    legacy = _cert(party_a, "caar-root", "subject", subject, ROLE_CALLER)
    assert "issuer_party_id" not in verify_capcert(legacy, anchor, NOW)
    mismatched = resign(legacy, party_a, "signature", issuer_party_id="pty_other")
    with pytest.raises(IssuerPartyMismatch):
        verify_capcert(mismatched, anchor, NOW)


def test_per_tool_policy_overrides_the_server_default() -> None:
    ten_key = generate_private_key()
    chain_key = generate_private_key()
    subject = generate_private_key()
    ten = TrustAnchor("caar-root", ten_key.public_key(), epoch=1)
    _backend, registry = _chain_registry(
        chain_key,
        [_grant(chain_key, "subject", subject, ROLE_CALLER)],
        policy=AcceptTenOnly(),
        ten=ten,
        tool_policies={"ledger_balance": AcceptAnyOf(frozenset({"ten", "chain:demo"}))},
    )
    cert = _cert(chain_key, "chain-root", "subject", subject, ROLE_CALLER, anchor="chain:demo")
    with pytest.raises(AnchorNotAccepted):
        verify_capcert(cert, registry, NOW)
    assert verify_capcert(cert, registry, NOW, tool_name="ledger_balance")["subject_id"] == "subject"


def test_function_calling_and_manifest_accept_a_cached_anchor() -> None:
    reset_calls()
    clock = Clock()
    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
    )(ledger_balance)
    issuer = generate_private_key()
    server_key = generate_private_key()
    caller_key = generate_private_key()
    not_before, expires_at = window(clock.now)
    backend, anchors = _chain_registry(
        issuer,
        [
            _grant(issuer, "ledger-server", server_key, ROLE_SERVER),
            _grant(issuer, "ledger-client", caller_key, ROLE_CALLER),
        ],
        policy=AcceptAnyOf(frozenset({"chain:demo"})),
        max_age=timedelta(seconds=30),
    )
    common = dict(
        issuer_private_key=issuer,
        issuer_id="chain-root",
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        anchor="chain:demo",
    )
    server_cert = issue_function_capcert(
        registry,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        role=ROLE_SERVER,
        **common,
    )
    caller_cert = issue_function_capcert(
        registry,
        subject_id="ledger-client",
        subject_public_key=public_key_b64u(caller_key),
        role=ROLE_CALLER,
        **common,
    )
    verifier = FunctionVerifier(
        registry=registry,
        anchor=anchors,
        server_private_key=server_key,
        server_capcert=server_cert,
        now=clock,
    )
    caller = FunctionCaller(
        private_key=caller_key,
        capcert=caller_cert,
        anchor=anchors,
        server_capcert=server_cert,
        now=clock,
    )
    manifest = verifier.publish_manifest()
    defs = registry.export(format="openai")
    assert verify_published_tool_list(defs, [manifest], anchor=anchors, format="openai", now=clock.now)
    request = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    response = verifier.dispatch(request)
    assert response["ok"] is True
    assert response["result"] == "1280.00"
    caller.verify_response(response, request=request)
    fresh = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    clock.advance(timedelta(seconds=31))
    with pytest.raises(AnchorCacheStale):
        verifier.dispatch(fresh)
    with pytest.raises(AnchorCacheStale):
        verify_published_tool_list(defs, [manifest], anchor=anchors, format="openai", now=clock.now)
    assert backend.anchor_id == "chain:demo"


def test_function_require_all_and_per_tool_chain_caller() -> None:
    reset_calls()
    clock = Clock()
    registry = FunctionRegistry()
    registry.attested_function(
        "ledger.read",
        name="ledger_balance",
        description="Posted balance for a demo account.",
        parameters=SCHEMA,
    )(ledger_balance)
    ten_key = generate_private_key()
    chain_key = generate_private_key()
    server_key = generate_private_key()
    caller_key = generate_private_key()
    ten = TrustAnchor("caar-root", ten_key.public_key(), epoch=1)
    not_before, expires_at = window(clock.now)
    _backend, anchors = _chain_registry(
        chain_key,
        [
            _grant(chain_key, "ledger-server", server_key, ROLE_SERVER),
            _grant(chain_key, "ledger-client", caller_key, ROLE_CALLER),
        ],
        policy=RequireAll(frozenset({"ten", "chain:demo"})),
        ten=ten,
    )
    ten_common = dict(
        issuer_private_key=ten_key,
        issuer_id="caar-root",
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
    )
    chain_common = dict(
        issuer_private_key=chain_key,
        issuer_id="chain-root",
        epoch=1,
        not_before=not_before,
        expires_at=expires_at,
        anchor="chain:demo",
    )
    server_cert = issue_function_capcert(
        registry,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        role=ROLE_SERVER,
        **ten_common,
    )
    server_chain = issue_function_capcert(
        registry,
        subject_id="ledger-server",
        subject_public_key=public_key_b64u(server_key),
        role=ROLE_SERVER,
        **chain_common,
    )
    caller_cert = issue_function_capcert(
        registry,
        subject_id="ledger-client",
        subject_public_key=public_key_b64u(caller_key),
        role=ROLE_CALLER,
        **ten_common,
    )
    caller_chain = issue_function_capcert(
        registry,
        subject_id="ledger-client",
        subject_public_key=public_key_b64u(caller_key),
        role=ROLE_CALLER,
        **chain_common,
    )
    verifier = FunctionVerifier(
        registry=registry,
        anchor=anchors,
        server_private_key=server_key,
        server_capcert=server_cert,
        server_backing_capcerts=[server_chain],
        now=clock,
    )
    caller = FunctionCaller(
        private_key=caller_key,
        capcert=caller_cert,
        anchor=anchors,
        server_capcert=server_cert,
        server_backing_capcerts=[server_chain],
        backing_capcerts=[caller_chain],
        now=clock,
    )
    request = caller.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    response = verifier.dispatch(request)
    assert response["ok"] is True
    assert "server_backing_capcerts" in response
    caller.verify_response(response, request=request)

    # Per-tool opt-in: server stays ten-only, one tool also accepts the cache.
    per_tool = TrustAnchorRegistry(
        [TenTrustBackend(ten), _backend],
        policy=AcceptTenOnly(),
        tool_policies={"ledger_balance": AcceptAnyOf(frozenset({"ten", "chain:demo"}))},
    )
    # Reuse the chain caller as the only caller cert. The ten server cert is the primary.
    opted = FunctionCaller(
        private_key=caller_key,
        capcert=caller_chain,
        anchor=per_tool,
        server_capcert=server_cert,
        now=clock,
    )
    opted_verifier = FunctionVerifier(
        registry=registry,
        anchor=per_tool,
        server_private_key=server_key,
        server_capcert=server_cert,
        now=clock,
    )
    opted_request = opted.sign_call("ledger_balance", {"account": "acct-100"}, ["ledger.read"])
    assert opted_verifier.dispatch(opted_request)["result"] == "1280.00"


def test_mcp_middleware_accepts_cached_anchor_until_the_cache_is_stale() -> None:
    async def body() -> None:
        reset_calls()
        clock = Clock()
        issuer = generate_private_key()
        server_key = generate_private_key()
        client_key = generate_private_key()
        server = MCPServer("ledger-demo", version="0.1.0")
        attested = AttestedTools(server)
        attested.tool("ledger.read", description="Posted balance for a demo account.")(ledger_balance)
        digest = attested.digest("ledger_balance")
        not_before, expires_at = window(clock.now)
        _backend, anchors = _chain_registry(
            issuer,
            [
                CachedGrant(
                    public_key_b64u(issuer),
                    "ledger-server",
                    public_key_b64u(server_key),
                    ROLE_SERVER,
                    frozenset({"ledger.read"}),
                    frozenset({"ledger_balance"}),
                ),
                _grant(issuer, "ledger-client", client_key, ROLE_CALLER),
            ],
            policy=AcceptAnyOf(frozenset({"chain:demo"})),
            max_age=timedelta(seconds=30),
        )
        server_cert = issue_capcert(
            issuer_private_key=issuer,
            issuer_id="chain-root",
            subject_id="ledger-server",
            subject_public_key=public_key_b64u(server_key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            allowed_tools=["ledger_balance"],
            allowed_scopes=["ledger.read"],
            tool_digests={"ledger_balance": digest},
            role=ROLE_SERVER,
            anchor="chain:demo",
        )
        client_cert = issue_capcert(
            issuer_private_key=issuer,
            issuer_id="chain-root",
            subject_id="ledger-client",
            subject_public_key=public_key_b64u(client_key),
            epoch=1,
            not_before=not_before,
            expires_at=expires_at,
            allowed_tools=["ledger_balance"],
            allowed_scopes=["ledger.read"],
            role=ROLE_CALLER,
            anchor="chain:demo",
        )
        server.middleware.append(
            caar_server_middleware(
                anchor=anchors,
                attested=attested,
                server_private_key=server_key,
                server_capcert=server_cert,
                nonce_cache=NonceCache(),
                now=clock,
            )
        )
        client_mw = CaarClientMiddleware(
            private_key=client_key,
            capcert=client_cert,
            anchor=anchors,
            server_capcert=server_cert,
            now=clock,
        )
        async with Client(server) as client:
            result = await client_mw.call_tool(
                client,
                "ledger_balance",
                {"account": "acct-100"},
                scopes=["ledger.read"],
            )
            assert result.meta["caar"]["receipt"]["status"] == "ok"
            stale_meta = client_mw.build_meta(
                tool_name="ledger_balance",
                arguments={"account": "acct-100"},
                scopes=["ledger.read"],
            )
            clock.advance(timedelta(seconds=31))
            with pytest.raises(MCPError) as raised:
                await client.call_tool("ledger_balance", {"account": "acct-100"}, meta=stale_meta)
        assert raised.value.data["caar_code"] == "anchor_cache_stale"

    asyncio.run(body())
