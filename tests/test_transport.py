"""X-CAAR-Hop / X-CAAR-Present HTTP carriage, independent of MCP _meta."""

from __future__ import annotations

import pytest

from caar_mcp import (
    HOP_HEADER,
    PRESENT_HEADER,
    ArtifactCache,
    MemoryNonceStore,
    decode_hop_header,
    decode_present_header,
    request_headers,
    sign_request_hop,
    verify_request_hop,
)
from caar_mcp.errors import ArgsDigestMismatch, ArtifactUnknown, AudienceMismatch, Malformed, ReplayError
from caar_mcp.keys import b64u_encode
from tests.conftest import NOW
from tests.hopkit import materials

BODY = b'{"account":"acct-100"}'


def _hop(body: bytes = BODY, target: str = "/v1/balance"):
    _, anchor, caller, cert, digest = materials()
    hop = sign_request_hop(
        private_key=caller,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        body=body,
        tool_digest=digest,
        audience="ledger",
        method="POST",
        target=target,
        now=NOW,
    )
    return anchor, hop, body


def _verify(anchor, headers, *, body=BODY, method="POST", target="/v1/balance", store=None, cache=None):
    return verify_request_hop(
        headers[HOP_HEADER],
        present_header=headers.get(PRESENT_HEADER),
        body=body,
        method=method,
        target=target,
        anchor=anchor,
        nonce_cache=store if store is not None else MemoryNonceStore(now=lambda: NOW),
        expected_audience="ledger",
        cache=cache,
        now=NOW,
    )


def test_header_round_trip_checks_body_request_audience_and_replay() -> None:
    anchor, hop, body = _hop()
    headers = request_headers(hop, present=True)
    assert HOP_HEADER == "X-CAAR-Hop" and PRESENT_HEADER in headers
    assert headers[HOP_HEADER] == hop.token
    assert decode_hop_header(headers[HOP_HEADER])["tool"] == "ledger_balance"
    assert decode_present_header(headers[PRESENT_HEADER])["capcerts"][0]["subject_id"] == "caller"
    store = MemoryNonceStore(now=lambda: NOW)
    assert _verify(anchor, headers, store=store).tool_name == "ledger_balance"
    with pytest.raises(ArgsDigestMismatch):
        _verify(anchor, headers, body=body + b" ")
    with pytest.raises(AudienceMismatch):
        _verify(anchor, headers, method="PUT")
    with pytest.raises(AudienceMismatch):
        _verify(anchor, headers, target="/v1/balance/other")
    with pytest.raises(ReplayError):
        _verify(anchor, headers, store=store)


def test_warm_cache_needs_only_the_hop_header() -> None:
    anchor, hop, _ = _hop()
    cache = ArtifactCache()
    bare = request_headers(hop)
    assert set(bare) == {HOP_HEADER}
    with pytest.raises(ArtifactUnknown):
        _verify(anchor, bare, cache=cache)
    _verify(anchor, request_headers(hop, present=True), cache=cache)
    # The token verified once already; a fresh nonce store shows the cache alone resolves it.
    assert _verify(anchor, bare, cache=cache, store=MemoryNonceStore(now=lambda: NOW)).tool_name == "ledger_balance"


def test_presentation_that_does_not_fit_is_left_out() -> None:
    _, hop, _ = _hop()
    headers = request_headers(hop, present=True, budget=200)
    assert set(headers) == {HOP_HEADER}


def test_slh_dsa_hops_are_not_emitted_or_accepted_as_headers() -> None:
    """SLH-DSA subjects stay on MCP _meta and the function-call body."""
    from dataclasses import replace

    from caar_mcp import build_presentation, encode_present_header, verify_hop
    from caar_mcp.errors import AlgMismatch
    from caar_mcp.pq import ALG_SLHDSA_SHA2_128S
    from tests.hopkit import forge

    _, anchor, caller, cert, digest = materials()
    hop = sign_request_hop(
        private_key=caller,
        capcert=cert,
        anchor=anchor,
        tool_name="ledger_balance",
        scopes=["ledger.read"],
        body=BODY,
        tool_digest=digest,
        audience="ledger",
        method="POST",
        target="/v1/balance",
        now=NOW,
    )
    slh = forge(hop.token, caller, alg=ALG_SLHDSA_SHA2_128S)
    with pytest.raises(Malformed, match="body-only"):
        request_headers(replace(hop, token=slh))
    with pytest.raises(Malformed, match="body-only"):
        decode_hop_header(slh)
    with pytest.raises(Malformed, match="X-CAAR-Hop"):
        verify_request_hop(
            slh,
            body=BODY,
            method="POST",
            target="/v1/balance",
            anchor=anchor,
            nonce_cache=MemoryNonceStore(now=lambda: NOW),
            expected_audience="ledger",
            now=NOW,
        )
    with pytest.raises(AlgMismatch):
        verify_hop(
            slh,
            anchor=anchor,
            now=NOW,
            nonce_cache=MemoryNonceStore(now=lambda: NOW),
            expected_audience="ledger",
            expected_ctx="http:POST /v1/balance",
            body=BODY,
            presentation=hop.presentation(),
        )
    present = encode_present_header(build_presentation(hop.capcerts, [slh]))
    with pytest.raises(Malformed, match="X-CAAR-Present"):
        verify_request_hop(
            hop.token,
            present_header=present,
            body=BODY,
            method="POST",
            target="/v1/balance",
            anchor=anchor,
            nonce_cache=MemoryNonceStore(now=lambda: NOW),
            expected_audience="ledger",
            now=NOW,
        )
    with pytest.raises(Malformed, match="X-CAAR-Present"):
        request_headers(replace(hop, hops=(slh,)), present=True)


def test_header_rejects_noncanonical_or_wrong_shape() -> None:
    with pytest.raises(Malformed):
        decode_hop_header(b64u_encode(b'{"v":"caar.hop/v1", "x":1}') + ".AAAA")
    with pytest.raises(Malformed):
        decode_present_header(b64u_encode(b'{"v": "caar.present/v1"}'))
    with pytest.raises(Malformed):
        decode_present_header("not base64!")
