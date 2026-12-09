"""Two-tier root: delegations, revocations, the v1 trust document, and the chain CapCert -> delegation -> root."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from caar_mcp import (
    ALG_MLDSA65_ED25519,
    DEFAULT_MAX_DELEGATION_SECONDS,
    HARD_MAX_DELEGATION_SECONDS,
    DelegationExpired,
    DelegationInvalid,
    Ed25519Signer,
    ES256Signer,
    MLDSA65Ed25519Signer,
    RootKey,
    TRUST_DOCUMENT_VERSION,
    issue_capcert,
    public_key_b64u,
    rooted_ten_backend,
    sign_delegation,
    sign_root_revocation,
    verify_capcert,
    verify_delegation,
    verify_root_revocation,
    verify_trust_document,
)
from caar_mcp.anchor import TrustAnchorRegistry
from caar_mcp.canonical import canonicalize
from caar_mcp.errors import CapCertRevoked, Malformed
from caar_mcp.keys import generate_private_key, sign_bytes

PARTY = "pty_caar"
NOW = datetime(2026, 12, 9, 17, 0, 0, tzinfo=timezone.utc)


def root_of(signer) -> RootKey:
    return RootKey(signer.key_id, public_key_b64u(signer.public_key()), signer.alg)


def delegate(root, issuing, *, key_id="ed-1", not_before=NOW - timedelta(minutes=1), lifetime=30 * 86_400, **kw):
    return sign_delegation(
        root,
        root_key_id=root.key_id,
        party_id=PARTY,
        epoch=1,
        key_id=key_id,
        alg=issuing.alg,
        public_key=public_key_b64u(issuing.public_key()),
        not_before=not_before,
        lifetime_seconds=lifetime,
        **kw,
    )


def trust_doc(root, delegations, revocations=(), signers=(), active="ed-1"):
    body = {
        "v": TRUST_DOCUMENT_VERSION,
        "party_id": PARTY,
        "epoch": 1,
        "issued_at": "2026-12-09T17:00:00Z",
        "root": root_of(root).to_json(),
        "active_key_id": active,
        "delegations": list(delegations),
        "revocations": list(revocations),
    }
    sigs = [{"key_id": s.key_id, "alg": s.alg, "signature": sign_bytes(s, canonicalize(body))} for s in signers]
    return {**body, "signatures": sigs}


def cert_for(issuing, *, key_id="ed-1", not_before=NOW, lifetime=timedelta(minutes=10)):
    subject = generate_private_key()
    return issue_capcert(
        issuer_private_key=issuing,
        issuer_id=PARTY,
        issuer_party_id=PARTY,
        subject_id="adapter-1",
        subject_public_key=public_key_b64u(subject.public_key()),
        epoch=1,
        not_before=not_before,
        not_after=not_before + lifetime,
        allowed_tools=["book.top"],
        allowed_scopes=["trade.read"],
        role="caller",
        anchor="ten",
        include_alg=True,
        issuer_key_id=key_id,
    )


@pytest.fixture()
def keys():
    return Ed25519Signer(key_id="root-2026"), Ed25519Signer(key_id="ed-1")


def test_delegation_round_trip_and_tamper(keys):
    root, issuing = keys
    doc = delegate(root, issuing)
    verified = verify_delegation(doc, root_of(root), party_id=PARTY, epoch=1)
    assert verified.key_id == "ed-1"
    assert verified.not_after - verified.not_before == timedelta(days=30)
    for field, value in [("key_id", "ed-2"), ("not_after", "2027-12-01T00:00:00Z"), ("epoch", 2)]:
        bad = copy.deepcopy(doc)
        bad[field] = value
        with pytest.raises(DelegationInvalid):
            verify_delegation(bad, root_of(root))
    with pytest.raises(DelegationInvalid):
        verify_delegation(doc, root_of(Ed25519Signer(key_id="root-2026")))
    with pytest.raises(DelegationInvalid):
        verify_delegation(doc, root_of(root), party_id="pty_other")
    with pytest.raises(DelegationInvalid):
        verify_delegation({**doc, "extra": 1}, root_of(root))


def test_lifetime_cap(keys):
    root, issuing = keys
    assert DEFAULT_MAX_DELEGATION_SECONDS == 30 * 86_400
    assert HARD_MAX_DELEGATION_SECONDS == 90 * 86_400
    with pytest.raises(Malformed):
        delegate(root, issuing, lifetime=31 * 86_400)
    long = delegate(root, issuing, lifetime=60 * 86_400, max_lifetime_seconds=90 * 86_400)
    with pytest.raises(DelegationInvalid):
        verify_delegation(long, root_of(root))
    assert verify_delegation(long, root_of(root), max_lifetime_seconds=60 * 86_400)
    with pytest.raises(Malformed):
        delegate(root, issuing, lifetime=91 * 86_400, max_lifetime_seconds=91 * 86_400)
    with pytest.raises(Malformed):
        verify_delegation(long, root_of(root), max_lifetime_seconds=HARD_MAX_DELEGATION_SECONDS + 1)


def test_chain_capcert_delegation_root_and_validity_window(keys):
    root, issuing = keys
    p256 = ES256Signer(key_id="p256-1")
    doc = trust_doc(root, [delegate(root, issuing), delegate(root, p256, key_id="p256-1")], signers=[issuing, p256])
    verified = verify_trust_document(doc, root_of(root), now=NOW, party_id=PARTY)
    assert verified.active_key_id == "ed-1"
    assert [p.key_id for p in verified.parties] == ["ed-1", "p256-1"]
    registry = TrustAnchorRegistry([rooted_ten_backend(doc, root_of(root), now=NOW)])
    cert = cert_for(issuing)
    assert verify_capcert(cert, registry, now=NOW + timedelta(minutes=1))["subject_id"] == "adapter-1"
    # Outside the delegation window: expired, never silently accepted.
    late_registry = TrustAnchorRegistry([rooted_ten_backend(doc, root_of(root), now=NOW + timedelta(days=31))])
    late_cert = cert_for(issuing, not_before=NOW + timedelta(days=31))
    with pytest.raises(DelegationExpired):
        verify_capcert(late_cert, late_registry, now=NOW + timedelta(days=31, minutes=1))
    # A CapCert that outlives its delegation is refused.
    long_cert = cert_for(issuing, not_before=NOW + timedelta(days=29, hours=23), lifetime=timedelta(hours=2))
    with pytest.raises(DelegationInvalid):
        verify_capcert(long_cert, registry, now=NOW + timedelta(days=29, hours=23, minutes=1))
    # A key that is not delegated is unknown.
    stranger = cert_for(Ed25519Signer(key_id="ed-9"), key_id="ed-9")
    with pytest.raises(Exception):
        verify_capcert(stranger, registry, now=NOW + timedelta(minutes=1))


def test_trust_document_checks(keys):
    root, issuing = keys
    doc = trust_doc(root, [delegate(root, issuing)], signers=[issuing])
    with pytest.raises(DelegationInvalid):
        verify_trust_document(doc, root_of(Ed25519Signer(key_id="root-2026")))
    tampered = copy.deepcopy(doc)
    tampered["issued_at"] = "2026-12-09T18:00:00Z"
    with pytest.raises(DelegationInvalid):
        verify_trust_document(tampered, root_of(root), now=NOW)
    with pytest.raises(DelegationInvalid):
        verify_trust_document({**doc, "active_key_id": "ed-9"}, root_of(root), now=NOW)
    forged = trust_doc(root, [delegate(root, issuing)], signers=[Ed25519Signer(key_id="ed-1")])
    with pytest.raises(DelegationInvalid):
        verify_trust_document(forged, root_of(root), now=NOW)
    other_key = Ed25519Signer(key_id="ed-1")
    mixed = trust_doc(root, [delegate(root, issuing), delegate(root, other_key)])
    with pytest.raises(DelegationInvalid):
        verify_trust_document(mixed, root_of(root), now=NOW)
    with pytest.raises(DelegationInvalid):
        verify_trust_document({**doc, "v": "caar.ten-trust/v0"}, root_of(root), now=NOW)


def test_renewal_windows_merge(keys):
    root, issuing = keys
    first = delegate(root, issuing, lifetime=86_400)
    second = delegate(root, issuing, not_before=NOW + timedelta(hours=20), lifetime=86_400)
    doc = trust_doc(root, [first, second])
    verified = verify_trust_document(doc, root_of(root), now=NOW + timedelta(hours=23))
    party = verified.parties[0]
    assert party.not_after == NOW + timedelta(hours=44)


def test_root_revocation(keys):
    root, issuing = keys
    revocation = sign_root_revocation(
        root,
        root_key_id=root.key_id,
        party_id=PARTY,
        key_id="ed-1",
        alg=issuing.alg,
        public_key=public_key_b64u(issuing.public_key()),
        reason="compromised",
        revoked_at=NOW,
    )
    checked = verify_root_revocation(revocation, root_of(root), party_id=PARTY)
    assert checked.key_id == "ed-1"
    with pytest.raises(DelegationInvalid):
        verify_root_revocation({**revocation, "key_id": "ed-2"}, root_of(root))
    with pytest.raises(DelegationInvalid):
        verify_root_revocation(revocation, root_of(Ed25519Signer(key_id="root-2026")))
    spare = Ed25519Signer(key_id="ed-2")
    doc = trust_doc(root, [delegate(root, issuing), delegate(root, spare, key_id="ed-2")], [revocation])
    assert [p.revoked for p in verify_trust_document(doc, root_of(root), now=NOW).parties] == [True, False]
    registry = TrustAnchorRegistry([rooted_ten_backend(doc, root_of(root), now=NOW)])
    with pytest.raises(CapCertRevoked):
        verify_capcert(cert_for(issuing), registry, now=NOW + timedelta(minutes=1))


def test_hybrid_root_alg_agility():
    root = MLDSA65Ed25519Signer(key_id="root-pq")
    assert root.alg == ALG_MLDSA65_ED25519
    issuing = Ed25519Signer(key_id="ed-1")
    doc = trust_doc(root, [delegate(root, issuing)], signers=[issuing])
    registry = TrustAnchorRegistry([rooted_ten_backend(doc, root_of(root), now=NOW)])
    assert verify_capcert(cert_for(issuing), registry, now=NOW + timedelta(minutes=1))["alg"] == "EdDSA"
    with pytest.raises(DelegationInvalid):
        verify_trust_document(doc, RootKey("root-pq", public_key_b64u(Ed25519Signer().public_key()), "EdDSA"))
