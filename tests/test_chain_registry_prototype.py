"""Attacks against the prototype in prototypes/chain_registry."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from caar_mcp import (
    AcceptAnyOf,
    RequireAll,
    TenTrustBackend,
    TrustAnchor,
    TrustAnchorRegistry,
    generate_private_key,
    issue_capcert,
    public_key_b64u,
    verify_capcert,
)
from caar_mcp.errors import AnchorCacheStale, AnchorNotAccepted, CaarError, CapCertKeyMismatch, CapCertRevoked, ScopeViolation
from caar_mcp.signer import MLDSA65Ed25519Signer as PQ

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototypes" / "chain_registry"))

import registry as reg  # noqa: E402

T0 = datetime(2027, 1, 1, tzinfo=timezone.utc)
DAY = timedelta(days=1)
DELAY = 2 * DAY


class World:
    """A receiver that trusts one issuer, three ledger nodes, and a TEN fallback."""

    def __init__(self) -> None:
        self.now = T0
        self.ledger, self.docs = reg.Ledger(), {}
        self.issuing, self.subject = PQ(), PQ()
        self.issuer = self.party([self.issuing])
        self.receiver = self.party()
        self.grant = self.trust(self.issuer)
        self.backend = reg.SyncedRegistryBackend(
            "proto", party=self.receiver.id, own_key=public_key_b64u(self.receiver.root.public_key()),
            nodes=3, quorum=2, max_age=timedelta(minutes=10),
        )
        self.pass_time(DELAY)
        ten_key = generate_private_key()
        self.ten_key = ten_key
        self.ten = TenTrustBackend(TrustAnchor("ten-issuer", ten_key.public_key(), epoch=1))

    def party(self, issuer_keys=()) -> reg.Party:
        return reg.Party(
            self.ledger, self.docs, root=PQ(), guardians=[PQ() for _ in range(5)], threshold=3,
            delay=DELAY, writer=generate_private_key(), now=self.now, issuer_keys=issuer_keys,
        )

    def trust(self, issuer: reg.Party) -> str:
        body = {
            "issuer_party": issuer.id, "subject_id": "agent", "subject_public_key": public_key_b64u(self.subject.public_key()),
            "role": "caller", "scopes": ["ledger.read"], "tools": ["ledger_balance"],
        }
        return self.receiver.by_root("grant.add", body, self.now)

    def pass_time(self, step: timedelta = timedelta(seconds=1)) -> None:
        self.now += step
        self.ledger.tick(self.now)
        self.sync()

    def sync(self, views=None) -> None:
        self.backend.sync(views or [list(self.ledger.entries)] * 3, self.docs)

    def cert(self, key=None, issuer=None, **extra):
        key = key or self.issuing
        fields = dict(
            issuer_private_key=key, issuer_key_id=reg.key_id(reg.key_ref(key)["public_key"]), issuer_id=(issuer or self.issuer).id, subject_id="agent",
            subject_public_key=public_key_b64u(self.subject.public_key()), epoch=1, not_before=self.now - DAY, lifetime=5 * DAY,
            allowed_tools=["ledger_balance"], allowed_scopes=["ledger.read"], role="caller", anchor="chain:proto",
            subject_alg=self.subject.alg,
        )
        return issue_capcert(**{**fields, **extra})

    def ten_cert(self):
        return self.cert(self.ten_key, issuer_id="ten-issuer", anchor=None, issuer_key_id=None)

    def check(self, cert, policy=None):
        policy = policy or AcceptAnyOf(frozenset({"ten", "chain:proto"}))
        return verify_capcert(cert, TrustAnchorRegistry([self.ten, self.backend], policy=policy), self.now)


@pytest.fixture
def world() -> World:
    return World()


def test_post_quantum_certificate_verifies_without_a_central_issuer(world: World) -> None:
    assert world.check(world.cert())["issuer_id"] == world.issuer.id
    with pytest.raises(ScopeViolation):
        world.check(world.cert(allowed_tools=["ledger_balance", "wire_transfer"]))
    with pytest.raises(CaarError):
        world.check(world.cert(key=PQ()))


def test_no_renewal_is_needed_after_years(world: World) -> None:
    world.pass_time(timedelta(days=3650))
    world.check(world.cert())


def test_grants_and_keys_wait_for_the_delay(world: World) -> None:
    new = PQ()
    world.issuer.by_root("key.add", {"key": reg.key_ref(new)}, world.now, new)
    world.pass_time(DELAY - timedelta(seconds=1))
    with pytest.raises(CapCertKeyMismatch):
        world.check(world.cert(new))
    world.pass_time()
    world.check(world.cert(new))
    world.check(world.cert())


def test_revocations_are_immediate(world: World) -> None:
    cert, other = world.cert(), world.cert()
    world.issuer.by_root("cert.revoke", {"cert_id": cert["cert_id"]}, world.now)
    world.pass_time()
    with pytest.raises(CapCertRevoked):
        world.check(cert)
    world.check(other)
    world.issuer.by_guardians("key.revoke", {"public_key": public_key_b64u(world.issuing.public_key())}, world.now)
    world.pass_time()
    with pytest.raises(CapCertRevoked):
        world.check(other)


def test_receiver_can_drop_an_issuer(world: World) -> None:
    world.receiver.by_root("grant.revoke", {"grant": world.grant}, world.now)
    world.pass_time()
    with pytest.raises(CapCertKeyMismatch):
        world.check(world.cert())
    world.check(world.ten_cert())


def test_one_compromised_guardian_changes_nothing(world: World) -> None:
    target = public_key_b64u(world.issuing.public_key())
    thief = world.issuer.guardians[0]
    for signers in ([thief], world.issuer.guardians[:2], [thief, PQ(), PQ()]):
        world.issuer.publish(world.issuer.record(reg.GUARDIANS, "key.revoke", {"public_key": target}, signers), world.now)
    repeated = world.issuer.record(reg.GUARDIANS, "key.revoke", {"public_key": target}, [thief])
    repeated["signatures"] *= 3
    world.issuer.publish(repeated, world.now)
    world.pass_time()
    world.check(world.cert())
    assert len(reg.replay(world.ledger.entries, world.issuer.id, world.docs).ignored) == 4


def test_forged_signatures_in_the_names_of_real_keys(world: World) -> None:
    evil = PQ()
    add = world.issuer.record(reg.ROOT, "key.add", {"key": reg.key_ref(evil)}, [PQ(), evil])
    add["signatures"][0] |= reg.key_ref(world.issuer.root)
    world.issuer.publish(add, world.now)
    body = {"public_key": public_key_b64u(world.issuing.public_key())}
    revoke = world.issuer.record(reg.GUARDIANS, "key.revoke", body, [PQ() for _ in range(3)])
    for item, guardian in zip(revoke["signatures"], world.issuer.guardians):
        item |= reg.key_ref(guardian)
    world.issuer.publish(revoke, world.now)
    altered = world.issuer.record(reg.ROOT, "cert.revoke", {"cert_id": "a"}, [world.issuer.root])
    world.issuer.publish({**altered, "body": {"cert_id": "b"}}, world.now)
    world.pass_time(DELAY)
    assert len(reg.replay(world.ledger.entries, world.issuer.id, world.docs).ignored) == 3
    with pytest.raises(CapCertKeyMismatch):
        world.check(world.cert(evil))
    world.check(world.cert())


def test_guardians_cannot_add_keys(world: World) -> None:
    evil = PQ()
    world.issuer.publish(
        world.issuer.record(reg.GUARDIANS, "key.add", {"key": reg.key_ref(evil)}, [*world.issuer.guardians, evil]), world.now
    )
    world.pass_time(2 * DELAY)
    with pytest.raises(CapCertKeyMismatch):
        world.check(world.cert(evil))


def test_stolen_root_is_replaced_before_its_additions_count(world: World) -> None:
    stolen, evil, evil2, fresh, later = world.issuer.root, PQ(), PQ(), PQ(), PQ()
    world.issuer.by_root("key.add", {"key": reg.key_ref(evil)}, world.now, evil)
    world.pass_time(DAY)
    world.issuer.by_guardians("root.rotate", {"root": reg.key_ref(fresh)}, world.now, fresh)
    # The thief cannot add or cancel while the change is pending.
    world.issuer.publish(world.issuer.record(reg.ROOT, "key.add", {"key": reg.key_ref(evil2)}, [stolen, evil2]), world.now)
    world.issuer.publish(world.issuer.record(reg.GUARDIANS, "root.cancel", {}, [stolen]), world.now)
    world.pass_time(DELAY)
    world.issuer.publish(world.issuer.record(reg.ROOT, "key.add", {"key": reg.key_ref(evil2)}, [stolen, evil2]), world.now)
    world.issuer.root = fresh
    world.issuer.by_root("key.add", {"key": reg.key_ref(later)}, world.now, later)
    world.pass_time(DELAY)
    for key in (evil, evil2):
        with pytest.raises(CapCertKeyMismatch):
            world.check(world.cert(key))
    world.check(world.cert())
    world.check(world.cert(later))


def test_broken_chain_key_cannot_forge_but_can_stall(world: World) -> None:
    """The writer key is classical. Assume a quantum computer has it."""
    evil = PQ()
    forged = world.issuer.record(reg.ROOT, "key.add", {"key": reg.key_ref(evil)}, [evil])
    world.issuer.publish(forged, world.now)
    world.issuer.publish({"junk": True}, world.now)
    world.pass_time(2 * DELAY)
    with pytest.raises(CapCertKeyMismatch):
        world.check(world.cert(evil))
    world.check(world.cert())
    world.issuer.publish({"withheld": True}, world.now, share=False)
    world.pass_time()
    with pytest.raises(AnchorCacheStale):
        world.check(world.cert())


def test_hidden_revocation_fails_closed(world: World) -> None:
    body = {"public_key": public_key_b64u(world.issuing.public_key())}
    doc = world.issuer.record(reg.GUARDIANS, "key.revoke", body, world.issuer.guardians[:3])
    digest = world.issuer.publish(doc, world.now, share=False)
    world.docs[digest] = {**doc, "kind": "cert.revoke"}  # a lying mirror
    world.pass_time()
    with pytest.raises(AnchorCacheStale):
        world.check(world.cert())
    world.docs[digest] = doc
    world.sync()
    with pytest.raises(CapCertRevoked):
        world.check(world.cert())


def test_one_lying_node_is_outvoted_and_rollback_is_refused(world: World) -> None:
    before = list(world.ledger.entries)
    world.issuer.by_guardians("key.revoke", {"public_key": public_key_b64u(world.issuing.public_key())}, world.now)
    world.now += timedelta(seconds=1)
    world.ledger.tick(world.now)
    good = list(world.ledger.entries)
    world.sync([before, good, good])
    with pytest.raises(CapCertRevoked):
        world.check(world.cert())
    with pytest.raises(reg.RollbackDetected):
        world.sync([before, before, before])
    with pytest.raises(reg.RegistryError):
        world.sync([[], [], good])
    with pytest.raises(CapCertRevoked):
        world.check(world.cert())


def test_rewritten_history_is_refused(world: World) -> None:
    entries = list(world.ledger.entries)
    fork = entries[:-1] + [reg.Entry(world.now + DAY, None, None, None, entries[-2].hash)]
    with pytest.raises(reg.RollbackDetected):
        world.sync([fork] * 3)
    cut = entries[:2] + entries[3:]  # drop an entry without fixing the links
    with pytest.raises(reg.RollbackDetected):
        world.sync([cut] * 3)


def test_new_verifier_notices_a_revocation_cut_out_of_history(world: World) -> None:
    world.issuer.by_guardians("key.revoke", {"public_key": public_key_b64u(world.issuing.public_key())}, world.now)
    world.now += timedelta(hours=1)
    world.ledger.tick(world.now)
    cut = [entry for entry in world.ledger.entries[:-2]] + world.ledger.entries[-1:]
    world.backend = reg.SyncedRegistryBackend(
        "proto", party=world.receiver.id, own_key=public_key_b64u(world.receiver.root.public_key()),
        nodes=3, quorum=2, max_age=timedelta(minutes=10),
    )
    world.sync([cut] * 3)
    with pytest.raises(AnchorCacheStale):
        world.check(world.cert())


def test_withheld_blocks_go_stale(world: World) -> None:
    world.now += timedelta(minutes=11)
    with pytest.raises(AnchorCacheStale):
        world.check(world.cert())


def test_party_cannot_revoke_or_claim_what_belongs_to_another(world: World) -> None:
    rogue_key = PQ()
    rogue = world.party([rogue_key])
    world.trust(rogue)
    world.pass_time(DELAY)
    cert, victim = world.cert(), reg.key_ref(world.issuing)
    world.check(world.cert(rogue_key, rogue))
    rogue.by_root("cert.revoke", {"cert_id": cert["cert_id"]}, world.now)
    rogue.by_root("key.revoke", {"public_key": victim["public_key"]}, world.now)
    ten = reg.key_ref(world.ten_key)
    for claimed in (victim, ten):  # no proof of possession
        rogue.publish(rogue.record(reg.ROOT, "key.add", {"key": claimed}, [rogue.root]), world.now)
    world.pass_time(DELAY)
    world.check(cert)
    world.check(world.ten_cert())
    with pytest.raises(CaarError):
        world.check(world.cert(rogue_key, issuer_id=world.issuer.id))


def test_records_cannot_be_replayed_or_moved(world: World) -> None:
    doc = world.docs[world.grant]
    other = world.party()
    other.publish(doc, world.now)
    world.receiver.by_root("grant.revoke", {"grant": world.grant}, world.now)
    world.receiver.publish(doc, world.now)
    world.pass_time(DELAY)
    assert not reg.replay(world.ledger.entries, other.id, world.docs).grants
    with pytest.raises(CapCertKeyMismatch):
        world.check(world.cert())


def test_party_ids_cannot_be_squatted_and_roots_must_be_post_quantum(world: World) -> None:
    doc = reg.inception(root=PQ(), guardians=[reg.key_ref(PQ()) for _ in range(3)], threshold=2, delay_seconds=7200)
    digest = reg.json_digest(doc)
    assert reg.party_id_for(digest, ["mine"]) != reg.party_id_for(digest, ["squatter"])

    def started(doc):
        digest = reg.json_digest(doc)
        party = world.ledger.open(digest, ["w"], world.now)
        return reg.replay(world.ledger.entries, party, {digest: doc})

    good = dict(root=PQ(), guardians=[reg.key_ref(PQ()) for _ in range(3)], threshold=2, delay_seconds=7200)
    assert started(reg.inception(**good)) is not None
    guardian = reg.key_ref(PQ())
    for bad in (
        {"root": generate_private_key()},
        {"guardians": [reg.key_ref(generate_private_key()) for _ in range(3)]},
        {"threshold": 1},
        {"threshold": 4},
        {"delay_seconds": 0},
        {"guardians": [guardian] * 3},
    ):
        assert started(reg.inception(**{**good, **bad})) is None


def test_fallback_to_ten_and_require_all(world: World) -> None:
    both = RequireAll(frozenset({"ten", "chain:proto"}))
    world.now += timedelta(minutes=11)  # the chain goes quiet
    world.check(world.ten_cert())
    registry = TrustAnchorRegistry([world.ten, world.backend], policy=both)
    registry.enforce_coverage({"ten", "chain:proto"}, "ledger_balance")
    for alone in ("ten", "chain:proto"):
        with pytest.raises(AnchorNotAccepted):
            registry.enforce_coverage({alone}, "ledger_balance")


def test_certificate_without_a_key_id(world: World) -> None:
    world.check(world.cert(issuer_key_id=None))
    new = PQ()
    world.issuer.by_root("key.add", {"key": reg.key_ref(new)}, world.now, new)
    world.pass_time(DELAY)
    with pytest.raises(CapCertKeyMismatch):  # two keys and no hint: refuse, do not guess
        world.check(world.cert(new, issuer_key_id=None))
    with pytest.raises(CaarError):  # a wrong hint cannot borrow another key's trust
        world.check(world.cert(PQ(), issuer_key_id=reg.key_id(reg.key_ref(new)["public_key"])))


def test_bad_sync_settings_are_refused() -> None:
    for nodes, quorum in ((4, 2), (1, 0), (3, 4)):
        with pytest.raises(CaarError):
            reg.SyncedRegistryBackend("p", party="x", own_key="k", nodes=nodes, quorum=quorum, max_age=DAY)
