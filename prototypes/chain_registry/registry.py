"""Prototype: a CAAR registry that no single party controls.

Not part of the ``caar_mcp`` package and not production code. ``Ledger`` is an
in-memory simulation. Nothing here talks to a real chain.

* Each party has its own post-quantum root, chosen in one inception record.
  The party id is a hash of that record, so nobody assigns or approves ids.
* The ledger orders 32-byte digests and nothing else. Documents travel through
  any mirror, and every verifier checks their signatures itself. Breaking the
  ledger's own (classical) keys therefore lets nobody forge a record.
* Additions wait for the party's delay. Revocations take effect at once.
* A threshold of guardians can revoke, and can replace a stolen root.
* Verifiers sync in the background. A call never waits for the ledger.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Mapping, Sequence

from caar_mcp import CachedGrant, CachedIssuer, CachedRegistryBackend, public_key_b64u
from caar_mcp.canonical import canonicalize, json_digest, sha256_b64u
from caar_mcp.errors import AnchorCacheStale, CapCertKeyMismatch, CapCertRevoked, Malformed
from caar_mcp.keys import SUPPORTED_ALGS, load_public_key, sign_bytes, verify_bytes
from caar_mcp.pq import ALG_MLDSA65, ALG_MLDSA65_ED25519
from caar_mcp.signer import as_signer

VERSION = "caar.registry-record/v1"
PREFIX = b"caar.registry-record/v1\n"
POST_PREFIX = b"caar.registry-post/v1\n"
CONTROL_ALGS = frozenset({ALG_MLDSA65, ALG_MLDSA65_ED25519})
ROOT, GUARDIANS = "root", "guardians"
ADDS = frozenset({"key.add", "grant.add"})
REVOKES = frozenset({"key.revoke", "grant.revoke", "cert.revoke"})
MIN_DELAY = 3600
EPOCH = 1


class RegistryError(Exception):
    """A record, ledger view, or request broke a registry rule."""


class RollbackDetected(RegistryError):
    """The ledger view is shorter than, or conflicts with, one already seen."""


# --- records -----------------------------------------------------------------


def key_ref(key: object) -> dict[str, str]:
    signer = as_signer(key)
    return {"alg": signer.alg, "public_key": public_key_b64u(signer.public_key())}


def key_id(public_key: str) -> str:
    """Put this in a CapCert's ``issuer_key_id`` so verifiers can pick among an issuer's keys."""
    return sha256_b64u(public_key.encode("ascii"))[:16]


def make_record(
    *, party: str | None, lane: str, seq: int, prev: str | None, kind: str, body: Mapping[str, Any], signers: Sequence[object]
) -> dict[str, Any]:
    doc = {"v": VERSION, "party": party, "lane": lane, "seq": seq, "prev": prev, "kind": kind, "body": dict(body)}
    payload = PREFIX + canonicalize(doc)
    return {**doc, "signatures": [{**key_ref(key), "signature": sign_bytes(key, payload)} for key in signers]}


def inception(
    *, root: object, guardians: Sequence[Mapping[str, str]], threshold: int, delay_seconds: int, issuer_keys: Sequence[object] = ()
) -> dict[str, Any]:
    """The one ceremony. The root and every initial issuing key sign it."""
    body = {
        "root": key_ref(root),
        "guardians": [dict(item) for item in guardians],
        "threshold": threshold,
        "delay_seconds": delay_seconds,
        "issuer_keys": [key_ref(key) for key in issuer_keys],
    }
    return make_record(party=None, lane=ROOT, seq=0, prev=None, kind="inception", body=body, signers=[root, *issuer_keys])


def _check_ref(value: object, algs: frozenset[str]) -> str:
    if not isinstance(value, Mapping) or set(value) != {"alg", "public_key"}:
        raise RegistryError("key must be {alg, public_key}")
    if value["alg"] not in algs:
        raise RegistryError("key algorithm is not allowed here")
    key = load_public_key(value["public_key"], alg=value["alg"])
    if public_key_b64u(key) != value["public_key"]:
        raise RegistryError("public key is not canonical")
    return str(value["public_key"])


def _signers(doc: Mapping[str, Any]) -> set[str]:
    """Public keys whose signatures verify. Any bad signature rejects the record."""
    payload = PREFIX + canonicalize({k: v for k, v in doc.items() if k != "signatures"})
    found: set[str] = set()
    signatures = doc["signatures"]
    if not isinstance(signatures, list) or not 1 <= len(signatures) <= 16:
        raise RegistryError("record needs 1-16 signatures")
    for item in signatures:
        if not isinstance(item, Mapping) or set(item) != {"alg", "public_key", "signature"}:
            raise RegistryError("signature entry has missing or unknown fields")
        key = _check_ref({"alg": item["alg"], "public_key": item["public_key"]}, frozenset(SUPPORTED_ALGS))
        if key in found:
            raise RegistryError("record repeats a signer")
        verify_bytes(load_public_key(key, alg=item["alg"]), item["signature"], payload, kind="root")
        found.add(key)
    return found


def _shape(doc: object) -> Mapping[str, Any]:
    fields = {"v", "party", "lane", "seq", "prev", "kind", "body", "signatures"}
    if not isinstance(doc, Mapping) or set(doc) != fields or doc["v"] != VERSION:
        raise RegistryError("record has missing or unknown fields")
    if not isinstance(doc["body"], Mapping) or type(doc["seq"]) is not int:
        raise RegistryError("record body or seq is malformed")
    return doc


def _body(doc: Mapping[str, Any], *names: str) -> list[Any]:
    if set(doc["body"]) != set(names):
        raise RegistryError("record body has missing or unknown fields")
    return [doc["body"][name] for name in names]


# --- simulated ledger ----------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    time: datetime
    party: str | None  # None is an empty block
    digest: str | None
    writers: tuple[str, ...] | None  # set only when a party opens its log
    prev: str

    @property
    def hash(self) -> str:
        return json_digest([self.time.isoformat(), self.party, self.digest, list(self.writers or ()), self.prev])


def entry_to_wire(entry: Entry) -> dict[str, Any]:
    """The published form, as ``witness.py`` reads it."""
    writers = None if entry.writers is None else list(entry.writers)
    return {"time": entry.time.isoformat(), "party": entry.party, "digest": entry.digest, "writers": writers, "prev": entry.prev}


def entry_from_wire(value: Mapping[str, Any]) -> Entry:
    writers = None if value["writers"] is None else tuple(value["writers"])
    return Entry(datetime.fromisoformat(value["time"]), value["party"], value["digest"], writers, value["prev"])


def party_id_for(inception_digest: str, writers: Sequence[str]) -> str:
    """Self-certifying id. Opening a log with other writers gives another id."""
    return "party-" + json_digest([inception_digest, sorted(writers)])


class Ledger:
    """Stand-in for an on-chain program. Writer keys are classical on purpose."""

    def __init__(self) -> None:
        self.entries: list[Entry] = []
        self._writers: dict[str, frozenset[str]] = {}
        self._counts: dict[str, int] = {}

    def _append(self, now: datetime, party: str | None, digest: str | None, writers: tuple[str, ...] | None = None) -> None:
        if self.entries and now < self.entries[-1].time:
            raise RegistryError("ledger time cannot go backwards")
        self.entries.append(Entry(now, party, digest, writers, self.entries[-1].hash if self.entries else ""))

    def tick(self, now: datetime) -> None:
        """An empty block. Real chains produce these continuously."""
        self._append(now, None, None)

    def open(self, inception_digest: str, writers: Sequence[str], now: datetime) -> str:
        party = party_id_for(inception_digest, writers)
        if party in self._writers:
            raise RegistryError("party already exists")
        self._append(now, party, inception_digest, tuple(sorted(writers)))
        self._writers[party], self._counts[party] = frozenset(writers), 0
        return party

    def post(self, party: str, digest: str, writer: object, now: datetime, signature: str | None = None) -> None:
        payload = self.post_payload(party, digest)
        public = public_key_b64u(as_signer(writer).public_key())
        if public not in self._writers.get(party, ()):
            raise RegistryError("not a writer of this party's log")
        verify_bytes(load_public_key(public), signature or sign_bytes(writer, payload), payload, kind="root")
        self._append(now, party, digest)
        self._counts[party] += 1

    def post_payload(self, party: str, digest: str) -> bytes:
        return POST_PREFIX + canonicalize([party, digest, self._counts.get(party, 0)])


# --- replay ----------------------------------------------------------------------


@dataclass
class PartyState:
    party: str
    root: str
    guardians: frozenset[str]
    threshold: int
    delay: timedelta
    keys: dict[str, datetime] = field(default_factory=dict)  # public key -> effective from
    grants: dict[str, tuple[datetime, Mapping[str, Any]]] = field(default_factory=dict)
    revoked_keys: set[str] = field(default_factory=set)
    revoked_certs: set[str] = field(default_factory=set)
    rotation: tuple[datetime, str] | None = None
    heads: dict[str, tuple[int, str | None]] = field(default_factory=dict)
    ignored: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    def settle(self, now: datetime) -> None:
        if self.rotation is not None and now >= self.rotation[0]:
            self.root, self.rotation = self.rotation[1], None

    def apply(self, doc: Mapping[str, Any], digest: str, now: datetime) -> None:
        lane, kind = doc["lane"], doc["kind"]
        if doc["party"] != self.party or lane not in (ROOT, GUARDIANS):
            raise RegistryError("record is for another party or lane")
        # Each lane has its own sequence, so a stolen root cannot hold up the guardians.
        seq, head = self.heads[lane]
        if doc["seq"] != seq + 1 or doc["prev"] != head:
            raise RegistryError("record does not follow the lane's last record")
        signers = _signers(doc)
        if lane == ROOT:
            allowed = self.root in signers and kind in ADDS | REVOKES
        else:
            allowed = len(signers & self.guardians) >= self.threshold and kind in REVOKES | {"root.rotate", "root.cancel"}
        if not allowed:
            raise RegistryError("record is not signed by enough of the right keys")
        self._change(doc, digest, signers, now)
        self.heads[lane] = (doc["seq"], digest)

    def _change(self, doc: Mapping[str, Any], digest: str, signers: set[str], now: datetime) -> None:
        kind = doc["kind"]
        if kind in ADDS and self.rotation is not None:
            raise RegistryError("additions are frozen while the root is being replaced")
        if kind == "key.add":
            (ref,) = _body(doc, "key")
            key = _check_ref(ref, frozenset(SUPPORTED_ALGS))
            # Proof of possession: nobody can claim another party's key.
            if key not in signers or key in self.keys or key in self.revoked_keys:
                raise RegistryError("new key must sign, and must not have been used before")
            self.keys[key] = now + self.delay
        elif kind == "grant.add":
            names = ("issuer_party", "subject_id", "subject_public_key", "role", "scopes", "tools")
            _body(doc, *names)
            _cached_grant(doc["body"], doc["body"]["subject_public_key"])
            self.grants[digest] = (now + self.delay, doc["body"])
        elif kind == "key.revoke":
            (key,) = _body(doc, "public_key")
            if not isinstance(key, str):
                raise RegistryError("public_key must be a string")
            self.keys.pop(key, None)
            self.revoked_keys.add(key)
        elif kind == "grant.revoke":
            (grant,) = _body(doc, "grant")
            if not isinstance(grant, str) or self.grants.pop(grant, None) is None:
                raise RegistryError("no such grant")
        elif kind == "cert.revoke":
            (cert_id,) = _body(doc, "cert_id")
            if not isinstance(cert_id, str) or not cert_id:
                raise RegistryError("cert_id must be a string")
            self.revoked_certs.add(cert_id)
        elif kind == "root.rotate":
            (ref,) = _body(doc, "root")
            new = _check_ref(ref, CONTROL_ALGS)
            if new not in signers or new == self.root or new in self.guardians or self.rotation is not None:
                raise RegistryError("new root must sign, be new, and be the only pending rotation")
            self.rotation = (now + self.delay, new)
            # Drop additions still waiting: the thief may have made them.
            self.keys = {k: at for k, at in self.keys.items() if at <= now}
            self.grants = {k: v for k, v in self.grants.items() if v[0] <= now}
        else:  # root.cancel
            _body(doc)
            if self.rotation is None:
                raise RegistryError("no rotation is pending")
            self.rotation = None


def _start(party: str, doc: Mapping[str, Any], digest: str, now: datetime) -> PartyState:
    if doc["kind"] != "inception" or doc["lane"] != ROOT or doc["seq"] != 0 or doc["party"] is not None or doc["prev"] is not None:
        raise RegistryError("log does not start with an inception record")
    root_ref, guardian_refs, threshold, delay, key_refs = _body(
        doc, "root", "guardians", "threshold", "delay_seconds", "issuer_keys"
    )
    root = _check_ref(root_ref, CONTROL_ALGS)
    guardians = [_check_ref(item, CONTROL_ALGS) for item in guardian_refs]
    keys = [_check_ref(item, frozenset(SUPPORTED_ALGS)) for item in key_refs]
    if len(set(guardians)) != len(guardians) or root in guardians:
        raise RegistryError("guardians must be distinct and must not include the root")
    if type(threshold) is not int or not 2 <= threshold <= len(guardians):
        raise RegistryError("threshold must be at least 2 and at most the number of guardians")
    if type(delay) is not int or not MIN_DELAY <= delay <= 90 * 86_400:
        raise RegistryError("delay_seconds is out of range")
    if not {root, *keys} <= _signers(doc):
        raise RegistryError("the root and every issuing key must sign the inception")
    state = PartyState(party, root, frozenset(guardians), threshold, timedelta(seconds=delay))
    state.keys = {key: now for key in keys}
    state.heads = {ROOT: (0, digest), GUARDIANS: (0, digest)}
    return state


def _fetch(documents: Mapping[str, Any], digest: str) -> Any:
    """A document that matches its digest. Mirrors are not trusted."""
    doc = documents.get(digest)
    try:
        return doc if doc is not None and json_digest(doc) == digest else None
    except Exception:
        return None


def replay(entries: Sequence[Entry], party: str, documents: Mapping[str, Any]) -> PartyState | None:
    """State of one party at the last entry, or ``None`` if it never validly started."""
    state: PartyState | None = None
    for entry in entries:
        if state is not None:
            state.settle(entry.time)
        if entry.party != party or entry.digest is None:
            continue
        doc = _fetch(documents, entry.digest)
        if doc is None:
            if state is None:
                return None
            # It could be a revocation, so the party is not trusted until it turns up.
            state.missing.append(entry.digest)
            continue
        try:
            doc = _shape(doc)
            if state is None:
                if party != party_id_for(entry.digest, entry.writers or ()):
                    return None
                state = _start(party, doc, entry.digest, entry.time)
            else:
                state.apply(doc, entry.digest, entry.time)
        except Exception:  # any malformed document is skipped, identically by every verifier
            if state is None:
                return None
            state.ignored.append(entry.digest)
    return state


# --- verifier side ---------------------------------------------------------------


def _cached_grant(body: Mapping[str, Any], issuer_key: str) -> CachedGrant:
    return CachedGrant(
        issuer_key, body["subject_id"], body["subject_public_key"], body["role"], frozenset(body["scopes"]), frozenset(body["tools"])
    )


class SyncedRegistryBackend:
    """A ``caar_mcp`` trust-anchor backend fed by ledger views.

    ``party`` is the verifier's own party: only its grants count. ``quorum``
    must be a majority of the nodes asked. ``max_age`` is how old the newest
    agreed block may be before every chain certificate is refused.
    """

    kind = "chain"

    def __init__(self, registry_id: str, *, party: str, own_key: str, nodes: int, quorum: int, max_age: timedelta) -> None:
        if not 0 < quorum <= nodes or 2 * quorum <= nodes:
            raise Malformed("quorum must be a majority of the nodes")
        self.anchor_id = f"chain:{registry_id}"
        self.party, self._own_key = party, own_key
        self._nodes, self._quorum, self._max_age, self._registry_id = nodes, quorum, max_age, registry_id
        self._seen: tuple[int, str] = (0, "")
        self._synced_at: datetime | None = None
        self._live: dict[str, CachedRegistryBackend] = {}
        self._known: dict[str, str] = {}
        self._revoked: frozenset[tuple[str, str]] = frozenset()
        self._blocked: frozenset[str] = frozenset()

    def _agreed(self, views: Sequence[Sequence[Entry]]) -> list[Entry]:
        if len(views) != self._nodes:
            raise RegistryError("wrong number of node views")
        chained: list[list[Entry]] = []
        for view in views:
            good: list[Entry] = []
            for entry in view:
                if entry.prev != (good[-1].hash if good else "") or (good and entry.time < good[-1].time):
                    break
                good.append(entry)
            chained.append(good)
        for height in range(max((len(view) for view in chained), default=0), 0, -1):
            at = [view for view in chained if len(view) >= height]
            for view in at:
                if sum(other[height - 1].hash == view[height - 1].hash for other in at) >= self._quorum:
                    return view[:height]
        raise RegistryError("no quorum of nodes agrees on a ledger")

    def sync(self, views: Sequence[Sequence[Entry]], documents: Mapping[str, Any], *, as_of: datetime | None = None) -> None:
        """Replace the cache. On any error the old cache stays and goes stale by itself.

        ``as_of`` is when a quorum of witnesses last vouched for the view. Without
        it the newest entry's own time counts.
        """
        entries = self._agreed(views)
        if as_of is not None and any(len(view) != len(entries) for view in views):
            raise RegistryError("part of the witnessed log would be dropped")
        height, head = self._seen
        if len(entries) < height or (height and entries[height - 1].hash != head):
            raise RollbackDetected("ledger view conflicts with one already seen")
        own = replay(entries, self.party, documents)
        if own is None:
            raise RegistryError("this verifier's own party is not on the ledger")
        now = entries[-1].time if as_of is None else max(as_of, entries[-1].time)
        bodies = [body for at, body in own.grants.values() if at <= now]
        live: dict[str, CachedRegistryBackend] = {}
        known: dict[str, str] = {}
        revoked: set[tuple[str, str]] = set()
        blocked: set[str] = set()
        for issuer in {body["issuer_party"] for body in bodies}:
            state = replay(entries, issuer, documents)
            if state is None or state.missing or own.missing:
                blocked.add(issuer)
                continue
            revoked |= {(issuer, key) for key in state.revoked_keys}
            for key in (k for k, at in state.keys.items() if at <= now):
                known[key] = issuer
                # One cache per key, so an issuer's revocations reach only its own certificates.
                live[key] = CachedRegistryBackend(
                    self._registry_id,
                    issuers=[CachedIssuer(issuer, key, EPOCH)],
                    grants=[_cached_grant(body, key) for body in bodies if body["issuer_party"] == issuer],
                    synced_at=now,
                    max_age=self._max_age,
                    revoked=state.revoked_certs,
                )
        self._seen = (len(entries), entries[-1].hash)
        self._synced_at, self._live, self._known = now, live, known
        self._revoked, self._blocked = frozenset(revoked), frozenset(blocked)

    def issuer_keys(self) -> frozenset[str]:
        # The registry rejects a backend with no keys, which would also stop the
        # fallback anchor. The verifier's own root never issues certificates.
        return frozenset(self._live) or frozenset({self._own_key})

    def trust(self, *, issuer_public_key: str | None, now: datetime, cert: Mapping[str, Any], **query: Any) -> str:
        if self._synced_at is None or now < self._synced_at or now - self._synced_at > self._max_age:
            raise AnchorCacheStale("registry cache is missing or too old")
        issuer = cert.get("issuer_id")
        if issuer in self._blocked:
            raise AnchorCacheStale("a record from this issuer or verifier is missing")
        key = cert.get("issuer_public_key") or issuer_public_key
        if key is None:
            # The key id is only a hint. The signature must still verify under the chosen key.
            mine = {k for k, party in self._known.items() if party == issuer} | {k for p, k in self._revoked if p == issuer}
            hint = cert.get("issuer_key_id")
            matches = [k for k in mine if hint is None or key_id(k) == hint]
            key = matches[0] if len(matches) == 1 else None
        if (issuer, key) in self._revoked:
            raise CapCertRevoked("issuing key is revoked")
        if key not in self._live:
            raise CapCertKeyMismatch("issuer is not trusted by this verifier")
        return self._live[key].trust(issuer_public_key=issuer_public_key, now=now, cert=cert, **query)


# --- writing side ------------------------------------------------------------------


class Party:
    """Convenience for tests and the demo. Holds keys a real party would keep apart."""

    def __init__(
        self, ledger: Ledger, documents: dict[str, Any], *, root: object, guardians: Sequence[object], threshold: int,
        delay: timedelta, writer: object, now: datetime, issuer_keys: Sequence[object] = (),
    ) -> None:
        self.ledger, self.documents, self.root, self.guardians, self.writer = ledger, documents, root, list(guardians), writer
        self.threshold = threshold
        doc = inception(
            root=root, guardians=[key_ref(g) for g in guardians], threshold=threshold,
            delay_seconds=int(delay.total_seconds()), issuer_keys=issuer_keys,
        )
        digest = json_digest(doc)
        documents[digest] = doc
        self.id = ledger.open(digest, [public_key_b64u(as_signer(writer).public_key())], now)
        self.heads: dict[str, tuple[int, str]] = {ROOT: (0, digest), GUARDIANS: (0, digest)}

    def record(self, lane: str, kind: str, body: Mapping[str, Any], signers: Sequence[object]) -> dict[str, Any]:
        seq, prev = self.heads[lane]
        return make_record(party=self.id, lane=lane, seq=seq + 1, prev=prev, kind=kind, body=body, signers=signers)

    def publish(self, doc: Mapping[str, Any], now: datetime, *, share: bool = True) -> str:
        digest = json_digest(doc)
        if share:
            self.documents[digest] = doc
        self.ledger.post(self.id, digest, self.writer, now)
        return digest

    def by_root(self, kind: str, body: Mapping[str, Any], now: datetime, *also: object) -> str:
        digest = self.publish(self.record(ROOT, kind, body, [self.root, *also]), now)
        self.heads[ROOT] = (self.heads[ROOT][0] + 1, digest)
        return digest

    def by_guardians(self, kind: str, body: Mapping[str, Any], now: datetime, *also: object) -> str:
        digest = self.publish(self.record(GUARDIANS, kind, body, [*self.guardians[: self.threshold], *also]), now)
        self.heads[GUARDIANS] = (self.heads[GUARDIANS][0] + 1, digest)
        return digest


def document_size(doc: Mapping[str, Any]) -> int:
    return len(canonicalize(doc))


__all__ = [name for name in dir() if not name.startswith("_") and name != "annotations"]
