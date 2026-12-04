"""Presentation bundles and the verified-artifact cache (``caar.present/v1``).

A v1 hop names its CapCerts and its parent hop by SHA-256 digest. The
artifacts themselves travel separately, in a *presentation*::

    {"v": "caar.present/v1", "capcerts": [<CapCert>, ...], "hops": ["<token>", ...]}

A presentation is unsigned. Every item is self-authenticating: a CapCert is
signed by its issuer and is looked up only by the digest of its own JCS bytes;
a hop token is signed by its CapCert subject and is looked up only by the
digest of its own ASCII bytes. Swapping an item changes its digest, so it can
never answer for another reference.

``ArtifactCache`` holds artifacts that already verified, keyed by computed
digest, so a warm server needs only the ``X-CAAR-Hop`` token. It stores the
canonical bytes and parses a fresh copy on every read, so a caller cannot
mutate a cached object. Entries are bounded by count, by bytes per artifact,
and by a TTL that never outlives the artifact (CapCert ``not_after``, hop
``exp``). A cache hit is not a verification result: the verifier re-checks
every CapCert (issuer signature, lifetime, revocation, policy) and every hop
signature on each use.
"""

from __future__ import annotations

import json
import threading
from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any, Iterable

from caar_mcp.canonical import canonicalize, sha256_b64u
from caar_mcp.errors import Malformed
from caar_mcp.keys import b64u_decode, b64u_encode
from caar_mcp.timeutil import ensure_utc

PRESENT_VERSION = "caar.present/v1"
PRESENT_HEADER = "X-CAAR-Present"
MAX_TOKEN_CHARS = 32768
MAX_CAPCERT_BYTES = 65536
MAX_PRESENT_CAPCERTS = 16
MAX_PRESENT_HOPS = 8
MAX_PRESENT_BYTES = MAX_PRESENT_CAPCERTS * MAX_CAPCERT_BYTES
_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")

KIND_CAPCERT = "capcert"
KIND_HOP = "hop"


def capcert_digest(cert: dict[str, Any]) -> str:
    """Unpadded base64url SHA-256 of the JCS bytes of the whole CapCert, signature included."""
    if not isinstance(cert, dict):
        raise Malformed("CapCert must be an object")
    return sha256_b64u(canonicalize(cert))


def token_digest(token: str) -> str:
    """Unpadded base64url SHA-256 of the ASCII bytes of a hop token."""
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS or not set(token) <= _TOKEN_CHARS:
        raise Malformed("hop token must be ASCII base64url segments")
    return sha256_b64u(token.encode("ascii"))


def ref(kind: str, digest: str) -> str:
    return f"{kind}:{digest}"


class Presentation:
    """Parsed presentation, indexed by computed digest."""

    def __init__(self, capcerts: dict[str, bytes] | None = None, hops: dict[str, str] | None = None) -> None:
        self.capcerts: dict[str, bytes] = dict(capcerts or {})
        self.hops: dict[str, str] = dict(hops or {})

    def capcert(self, digest: str) -> dict[str, Any] | None:
        raw = self.capcerts.get(digest)
        return None if raw is None else json.loads(raw)

    def hop(self, digest: str) -> str | None:
        return self.hops.get(digest)

    def to_json(self) -> dict[str, Any]:
        body: dict[str, Any] = {"v": PRESENT_VERSION}
        if self.capcerts:
            body["capcerts"] = [json.loads(raw) for raw in self.capcerts.values()]
        if self.hops:
            body["hops"] = list(self.hops.values())
        return body

    def __bool__(self) -> bool:
        return bool(self.capcerts or self.hops)


def build_presentation(
    capcerts: Iterable[dict[str, Any]] = (),
    hops: Iterable[str] = (),
) -> dict[str, Any]:
    """Wire presentation for ``capcerts`` and parent ``hops``. Duplicates are dropped."""
    certs: dict[str, bytes] = {}
    for cert in capcerts:
        raw = canonicalize(cert)
        if len(raw) > MAX_CAPCERT_BYTES:
            raise Malformed("CapCert exceeds the presentation size limit")
        certs.setdefault(sha256_b64u(raw), raw)
    tokens: dict[str, str] = {}
    for token in hops:
        tokens.setdefault(token_digest(token), token)
    if len(certs) > MAX_PRESENT_CAPCERTS or len(tokens) > MAX_PRESENT_HOPS:
        raise Malformed("presentation carries too many artifacts")
    return Presentation(certs, tokens).to_json()


def parse_presentation(value: object) -> Presentation:
    """Strictly parse a wire presentation and index it by computed digest."""
    if value is None:
        return Presentation()
    if isinstance(value, Presentation):
        return value
    if not isinstance(value, dict):
        raise Malformed("presentation must be an object")
    if value.get("v") != PRESENT_VERSION:
        raise Malformed("unsupported presentation version")
    unknown = set(value) - {"v", "capcerts", "hops"}
    if unknown:
        raise Malformed(f"presentation has unknown fields: {', '.join(sorted(unknown))}")
    raw_certs = value.get("capcerts", [])
    raw_hops = value.get("hops", [])
    if not isinstance(raw_certs, list) or not isinstance(raw_hops, list):
        raise Malformed("presentation capcerts and hops must be lists")
    if len(raw_certs) > MAX_PRESENT_CAPCERTS or len(raw_hops) > MAX_PRESENT_HOPS:
        raise Malformed("presentation carries too many artifacts")
    certs: dict[str, bytes] = {}
    for cert in raw_certs:
        if not isinstance(cert, dict):
            raise Malformed("presentation capcerts must be objects")
        raw = canonicalize(cert)
        if len(raw) > MAX_CAPCERT_BYTES:
            raise Malformed("CapCert exceeds the presentation size limit")
        certs[sha256_b64u(raw)] = raw
    tokens: dict[str, str] = {}
    for token in raw_hops:
        tokens[token_digest(token)] = token
    return Presentation(certs, tokens)


def encode_present_header(presentation: dict[str, Any]) -> str:
    """``X-CAAR-Present`` value: unpadded base64url of the JCS presentation."""
    parse_presentation(presentation)
    return b64u_encode(canonicalize(presentation))


def decode_present_header(header: str) -> dict[str, Any]:
    if not isinstance(header, str) or len(header) > (MAX_PRESENT_BYTES * 4) // 3 + 4:
        raise Malformed("X-CAAR-Present is too large")
    raw = b64u_decode(header, what=PRESENT_HEADER)
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise Malformed("X-CAAR-Present is not JSON") from exc
    if not isinstance(value, dict) or canonicalize(value) != raw:
        raise Malformed("X-CAAR-Present is not RFC 8785 JSON")
    parse_presentation(value)
    return value


class ArtifactCache:
    """Bounded LRU of verified CapCerts and hop tokens, keyed by computed digest.

    Only the verifier inserts, and only after the artifact verified. Use one
    instance per trust configuration. For several replicas, implement the same
    four methods over a shared store, which must also key by computed digest.
    """

    def __init__(
        self,
        *,
        max_entries: int = 1024,
        max_artifact_bytes: int = MAX_CAPCERT_BYTES,
        max_ttl: timedelta = timedelta(hours=1),
    ) -> None:
        if not isinstance(max_entries, int) or max_entries < 1:
            raise Malformed("max_entries must be a positive integer")
        if not isinstance(max_artifact_bytes, int) or max_artifact_bytes < 1:
            raise Malformed("max_artifact_bytes must be a positive integer")
        if not isinstance(max_ttl, timedelta) or max_ttl <= timedelta(0):
            raise Malformed("max_ttl must be a positive timedelta")
        self.max_entries = max_entries
        self.max_artifact_bytes = max_artifact_bytes
        self.max_ttl = max_ttl
        self._lock = threading.Lock()
        self._entries: dict[str, OrderedDict[str, tuple[bytes, datetime]]] = {
            KIND_CAPCERT: OrderedDict(),
            KIND_HOP: OrderedDict(),
        }

    def _get(self, kind: str, digest: str, now: datetime) -> bytes | None:
        now = ensure_utc(now, what="now")
        with self._lock:
            table = self._entries[kind]
            entry = table.get(digest)
            if entry is None:
                return None
            raw, expires = entry
            if now >= expires:
                del table[digest]
                return None
            table.move_to_end(digest)
            return raw

    def _put(self, kind: str, digest: str, raw: bytes, *, expires_at: datetime, now: datetime) -> bool:
        now = ensure_utc(now, what="now")
        expires_at = min(ensure_utc(expires_at, what="expires_at"), now + self.max_ttl)
        if len(raw) > self.max_artifact_bytes or expires_at <= now:
            return False
        if sha256_b64u(raw) != digest:
            raise Malformed("artifact digest does not match its bytes")
        with self._lock:
            table = self._entries[kind]
            table[digest] = (raw, expires_at)
            table.move_to_end(digest)
            while len(table) > self.max_entries:
                table.popitem(last=False)
        return True

    def get_capcert(self, digest: str, now: datetime) -> dict[str, Any] | None:
        raw = self._get(KIND_CAPCERT, digest, now)
        return None if raw is None else json.loads(raw)

    def get_hop(self, digest: str, now: datetime) -> str | None:
        raw = self._get(KIND_HOP, digest, now)
        return None if raw is None else raw.decode("ascii")

    def put_capcert(self, cert: dict[str, Any], *, expires_at: datetime, now: datetime) -> bool:
        raw = canonicalize(cert)
        return self._put(KIND_CAPCERT, sha256_b64u(raw), raw, expires_at=expires_at, now=now)

    def put_hop(self, token: str, *, expires_at: datetime, now: datetime) -> bool:
        return self._put(KIND_HOP, token_digest(token), token.encode("ascii"), expires_at=expires_at, now=now)

    def __len__(self) -> int:
        with self._lock:
            return sum(len(table) for table in self._entries.values())

    def clear(self) -> None:
        with self._lock:
            for table in self._entries.values():
                table.clear()
