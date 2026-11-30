"""Trust-anchor backends.

A verifier does not hard-code a single issuer. It asks a backend whether that
issuer is trusted for a CapCert (issuer key, subject, role, scopes, time) and
raises the existing typed errors when it is not. ``TenTrustBackend`` wraps
today's ``TrustAnchor`` and preserves its checks. ``CachedRegistryBackend`` is
an in-memory test double of a synced registry cache: it applies a max-age
limit and fails closed past it. It does not talk to a chain.

The acceptance policy is separate from the backend. The default is
accept-ten-only, which is today's behavior. A server may instead accept any
anchor in a set, or require a call to be backed by every anchor in a set.
A tool may override the server policy.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Protocol

from caar_mcp.errors import (
    AnchorCacheStale,
    AnchorKeyConflict,
    AnchorNotAccepted,
    CapCertEpochMismatch,
    CapCertKeyMismatch,
    CapCertRevoked,
    Malformed,
    RoleViolation,
    ScopeViolation,
)
from caar_mcp.keys import load_public_key, public_key_b64u, same_public_key
from caar_mcp.timeutil import ensure_utc

ANCHOR_TEN = "ten"
CHAIN_PREFIX = "chain:"
_CHAIN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def parse_anchor_id(value: object) -> str:
    """Return a canonical anchor id, or raise ``anchor_not_accepted``.

    Accepted forms are ``ten`` and ``chain:<registry-id>``. ``registry-id`` is
    one to 128 characters from ``[A-Za-z0-9._-]``, starting with an alphanumeric.
    """
    if not isinstance(value, str) or not value:
        raise AnchorNotAccepted("anchor is not an accepted trust-anchor id")
    if value == ANCHOR_TEN:
        return ANCHOR_TEN
    if value.startswith(CHAIN_PREFIX):
        registry_id = value[len(CHAIN_PREFIX) :]
        if _CHAIN_ID.fullmatch(registry_id):
            return value
    raise AnchorNotAccepted("anchor is not an accepted trust-anchor id")


def capcert_anchor_id(cert: Mapping[str, Any]) -> str:
    """Anchor named by a CapCert. A missing field means ``ten``."""
    if "anchor" not in cert:
        return ANCHOR_TEN
    return parse_anchor_id(cert.get("anchor"))


def require_one_subject(certs: Sequence[Mapping[str, Any]]) -> None:
    subjects = {cert.get("subject_public_key") for cert in certs}
    if len(subjects) != 1 or not all(isinstance(item, str) and item for item in subjects):
        raise CapCertKeyMismatch("CapCerts must share one subject key")


def require_distinct_anchors(certs: Sequence[Mapping[str, Any]]) -> set[str]:
    ids = [capcert_anchor_id(cert) for cert in certs]
    if len(ids) != len(set(ids)):
        raise Malformed("CapCerts repeat an anchor")
    return set(ids)


class TrustAnchorBackend(Protocol):
    """Decide whether an issuer is trusted for one CapCert right now.

    ``trust`` returns the issuer public key, raw 32 bytes in unpadded
    base64url, that must verify the CapCert signature. That key comes from
    the backend, not from a key the certificate nominates on its own.
    """

    anchor_id: str

    def issuer_keys(self) -> frozenset[str]:
        """Issuer public keys this backend currently trusts."""

    def trust(
        self,
        *,
        issuer_public_key: str | None,
        subject_id: str,
        subject_public_key: str,
        role: str,
        scopes: Sequence[str],
        now: datetime,
        cert: Mapping[str, Any],
    ) -> str:
        """Return the verification key, or raise a typed ``CaarError``."""


def _query_matches_cert(
    cert: Mapping[str, Any],
    *,
    issuer_public_key: str | None,
    subject_id: str,
    subject_public_key: str,
    role: str,
    scopes: Sequence[str],
) -> None:
    if (
        subject_id != cert.get("subject_id")
        or subject_public_key != cert.get("subject_public_key")
        or role != cert.get("role")
        or list(scopes) != list(cert.get("allowed_scopes") or [])
    ):
        raise Malformed("trust query does not match the CapCert")
    echoed = cert.get("issuer_public_key")
    if (
        issuer_public_key is not None
        and echoed is not None
        and not same_public_key(str(issuer_public_key), str(echoed))
    ):
        raise Malformed("trust query does not match the CapCert")


class TenTrustBackend:
    """Today's out-of-band ``TrustAnchor`` as a trust-anchor backend.

    The signed CapCert is the grant. This backend does not keep a second list
    of subjects or scopes. It accepts the configured issuer key, and only that
    key, when ``issuer_id`` and ``epoch`` match. ``now`` is part of the
    interface; certificate lifetime stays in ``verify_capcert``, as it does
    today.
    """

    kind = "ten"
    anchor_id = ANCHOR_TEN

    def __init__(self, anchor: Any) -> None:
        from caar_mcp.capcert import TrustAnchor

        if not isinstance(anchor, TrustAnchor):
            raise Malformed("TEN backend requires a TrustAnchor")
        self.anchor = anchor

    def issuer_keys(self) -> frozenset[str]:
        return frozenset({public_key_b64u(self.anchor.public_key)})

    def trust(
        self,
        *,
        issuer_public_key: str | None,
        subject_id: str,
        subject_public_key: str,
        role: str,
        scopes: Sequence[str],
        now: datetime,
        cert: Mapping[str, Any],
    ) -> str:
        del now
        _query_matches_cert(
            cert,
            issuer_public_key=issuer_public_key,
            subject_id=subject_id,
            subject_public_key=subject_public_key,
            role=role,
            scopes=scopes,
        )
        key = public_key_b64u(self.anchor.public_key)
        echoed = cert.get("issuer_public_key")
        if echoed is not None and not same_public_key(str(echoed), key):
            raise CapCertKeyMismatch("issuer_public_key does not match the trust anchor")
        if issuer_public_key is not None and not same_public_key(issuer_public_key, key):
            raise CapCertKeyMismatch("issuer_public_key does not match the trust anchor")
        if cert.get("issuer_id") != self.anchor.issuer_id:
            raise CapCertKeyMismatch("issuer_id does not match the trust anchor")
        if cert.get("epoch") != self.anchor.epoch:
            raise CapCertEpochMismatch(
                f"CapCert epoch {cert.get('epoch')} does not match anchor epoch {self.anchor.epoch}"
            )
        return key


@dataclass(frozen=True)
class AcceptTenOnly:
    """Accept only CapCerts anchored at ``ten``. This is the default."""

    def accepts_member(self, anchor_id: str) -> bool:
        return anchor_id == ANCHOR_TEN

    def coverage_ok(self, anchor_ids: set[str]) -> bool:
        return ANCHOR_TEN in anchor_ids

    @property
    def kind(self) -> str:
        return "ten-only"


@dataclass(frozen=True)
class AcceptAnyOf:
    """Accept a CapCert whose anchor is one of ``anchors``."""

    anchors: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.anchors, frozenset):
            object.__setattr__(self, "anchors", frozenset(self.anchors))
        anchors = self.anchors
        if not isinstance(anchors, frozenset) or not anchors:
            raise Malformed("accept-any-of requires at least one anchor")
        for anchor_id in anchors:
            parse_anchor_id(anchor_id)

    def accepts_member(self, anchor_id: str) -> bool:
        return anchor_id in self.anchors

    def coverage_ok(self, anchor_ids: set[str]) -> bool:
        return bool(self.anchors & set(anchor_ids))

    @property
    def kind(self) -> str:
        return "any-of"


@dataclass(frozen=True)
class RequireAll:
    """A call must present a CapCert from every anchor in ``anchors``."""

    anchors: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.anchors, frozenset):
            object.__setattr__(self, "anchors", frozenset(self.anchors))
        anchors = self.anchors
        if not isinstance(anchors, frozenset) or len(anchors) < 2:
            raise Malformed("require-all requires at least two anchors")
        for anchor_id in anchors:
            parse_anchor_id(anchor_id)

    def accepts_member(self, anchor_id: str) -> bool:
        return anchor_id in self.anchors

    def coverage_ok(self, anchor_ids: set[str]) -> bool:
        return set(self.anchors) <= set(anchor_ids)

    @property
    def kind(self) -> str:
        return "require-all"


AnchorPolicy = AcceptTenOnly | AcceptAnyOf | RequireAll


def _as_policy(policy: AnchorPolicy, *, what: str) -> AnchorPolicy:
    if not isinstance(policy, (AcceptTenOnly, AcceptAnyOf, RequireAll)):
        raise Malformed(f"{what} must be accept-ten-only, accept-any-of, or require-all")
    return policy


class TrustAnchorRegistry:
    """Verifier-side backends plus the acceptance policy.

    The same issuer public key must not be trusted by two backends. That is
    checked here at registration and again on every verification, so a cache
    that later grows an overlapping key fails closed.
    """

    def __init__(
        self,
        backends: Sequence[TrustAnchorBackend],
        *,
        policy: AnchorPolicy | None = None,
        tool_policies: Mapping[str, AnchorPolicy] | None = None,
    ) -> None:
        if not isinstance(backends, Sequence) or isinstance(backends, (str, bytes)) or not backends:
            raise Malformed("trust-anchor registry needs at least one backend")
        self._backends: dict[str, TrustAnchorBackend] = {}
        for backend in backends:
            anchor_id = getattr(backend, "anchor_id", None)
            parse_anchor_id(anchor_id)
            if anchor_id in self._backends:
                raise Malformed(f"duplicate trust-anchor backend {anchor_id!r}")
            keys = backend.issuer_keys()
            if not isinstance(keys, frozenset) or not keys:
                raise Malformed("trust-anchor backend must trust at least one issuer key")
            self._backends[str(anchor_id)] = backend
        self.policy = AcceptTenOnly() if policy is None else _as_policy(policy, what="policy")
        self.tool_policies: dict[str, AnchorPolicy] = {}
        for name, tool_policy in (tool_policies or {}).items():
            if not isinstance(name, str) or not name:
                raise Malformed("tool policy names must be non-empty strings")
            if name in self.tool_policies:
                raise Malformed(f"duplicate tool policy {name!r}")
            self.tool_policies[name] = _as_policy(tool_policy, what="tool policy")
        self._require_named_backends(self.policy)
        for tool_policy in self.tool_policies.values():
            self._require_named_backends(tool_policy)
        self.assert_exclusive_keys()

    def _require_named_backends(self, policy: AnchorPolicy) -> None:
        if isinstance(policy, AcceptTenOnly):
            needed = {ANCHOR_TEN}
        else:
            needed = set(policy.anchors)
        missing = sorted(needed - set(self._backends))
        if missing:
            raise Malformed(
                "acceptance policy names an anchor with no registered backend: " + ", ".join(missing)
            )

    def policy_for(self, tool_name: str | None) -> AnchorPolicy:
        if tool_name is not None and tool_name in self.tool_policies:
            return self.tool_policies[tool_name]
        return self.policy

    def accepts_anywhere(self, anchor_id: str) -> bool:
        if self.policy.accepts_member(anchor_id):
            return True
        return any(policy.accepts_member(anchor_id) for policy in self.tool_policies.values())

    def require(self, anchor_id: str) -> TrustAnchorBackend:
        backend = self._backends.get(anchor_id)
        if backend is None:
            raise AnchorNotAccepted(f"anchor {anchor_id!r} is not accepted")
        return backend

    def assert_exclusive_keys(self) -> None:
        seen: dict[str, str] = {}
        for anchor_id, backend in self._backends.items():
            keys = backend.issuer_keys()
            if not isinstance(keys, frozenset) or not keys:
                raise Malformed("trust-anchor backend must trust at least one issuer key")
            for raw in keys:
                if not isinstance(raw, str) or not raw:
                    raise Malformed("issuer public key must be a non-empty string")
                canonical = public_key_b64u(load_public_key(raw))
                previous = seen.get(canonical)
                if previous is not None and previous != anchor_id:
                    raise AnchorKeyConflict(
                        f"issuer public key is trusted by {previous} and {anchor_id}"
                    )
                seen[canonical] = anchor_id

    def enforce_member(self, anchor_id: str, tool_name: str | None) -> None:
        if not self.policy_for(tool_name).accepts_member(anchor_id):
            raise AnchorNotAccepted(f"anchor {anchor_id!r} is not accepted")

    def enforce_coverage(self, anchor_ids: set[str], tool_name: str | None) -> None:
        policy = self.policy_for(tool_name)
        if policy.kind == "require-all" and not policy.coverage_ok(anchor_ids):
            raise AnchorNotAccepted("call is not backed by every required anchor")


def coerce_registry(anchor: Any) -> TrustAnchorRegistry:
    """Wrap a bare ``TrustAnchor`` as accept-ten-only. Pass a registry through."""
    if isinstance(anchor, TrustAnchorRegistry):
        return anchor
    from caar_mcp.capcert import TrustAnchor

    if isinstance(anchor, TrustAnchor):
        return TrustAnchorRegistry([TenTrustBackend(anchor)])
    raise Malformed("anchor must be a TrustAnchor or TrustAnchorRegistry")


@dataclass(frozen=True)
class CachedIssuer:
    """One issuer key held in a registry cache."""

    issuer_id: str
    public_key: str
    epoch: int

    def __post_init__(self) -> None:
        if not isinstance(self.issuer_id, str) or not self.issuer_id:
            raise Malformed("issuer_id must be a non-empty string")
        if not isinstance(self.public_key, str) or not self.public_key:
            raise Malformed("issuer public key must be a non-empty string")
        object.__setattr__(self, "public_key", public_key_b64u(load_public_key(self.public_key)))
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or self.epoch < 0:
            raise Malformed("epoch must be a non-negative integer")


@dataclass(frozen=True)
class CachedGrant:
    """Receiver-owned relationship: this issuer may certify this subject.

    ``scopes`` and ``tools`` are the sets the issuer may place on a CapCert.
    The certificate's ``allowed_scopes`` and ``allowed_tools`` must be subsets.
    """

    issuer_public_key: str
    subject_id: str
    subject_public_key: str
    role: str
    scopes: frozenset[str]
    tools: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.subject_id, str) or not self.subject_id:
            raise Malformed("subject_id must be a non-empty string")
        if self.role not in {"caller", "server"}:
            raise Malformed("grant role must be 'caller' or 'server'")
        object.__setattr__(
            self,
            "issuer_public_key",
            public_key_b64u(load_public_key(self.issuer_public_key)),
        )
        object.__setattr__(
            self,
            "subject_public_key",
            public_key_b64u(load_public_key(self.subject_public_key)),
        )
        object.__setattr__(self, "scopes", _string_set(self.scopes, what="grant scopes"))
        object.__setattr__(self, "tools", _string_set(self.tools, what="grant tools"))


def _string_set(values: object, *, what: str) -> frozenset[str]:
    if isinstance(values, frozenset):
        items = list(values)
    elif isinstance(values, (set, list, tuple)):
        items = list(values)
    else:
        raise Malformed(f"{what} must be a set of strings")
    if not all(isinstance(item, str) and item for item in items):
        raise Malformed(f"{what} must be a set of non-empty strings")
    if len(set(items)) != len(items):
        raise Malformed(f"{what} contains duplicates")
    return frozenset(items)


class CachedRegistryBackend:
    """In-memory cache of a registry. Test double only. No chain client.

    ``synced_at`` is when the cache was last replaced. ``trust`` refuses the
    certificate when ``now`` is before ``synced_at`` or more than ``max_age``
    after it. There is no RPC on this path.
    """

    kind = "chain"

    def __init__(
        self,
        registry_id: str,
        *,
        issuers: Sequence[CachedIssuer],
        grants: Sequence[CachedGrant],
        synced_at: datetime,
        max_age: timedelta,
        revoked: set[str] | None = None,
    ) -> None:
        self.anchor_id = parse_anchor_id(f"{CHAIN_PREFIX}{registry_id}")
        if not str(registry_id) or self.anchor_id != f"{CHAIN_PREFIX}{registry_id}":
            raise AnchorNotAccepted("anchor is not an accepted trust-anchor id")
        self._max_age = _max_age(max_age)
        self._issuers: tuple[CachedIssuer, ...] = ()
        self._grants: tuple[CachedGrant, ...] = ()
        self._revoked: frozenset[str] = frozenset()
        self._synced_at = ensure_utc(synced_at, what="synced_at")
        self.update_snapshot(issuers=issuers, grants=grants, revoked=revoked, synced_at=synced_at)

    def update_snapshot(
        self,
        *,
        issuers: Sequence[CachedIssuer] | None = None,
        grants: Sequence[CachedGrant] | None = None,
        synced_at: datetime | None = None,
        revoked: set[str] | None = None,
    ) -> None:
        if issuers is not None:
            if not isinstance(issuers, Sequence) or isinstance(issuers, (str, bytes)) or not issuers:
                raise Malformed("cached registry needs at least one issuer")
            if not all(isinstance(item, CachedIssuer) for item in issuers):
                raise Malformed("cached issuers must be CachedIssuer values")
            by_key: dict[str, CachedIssuer] = {}
            for issuer in issuers:
                if issuer.public_key in by_key:
                    raise Malformed("cached registry repeats an issuer public key")
                by_key[issuer.public_key] = issuer
            self._issuers = tuple(issuers)
        if grants is not None:
            if not isinstance(grants, Sequence) or isinstance(grants, (str, bytes)):
                raise Malformed("cached grants must be a list")
            if not all(isinstance(item, CachedGrant) for item in grants):
                raise Malformed("cached grants must be CachedGrant values")
            known = {issuer.public_key for issuer in self._issuers}
            for grant in grants:
                if grant.issuer_public_key not in known:
                    raise Malformed("cached grant names an issuer key that is not in the cache")
            self._grants = tuple(grants)
        if revoked is not None:
            if not isinstance(revoked, (set, frozenset, list, tuple)) or not all(
                isinstance(item, str) and item for item in revoked
            ):
                raise Malformed("cached revocations must be cert ids")
            self._revoked = frozenset(revoked)
        if synced_at is not None:
            self._synced_at = ensure_utc(synced_at, what="synced_at")

    def issuer_keys(self) -> frozenset[str]:
        return frozenset(issuer.public_key for issuer in self._issuers)

    def trust(
        self,
        *,
        issuer_public_key: str | None,
        subject_id: str,
        subject_public_key: str,
        role: str,
        scopes: Sequence[str],
        now: datetime,
        cert: Mapping[str, Any],
    ) -> str:
        _query_matches_cert(
            cert,
            issuer_public_key=issuer_public_key,
            subject_id=subject_id,
            subject_public_key=subject_public_key,
            role=role,
            scopes=scopes,
        )
        self._check_fresh(now)
        echoed = cert.get("issuer_public_key")
        if echoed is None:
            selected = issuer_public_key
        else:
            selected = str(echoed)
        if selected is None:
            if len(self._issuers) == 1:
                selected = self._issuers[0].public_key
            else:
                raise CapCertKeyMismatch("issuer public key is not in the trust cache")
        canonical = public_key_b64u(load_public_key(selected))
        issuer = next((item for item in self._issuers if item.public_key == canonical), None)
        if issuer is None:
            raise CapCertKeyMismatch("issuer public key is not in the trust cache")
        if cert.get("issuer_id") != issuer.issuer_id:
            raise CapCertKeyMismatch("issuer_id does not match the trust cache")
        if cert.get("epoch") != issuer.epoch:
            raise CapCertEpochMismatch(
                f"CapCert epoch {cert.get('epoch')} does not match anchor epoch {issuer.epoch}"
            )
        cert_id = cert.get("cert_id")
        if isinstance(cert_id, str) and cert_id in self._revoked:
            raise CapCertRevoked("CapCert is revoked")
        subject_key = public_key_b64u(load_public_key(str(subject_public_key)))
        matches = [
            grant
            for grant in self._grants
            if grant.issuer_public_key == issuer.public_key
            and grant.subject_public_key == subject_key
            and grant.subject_id == subject_id
        ]
        if not matches:
            raise CapCertKeyMismatch("issuer is not trusted for this subject")
        role_matches = [grant for grant in matches if grant.role == role]
        if not role_matches:
            raise RoleViolation("issuer is not trusted for this role")
        scope_set = set(scopes)
        tool_set = set(cert.get("allowed_tools") or [])
        if not isinstance(cert.get("allowed_tools"), list):
            raise Malformed("allowed_tools must be a list of non-empty strings")
        granted = [
            grant
            for grant in role_matches
            if scope_set <= set(grant.scopes) and tool_set <= set(grant.tools)
        ]
        if not granted:
            if any(scope_set <= set(grant.scopes) for grant in role_matches):
                raise ScopeViolation("tools are not granted by the trust cache")
            raise ScopeViolation("scopes are not granted by the trust cache")
        return issuer.public_key

    def _check_fresh(self, now: datetime) -> None:
        current = ensure_utc(now, what="now")
        if current < self._synced_at or current - self._synced_at > self._max_age:
            raise AnchorCacheStale("trust cache is older than its max age")


def _max_age(value: timedelta) -> timedelta:
    if not isinstance(value, timedelta) or value < timedelta(0):
        raise Malformed("max_age must be a non-negative timedelta")
    return value
