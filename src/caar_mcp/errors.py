"""Typed failures for CapCert, hop, and receipt verification.

``code`` is stable for tests, for the MCP error ``data.caar_code`` field, and
for the function-calling boundary's ``caar_code`` field. Messages stay short
and never include key material.
"""


class CaarError(Exception):
    code = "caar_error"

    def __init__(self, message: str) -> None:
        self.code = type(self).code
        super().__init__(message)


class Malformed(CaarError):
    code = "malformed"


class CanonicalizationError(CaarError):
    code = "canonicalization"


class CapCertSignatureInvalid(CaarError):
    code = "capcert_signature_invalid"


class CapCertExpired(CaarError):
    code = "capcert_expired"


class CapCertNotYetValid(CaarError):
    code = "capcert_not_yet_valid"


class CapCertRevoked(CaarError):
    code = "revoked"


class CapCertEpochMismatch(CaarError):
    code = "capcert_epoch_mismatch"


class CapCertKeyMismatch(CaarError):
    code = "capcert_key_mismatch"


class HopSignatureInvalid(CaarError):
    code = "hop_signature_invalid"


class HopExpired(CaarError):
    code = "hop_expired"


class HopNotYetValid(CaarError):
    code = "hop_not_yet_valid"


class HopStale(CaarError):
    """Hop ``issued_at`` is older than the freshness window."""

    code = "stale"


class HopFuture(CaarError):
    """Hop ``issued_at`` is further ahead than the allowed clock skew."""

    code = "future"


class IssuerKeyError(CaarError):
    code = "issuer_key"


class ReplayError(CaarError):
    code = "replay"


class NonceCacheFull(CaarError):
    code = "nonce_cache_full"


class ScopeViolation(CaarError):
    code = "scope_violation"


class DownstreamViolation(CaarError):
    code = "downstream_violation"


class ToolPoisoned(CaarError):
    code = "tool_poisoned"


class ArgsDigestMismatch(CaarError):
    code = "args_digest_mismatch"


class ReceiptInvalid(CaarError):
    code = "receipt_invalid"


class ManifestSignatureInvalid(CaarError):
    """Manifest signature did not verify under the service CapCert subject key."""

    code = "manifest_signature_invalid"


class ManifestExpired(CaarError):
    """Manifest ``not_after`` has passed."""

    code = "manifest_expired"


class ManifestNotYetValid(CaarError):
    """Manifest ``issued_at`` is outside the allowed future skew."""

    code = "manifest_not_yet_valid"


class UnknownTool(CaarError):
    """A model-facing tool is not in any signed manifest."""

    code = "unknown_tool"


class RevocationSignatureInvalid(CaarError):
    """Revocation list signature did not verify under the pinned issuer key."""

    code = "revocation_signature_invalid"


class RevocationExpired(CaarError):
    """Revocation list ``not_after`` has passed."""

    code = "revocation_expired"


class RevocationNotYetValid(CaarError):
    """Revocation list ``issued_at`` is outside the allowed future skew."""

    code = "revocation_not_yet_valid"


class AudienceMismatch(CaarError):
    """Hop ``audience`` does not match the verifying server."""

    code = "audience_mismatch"


class RoleViolation(CaarError):
    """CapCert ``role`` does not match the role required by this verifier."""

    code = "role_violation"


class AnchorNotAccepted(CaarError):
    """CapCert ``anchor`` is unknown or not accepted by this verifier's policy."""

    code = "anchor_not_accepted"


class AnchorKeyConflict(CaarError):
    """One issuer public key is trusted by two trust-anchor backends."""

    code = "anchor_key_conflict"


class AnchorCacheStale(CaarError):
    """A cached trust registry is older than its configured max age."""

    code = "anchor_cache_stale"


class IssuerPartyMismatch(CaarError):
    """The CapCert party does not own the issuer key that signed it."""

    code = "issuer_party_mismatch"


class AlgMismatch(CaarError):
    """Document ``alg`` does not match the algorithm of the trusted key."""

    code = "alg_mismatch"


class UnsupportedAlg(CaarError):
    """``alg`` is not EdDSA or ES256. ``none`` is rejected here."""

    code = "unsupported_alg"


class DelegationInvalid(CaarError):
    """A root-signed document is malformed, does not verify under the pinned root,
    exceeds the delegation lifetime cap, or a CapCert outlives its issuing key's delegation."""

    code = "delegation_invalid"


class DelegationExpired(CaarError):
    """The issuing key's root delegation is not valid at the verification time."""

    code = "delegation_expired"


class UnknownKeyId(CaarError):
    """``issuer_key_id`` does not name a key registered for this party."""

    code = "unknown_key_id"


class ArtifactUnknown(CaarError):
    """A hop names a CapCert or parent hop by digest that the verifier does not hold.

    ``missing`` lists ``"capcert:<base64url sha256>"`` and ``"hop:<base64url sha256>"``
    references. The caller re-sends the call with a presentation that carries
    them (or presents them first). The digests are the caller's own claims, so
    echoing them leaks nothing.
    """

    code = "artifact_unknown"

    def __init__(self, message: str, missing: list[str] | tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.missing = tuple(missing)
