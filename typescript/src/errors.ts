/**
 * Typed failures for CapCert, hop, manifest, and receipt verification.
 *
 * `code` is stable for tests, for the MCP error `data.caar_code` field, and
 * for the function-calling boundary's `caar_code` field. Messages stay short
 * and never include key material.
 */

export class CaarError extends Error {
  static readonly code: string = "caar_error";
  readonly code: string;

  constructor(message: string) {
    super(message);
    this.name = new.target.name;
    this.code = (new.target as typeof CaarError).code;
  }
}

export class Malformed extends CaarError {
  static override readonly code = "malformed";
}

export class CanonicalizationError extends CaarError {
  static override readonly code = "canonicalization";
}

export class CapCertSignatureInvalid extends CaarError {
  static override readonly code = "capcert_signature_invalid";
}

export class CapCertExpired extends CaarError {
  static override readonly code = "capcert_expired";
}

export class CapCertNotYetValid extends CaarError {
  static override readonly code = "capcert_not_yet_valid";
}

export class CapCertRevoked extends CaarError {
  static override readonly code = "revoked";
}

export class CapCertEpochMismatch extends CaarError {
  static override readonly code = "capcert_epoch_mismatch";
}

export class CapCertKeyMismatch extends CaarError {
  static override readonly code = "capcert_key_mismatch";
}

export class HopSignatureInvalid extends CaarError {
  static override readonly code = "hop_signature_invalid";
}

export class HopExpired extends CaarError {
  static override readonly code = "hop_expired";
}

export class HopNotYetValid extends CaarError {
  static override readonly code = "hop_not_yet_valid";
}

/** Hop `issued_at` is older than the freshness window. */
export class HopStale extends CaarError {
  static override readonly code = "stale";
}

/** Hop `issued_at` is further ahead than the allowed clock skew. */
export class HopFuture extends CaarError {
  static override readonly code = "future";
}

export class IssuerKeyError extends CaarError {
  static override readonly code = "issuer_key";
}

export class ReplayError extends CaarError {
  static override readonly code = "replay";
}

export class NonceCacheFull extends CaarError {
  static override readonly code = "nonce_cache_full";
}

export class ScopeViolation extends CaarError {
  static override readonly code = "scope_violation";
}

export class DownstreamViolation extends CaarError {
  static override readonly code = "downstream_violation";
}

export class ToolPoisoned extends CaarError {
  static override readonly code = "tool_poisoned";
}

export class ArgsDigestMismatch extends CaarError {
  static override readonly code = "args_digest_mismatch";
}

export class ReceiptInvalid extends CaarError {
  static override readonly code = "receipt_invalid";
}

/** Manifest signature did not verify under the service CapCert subject key. */
export class ManifestSignatureInvalid extends CaarError {
  static override readonly code = "manifest_signature_invalid";
}

/** Manifest `not_after` has passed. */
export class ManifestExpired extends CaarError {
  static override readonly code = "manifest_expired";
}

/** Manifest `issued_at` is outside the allowed future skew. */
export class ManifestNotYetValid extends CaarError {
  static override readonly code = "manifest_not_yet_valid";
}

/** A model-facing tool is not in any signed manifest. */
export class UnknownTool extends CaarError {
  static override readonly code = "unknown_tool";
}

/** Revocation list signature did not verify under the pinned issuer key. */
export class RevocationSignatureInvalid extends CaarError {
  static override readonly code = "revocation_signature_invalid";
}

/** Revocation list `not_after` has passed. */
export class RevocationExpired extends CaarError {
  static override readonly code = "revocation_expired";
}

/** Revocation list `issued_at` is outside the allowed future skew. */
export class RevocationNotYetValid extends CaarError {
  static override readonly code = "revocation_not_yet_valid";
}

/** Hop `audience` does not match the verifying server. */
export class AudienceMismatch extends CaarError {
  static override readonly code = "audience_mismatch";
}

/** CapCert `role` does not match the role required by this verifier. */
export class RoleViolation extends CaarError {
  static override readonly code = "role_violation";
}

/** CapCert `anchor` is unknown or not accepted by this verifier's policy. */
export class AnchorNotAccepted extends CaarError {
  static override readonly code = "anchor_not_accepted";
}

/** One issuer public key is trusted by two trust-anchor backends. */
export class AnchorKeyConflict extends CaarError {
  static override readonly code = "anchor_key_conflict";
}

/** A cached trust registry is older than its configured max age. */
export class AnchorCacheStale extends CaarError {
  static override readonly code = "anchor_cache_stale";
}

/** The CapCert party does not own the issuer key that signed it. */
export class IssuerPartyMismatch extends CaarError {
  static override readonly code = "issuer_party_mismatch";
}

/** Document `alg` does not match the algorithm of the trusted key. */
export class AlgMismatch extends CaarError {
  static override readonly code = "alg_mismatch";
}

/** `alg` is not EdDSA or ES256. `none` is rejected here. */
export class UnsupportedAlg extends CaarError {
  static override readonly code = "unsupported_alg";
}

/**
 * A root-signed document (issuing-key delegation, root revocation, or trust
 * document) is malformed, does not verify under the pinned root, exceeds the
 * delegation lifetime cap, or a CapCert outlives its issuing key's delegation.
 */
export class DelegationInvalid extends CaarError {
  static override readonly code = "delegation_invalid";
}

/** The issuing key's root delegation is not valid at the verification time. */
export class DelegationExpired extends CaarError {
  static override readonly code = "delegation_expired";
}

/** `issuer_key_id` does not name a key registered for this party. */
export class UnknownKeyId extends CaarError {
  static override readonly code = "unknown_key_id";
}

/**
 * A hop names a CapCert or parent hop by digest that the verifier does not hold.
 *
 * `missing` lists `capcert:<base64url sha256>` and `hop:<base64url sha256>` references. The
 * caller re-sends the call with a presentation that carries them (or presents
 * them first). The digests are the caller's own claims, so echoing them leaks nothing.
 */
export class ArtifactUnknown extends CaarError {
  static override readonly code = "artifact_unknown";
  readonly missing: readonly string[];

  constructor(message: string, missing: readonly string[] = []) {
    super(message);
    this.missing = Object.freeze([...missing]);
  }
}
