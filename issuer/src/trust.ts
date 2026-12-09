/**
 * Public trust document.
 *
 * TEN pins `party_id`, `epoch`, and each key's `key_id`, `alg`, and
 * `public_key` into `PartyIssuerKey`. `signatures` is integrity for an
 * already-pinned key: it covers the JCS bytes of the document with that
 * field removed. A new key in the document is not trusted until TEN pins it.
 */

import {
  PartyIssuerKey,
  TenTrustBackend,
  TrustAnchorRegistry,
  canonicalize,
  signEncodedAsync,
  type Signer,
} from "caar-mcp";
import { ConfigError } from "./http-error.js";
import { issuerAlg, type IssuerAlg, type PublishedKey } from "./keys.js";

export const TRUST_VERSION = "caar.ten-trust/v0" as const;

export interface TrustKey {
  key_id: string;
  alg: IssuerAlg;
  public_key: string;
  /** Present for Ed25519, P-256, and ML-DSA-65. Omitted for the hybrid. */
  public_key_pem?: string;
  epoch: number;
  revoked: boolean;
}

export interface TrustSignature {
  key_id: string;
  alg: IssuerAlg;
  signature: string;
}

export interface TrustDocument {
  v: typeof TRUST_VERSION;
  party_id: string;
  epoch: number;
  active_key_id: string;
  keys: TrustKey[];
  signatures: TrustSignature[];
}

export function trustKey(key: PublishedKey): TrustKey {
  const published: TrustKey = {
    key_id: key.keyId,
    alg: key.alg,
    public_key: key.publicKey,
    epoch: key.epoch,
    revoked: key.revoked,
  };
  if (key.publicKeyPem !== undefined) {
    published.public_key_pem = key.publicKeyPem;
  }
  return published;
}

export async function buildTrustDocument(options: {
  partyId: string;
  epoch: number;
  activeKeyId: string;
  published: readonly PublishedKey[];
  signers: ReadonlyMap<string, Signer>;
}): Promise<TrustDocument> {
  const { partyId, epoch, activeKeyId, published, signers } = options;
  if (published.length === 0) {
    throw new ConfigError("trust document needs at least one issuer key");
  }
  const keys = published.map(trustKey);
  if (!keys.some((key) => key.key_id === activeKeyId && !key.revoked)) {
    throw new ConfigError("active issuer key is not published");
  }
  for (const key of keys) {
    if (key.epoch !== epoch) {
      throw new ConfigError("issuer key epoch does not match CAAR_ISSUER_EPOCH");
    }
    if (!key.revoked && !signers.has(key.key_id)) {
      throw new ConfigError(`signing key '${key.key_id}' is missing`);
    }
    if (key.revoked && signers.has(key.key_id)) {
      throw new ConfigError(`revoked key '${key.key_id}' must not be loaded for signing`);
    }
  }
  const body = {
    v: TRUST_VERSION,
    party_id: partyId,
    epoch,
    active_key_id: activeKeyId,
    keys,
  };
  const bytes = canonicalize(body);
  const signatures: TrustSignature[] = [];
  const signingKeys = [...signers.values()].sort((a, b) => (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0));
  for (const signer of signingKeys) {
    // signEncodedAsync applies the wire form (64-byte low-S r||s for ES256),
    // whatever the signer returned.
    signatures.push({
      key_id: signer.keyId,
      alg: issuerAlg(signer.alg),
      signature: await signEncodedAsync(signer, bytes),
    });
  }
  return { ...body, signatures };
}

/** Registry TEN constructs from the published keys. Relationships stay in TEN. */
export function registryFromPublished(
  partyId: string,
  published: readonly PublishedKey[],
): TrustAnchorRegistry {
  const parties = published.map(
    (key) =>
      new PartyIssuerKey(partyId, key.publicKey, key.epoch, {
        alg: key.alg,
        keyId: key.keyId,
        revoked: key.revoked,
      }),
  );
  return new TrustAnchorRegistry([new TenTrustBackend(null, { parties })]);
}
