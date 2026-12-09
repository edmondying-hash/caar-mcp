/**
 * Public trust document, `caar.ten-trust/v1`.
 *
 * TEN pins the root (`root.key_id`, `root.alg`, `root.public_key`) out of
 * band, once. The document carries root-signed issuing-key delegations and
 * root-signed revocations; `verifyTrustDocument` in caar-mcp checks them
 * against the pinned root. `signatures` are by the current issuing keys over
 * the JCS bytes of the document without that field. They bind
 * `active_key_id` and `issued_at`; they do not enroll a key (only a root
 * delegation does).
 */

import {
  TRUST_DOCUMENT_VERSION,
  canonicalize,
  signEncodedAsync,
  type Signer,
  type TrustDocumentV1,
} from "caar-mcp";
import { issuerAlg } from "./keys.js";
import { unsignedTrustBody, type RootChain } from "./root-chain.js";

export const TRUST_VERSION = TRUST_DOCUMENT_VERSION;
export type TrustDocument = TrustDocumentV1;

export async function buildTrustDocument(options: {
  chain: RootChain;
  activeKeyId: string;
  /** Signing keys that are delegated and not revoked. */
  signers: ReadonlyMap<string, Signer>;
  now: Date;
}): Promise<TrustDocument> {
  const { chain, activeKeyId, signers, now } = options;
  const body = unsignedTrustBody(chain, activeKeyId, now);
  const bytes = canonicalize(body);
  const signatures: TrustDocument["signatures"] = [];
  const signingKeys = [...signers.values()]
    .filter((signer) => body.delegations.some((item) => item.key_id === signer.keyId))
    .sort((a, b) => (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0));
  for (const signer of signingKeys) {
    // signEncodedAsync applies the wire form (64-byte low-S r||s for ES256).
    signatures.push({
      key_id: signer.keyId,
      alg: issuerAlg(signer.alg),
      signature: await signEncodedAsync(signer, bytes),
    });
  }
  return { ...body, signatures };
}
