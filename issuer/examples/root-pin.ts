/**
 * Shared by demo-call.ts and issue-capcert.ts: pick the root pin that
 * /v1/trust is checked against.
 *
 * CAAR_ROOT_PIN is the pin JSON {key_id, alg, public_key}. For a hosted
 * demo, copy `.root` from GET /v1/trust and compare it with the startup log
 * (`issuer_root_ephemeral`, field `root_public_key_sha256`): the fingerprint
 * is SHA-256 of the decoded root public key, unpadded base64url. Without
 * CAAR_ROOT_PIN the example trusts the root it was just served
 * (trust on first use) and says so. Never do that for a party you do not
 * control: a first fetch that is already tampered would be accepted.
 */

import { createHash } from "node:crypto";
import { RootKey, rootedTenBackend, TrustAnchorRegistry } from "caar-mcp";

export function rootKeyFingerprint(publicKeyB64u: string): string {
  return createHash("sha256").update(Buffer.from(publicKeyB64u, "base64url")).digest("base64url");
}

export function anchorFromTrust(trust: { root: unknown }): { anchor: TrustAnchorRegistry; pinned: boolean } {
  const served = RootKey.fromJson(trust.root);
  const raw = process.env.CAAR_ROOT_PIN;
  let root = served;
  if (raw !== undefined && raw !== "") {
    try {
      root = RootKey.fromJson(JSON.parse(raw));
    } catch (err) {
      process.stderr.write(`CAAR_ROOT_PIN is not a valid root pin: ${err instanceof Error ? err.message : "invalid"}\n`);
      process.exit(2);
    }
    if (root.publicKey !== served.publicKey || root.keyId !== served.keyId || root.alg !== served.alg) {
      process.stderr.write(
        `root pin mismatch: CAAR_ROOT_PIN is ${root.keyId} ${root.alg} sha256=${rootKeyFingerprint(root.publicKey)}, ` +
          `GET /v1/trust serves ${served.keyId} ${served.alg} sha256=${rootKeyFingerprint(served.publicKey)}\n`,
      );
      process.exit(1);
    }
  } else {
    process.stderr.write(
      `warning: no CAAR_ROOT_PIN; trust on first use of the root served by this issuer ` +
        `(${served.keyId} ${served.alg} sha256=${rootKeyFingerprint(served.publicKey)})\n`,
    );
  }
  try {
    return { anchor: new TrustAnchorRegistry([rootedTenBackend(trust, root)]), pinned: raw !== undefined && raw !== "" };
  } catch (err) {
    const code = err instanceof Error && "code" in err ? ` (${String((err as { code: unknown }).code)})` : "";
    process.stderr.write(`GET /v1/trust does not verify under the root pin${code}: ${err instanceof Error ? err.message : "invalid"}\n`);
    process.exit(1);
  }
}
