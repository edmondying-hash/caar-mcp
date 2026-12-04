/** Helpers for v1 hop tests: sign, verify, and forge tokens (mirrors tests/hopkit.py). */
import type { KeyObject } from "node:crypto";
import {
  CTX_MCP,
  NonceCache,
  ROLE_CALLER,
  SIGNING_PREFIX,
  TrustAnchor,
  b64uDecode,
  b64uEncode,
  canonicalize,
  generatePrivateKey,
  issueCapcert,
  publicKeyB64u,
  publicKeyOf,
  signBytes,
  signHop,
  toolBindingDigest,
  verifyHop,
} from "../src/index.js";
import type { CapCert, SignHopOptions, SignedHop, VerifiedHop, VerifyHopOptions } from "../src/index.js";
import { NOW, ledgerBalance } from "./helpers.js";

/** A SHA-256 that is not the ledger pin, in the hop's unpadded base64url encoding. */
export const ALT_TDG = Buffer.alloc(32, 0xcd).toString("base64url");

export const AUD = "ledger-server";
export const ARGS = { account: "acct-100" };
const HOUR = 60 * 60 * 1000;

export function ledgerDigest(): string {
  return toolBindingDigest({
    name: "ledger_balance",
    description: "Posted balance for a demo account.",
    inputSchema: { type: "object" },
    fn: ledgerBalance,
  });
}

export function callerCert(
  issuer: KeyObject,
  subject: KeyObject,
  options: { epoch?: number; subjectId?: string; extra?: Record<string, unknown> } = {},
): CapCert {
  return issueCapcert({
    issuerPrivateKey: issuer,
    issuerId: "caar-root",
    subjectId: options.subjectId ?? "caller",
    subjectPublicKey: publicKeyB64u(subject),
    epoch: options.epoch ?? 1,
    notBefore: new Date(NOW.getTime() - 60_000),
    expiresAt: new Date(NOW.getTime() + HOUR),
    allowedTools: ["ledger_balance", "admin_wipe"],
    allowedScopes: ["ledger.read", "ledger.write"],
    toolDigests: { ledger_balance: ledgerDigest() },
    role: ROLE_CALLER,
    ...(options.extra ?? {}),
  } as Parameters<typeof issueCapcert>[0]);
}

export function materials(epoch = 1) {
  const issuer = generatePrivateKey();
  const anchor = new TrustAnchor("caar-root", publicKeyOf(issuer), epoch);
  const subject = generatePrivateKey();
  const cert = callerCert(issuer, subject, { epoch });
  return { issuer, anchor, subject, cert, digest: cert.tool_digests.ledger_balance as string };
}

export function mint(
  subject: SignHopOptions["privateKey"],
  cert: CapCert,
  anchor: unknown,
  overrides: Partial<SignHopOptions> = {},
): SignedHop {
  return signHop({
    privateKey: subject,
    capcert: cert,
    anchor,
    toolName: "ledger_balance",
    scopes: ["ledger.read"],
    arguments: ARGS,
    toolDigest: (cert.tool_digests.ledger_balance as string | undefined) ?? ledgerDigest(),
    audience: AUD,
    ctx: CTX_MCP,
    now: NOW,
    ...overrides,
  });
}

function isSigned(hop: SignedHop | string): hop is SignedHop {
  return typeof hop !== "string";
}

/** verifyHop with test defaults. A SignedHop brings its own presentation. */
export function check(
  hop: SignedHop | string,
  anchor: unknown,
  overrides: Partial<VerifyHopOptions> = {},
): VerifiedHop {
  const token = isSigned(hop) ? hop.token : hop;
  const options: VerifyHopOptions = {
    anchor,
    now: NOW,
    nonceCache: new NonceCache(),
    expectedAudience: AUD,
    expectedCtx: CTX_MCP,
    ...(!("body" in overrides) ? { arguments: ARGS } : {}),
    ...(isSigned(hop) && !("presentation" in overrides) ? { presentation: hop.presentation() } : {}),
    ...overrides,
  };
  return verifyHop(token, options);
}

export function claimsOf(token: string): Record<string, unknown> {
  return JSON.parse(b64uDecode(token.split(".")[0], "claims").toString("utf-8")) as Record<string, unknown>;
}

/** Change claims without re-signing. `undefined` deletes a claim. */
export function tamper(token: string, changes: Record<string, unknown>): string {
  const claims = claimsOf(token);
  for (const [k, v] of Object.entries(changes)) {
    if (v === undefined) delete claims[k];
    else claims[k] = v;
  }
  return `${b64uEncode(canonicalize(claims))}.${token.split(".")[1]}`;
}

/** Change claims and re-sign with `key` (the subject key for a 'valid' re-sign). */
export function forge(
  token: string,
  key: KeyObject,
  changes: Record<string, unknown> = {},
  prefix: Buffer = SIGNING_PREFIX,
): string {
  const raw = canonicalize(claimsOf(tamper(token, changes)));
  return `${b64uEncode(raw)}.${signBytes(key, Buffer.concat([prefix, raw]))}`;
}

export function signRaw(key: KeyObject, raw: Buffer): string {
  return `${b64uEncode(raw)}.${signBytes(key, Buffer.concat([SIGNING_PREFIX, raw]))}`;
}
