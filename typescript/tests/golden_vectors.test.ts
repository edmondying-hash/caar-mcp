import { createPrivateKey } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CTX_MCP,
  MemoryNonceStore,
  ROLE_CALLER,
  ROLE_SERVER,
  TrustAnchor,
  b64uDecode,
  bindingDigestFromCommitment,
  canonicalize,
  issueCapcert,
  jsonDigest,
  loadPublicKey,
  resultDigestFromWire,
  sha256Hex,
  signHop,
  tokenDigest,
  verifyCapcert,
  verifyHop,
  verifyReceipt,
} from "../src/index.js";

const VECTORS = JSON.parse(
  fs.readFileSync(
    path.resolve(import.meta.dirname, "../../tests/vectors/caar_golden_v0.json"),
    "utf-8",
  ),
) as Record<string, any>;

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function seedKey(seedB64u: string) {
  const seed = b64uDecode(seedB64u, "seed");
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
}

function unsigned(document: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(document)) {
    if (key !== "signature") {
      body[key] = value;
    }
  }
  return body;
}

const NOW = new Date(VECTORS.now as string);
const ANCHOR = new TrustAnchor(
  VECTORS.issuer_id as string,
  loadPublicKey(VECTORS.issuer_public_key),
  VECTORS.epoch as number,
);

describe("shared golden vectors (loaded by both Python and TypeScript tests)", () => {
  it("matches canonical JSON and SHA-256 examples", () => {
    for (const item of VECTORS.canonical as Array<{ input: unknown; jcs: string; sha256: string }>) {
      const encoded = Buffer.from(canonicalize(item.input)).toString("utf-8");
      expect(encoded).toBe(item.jcs);
      expect(sha256Hex(Buffer.from(encoded, "utf-8"))).toBe(item.sha256);
    }
  });

  it("matches binding commitment digests with and without runtime", () => {
    const binding = VECTORS.binding;
    const common = {
      name: binding.inputs.name,
      description: binding.inputs.description,
      inputSchema: binding.inputs.input_schema,
      codeSha256: binding.inputs.code_sha256,
      bytecodeSha256: binding.inputs.bytecode_sha256,
      constsSha256: binding.inputs.consts_sha256,
    };
    expect(
      bindingDigestFromCommitment({ ...common, runtime: binding.runtime as string }),
    ).toBe(binding.digest_with_runtime);
    expect(bindingDigestFromCommitment(common)).toBe(binding.digest_legacy);
  });

  it("verifies CapCerts and reproduces the caller certificate from the test key", () => {
    for (const [name, role, toolName] of [
      ["capcert", ROLE_CALLER, null],
      ["server_capcert", ROLE_SERVER, "ledger_balance"],
    ] as const) {
      const vector = VECTORS[name];
      const document = vector.document as Record<string, unknown>;
      const verified = verifyCapcert(document, ANCHOR, {
        now: NOW,
        expectedRole: role,
        toolName,
      });
      expect(Buffer.from(canonicalize(unsigned(document))).toString("utf-8")).toBe(
        vector.canonical_body,
      );
      expect(jsonDigest(unsigned(document))).toBe(vector.digest);
      expect(verified.cert_id).toBe(document.cert_id);
    }

    const caller = VECTORS.capcert.document;
    const issuerKey = seedKey(VECTORS.test_keys_only.issuer_seed as string);
    const reissued = issueCapcert({
      issuerPrivateKey: issuerKey,
      issuerId: VECTORS.issuer_id,
      subjectId: caller.subject_id,
      subjectPublicKey: caller.subject_public_key,
      epoch: caller.epoch,
      notBefore: new Date(caller.not_before),
      expiresAt: new Date(caller.expires_at),
      allowedTools: caller.allowed_tools,
      allowedScopes: caller.allowed_scopes,
      role: caller.role,
      certId: caller.cert_id,
    });
    expect(reissued).toEqual(caller);
  });

  it("verifies the golden hop and reproduces the exact token", () => {
    const hop = VECTORS.hop;
    expect(Buffer.from(canonicalize(hop.claims)).toString("utf-8")).toBe(hop.claims_canonical);
    const verified = verifyHop(hop.token, {
      anchor: ANCHOR,
      now: NOW,
      nonceCache: new MemoryNonceStore({ now: () => NOW }),
      arguments: hop.arguments,
      presentation: hop.presentation,
      expectedCtx: CTX_MCP,
      expectedAudience: "ledger-server",
    });
    expect(verified.digest).toBe(hop.token_digest);
    expect(tokenDigest(hop.token)).toBe(hop.token_digest);
    expect(verified.claims).toEqual(hop.claims);

    const resigned = signHop({
      privateKey: seedKey(VECTORS.test_keys_only.caller_seed as string),
      capcert: VECTORS.capcert.document,
      anchor: ANCHOR,
      toolName: "ledger_balance",
      scopes: ["ledger.read"],
      arguments: hop.arguments,
      toolDigest: VECTORS.binding.digest_with_runtime,
      audience: "ledger-server",
      ctx: CTX_MCP,
      now: NOW,
      ttlMs: 60_000,
      nonce: hop.claims.jti,
    });
    expect(resigned.token).toBe(hop.token);
  });

  it("verifies the golden receipt and matches its canonical body", () => {
    const document = VECTORS.receipt.document as Record<string, unknown>;
    expect(Buffer.from(canonicalize(unsigned(document))).toString("utf-8")).toBe(
      VECTORS.receipt.canonical_body,
    );
    expect(resultDigestFromWire(VECTORS.result)).toBe(VECTORS.result_digest);
    const body = verifyReceipt(document, {
      serverSubjectPublicKey: VECTORS.server_capcert.document.subject_public_key,
      serverCertId: "golden-server-cert",
      hop: VECTORS.hop.token,
      resultDigest: VECTORS.result_digest,
      now: NOW,
    });
    expect(body.tool_name).toBe("ledger_balance");
    expect(body.status).toBe("ok");
  });
});
