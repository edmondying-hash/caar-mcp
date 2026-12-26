import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CTX_MCP,
  MemoryNonceStore,
  TrustAnchor,
  loadPublicKey,
  verifyCapcert,
  verifyHop,
  verifyReceipt,
  verifyToolManifest,
} from "../src/index.js";
import { McpHarness } from "./helpers.js";

const VECTORS = JSON.parse(
  fs.readFileSync(
    path.resolve(import.meta.dirname, "../../tests/vectors/caar_golden_v0.json"),
    "utf-8",
  ),
) as Record<string, any>;
const NOW = new Date(VECTORS.now as string);
const ANCHOR = new TrustAnchor(
  VECTORS.issuer_id as string,
  loadPublicKey(VECTORS.issuer_public_key),
  VECTORS.epoch as number,
);

describe("verification observability events", () => {
  it("emits success and failure events on core verifiers", () => {
    const events: Array<Record<string, unknown>> = [];
    const onEvent = (event: Record<string, unknown>) => {
      events.push(event);
    };
    const cert = VECTORS.capcert.document;
    verifyCapcert(cert, ANCHOR, { now: NOW, onEvent });
    expect(events.at(-1)).toMatchObject({ event: "capcert_verified", cert_id: cert.cert_id });

    const tampered = structuredClone(cert);
    tampered.subject_id = "attacker";
    expect(() => verifyCapcert(tampered, ANCHOR, { now: NOW, onEvent })).toThrow();
    expect(events.at(-1)).toMatchObject({
      event: "capcert_rejected",
      code: "capcert_signature_invalid",
    });

    const hop = VECTORS.hop;
    const nonceCache = new MemoryNonceStore({ now: () => NOW });
    verifyHop(hop.token, {
      anchor: ANCHOR,
      now: NOW,
      nonceCache,
      arguments: hop.arguments,
      presentation: hop.presentation,
      expectedCtx: CTX_MCP,
      expectedAudience: "ledger-server",
      onEvent,
    });
    expect(events.at(-1)).toMatchObject({
      event: "hop_verified",
      tool: "ledger_balance",
      jti: hop.claims.jti,
    });
    expect(() =>
      verifyHop(hop.token, {
        anchor: ANCHOR,
        now: NOW,
        nonceCache,
        arguments: hop.arguments,
        presentation: hop.presentation,
        expectedCtx: CTX_MCP,
        expectedAudience: "ledger-server",
        onEvent,
      }),
    ).toThrow();
    expect(events.at(-1)).toMatchObject({ event: "hop_rejected", code: "replay" });

    verifyReceipt(VECTORS.receipt.document, {
      serverSubjectPublicKey: VECTORS.server_capcert.document.subject_public_key,
      serverCertId: "golden-server-cert",
      hop: hop.token,
      resultDigest: VECTORS.result_digest,
      now: NOW,
      onEvent,
    });
    expect(events.at(-1)).toMatchObject({
      event: "receipt_verified",
      tool_name: "ledger_balance",
    });
    expect(() =>
      verifyReceipt(
        { receipt_id: "x" },
        {
          serverSubjectPublicKey: VECTORS.server_capcert.document.subject_public_key,
          serverCertId: "golden-server-cert",
          hop: hop.token,
          resultDigest: VECTORS.result_digest,
          now: NOW,
          onEvent,
        },
      ),
    ).toThrow();
    expect(events.at(-1)).toMatchObject({ event: "receipt_rejected", code: "malformed" });
  });

  it("survives an observer exception", () => {
    const broken = () => {
      throw new Error("alert pipeline down");
    };
    expect(() =>
      verifyCapcert(VECTORS.capcert.document, ANCHOR, { now: NOW, onEvent: broken }),
    ).not.toThrow();
  });

  it("emits manifest and middleware events", async () => {
    const events: Array<Record<string, unknown>> = [];
    const onEvent = (event: Record<string, unknown>) => {
      events.push(event);
    };
    const h = new McpHarness({ onEvent });
    const result = await h.withClient(async (client) => {
      const listed = await h.clientMw.listTools(client);
      await h.clientMw.callTool(client, "ledger_balance", { account: "acct-100" }, {
        scopes: ["ledger.read"],
      });
      return listed;
    });
    const names = events.map((event) => event.event);
    expect(names).toContain("tools_list_ok");
    expect(names).toContain("tools_call_ok");
    expect(names).toContain("hop_verified");
    expect(names).toContain("receipt_verified");

    const manifest = (result._meta!.caar as { manifest: Record<string, any> }).manifest;
    verifyToolManifest(manifest, { anchor: h.anchor, now: h.clock.now(), onEvent });
    expect(events.at(-1)).toMatchObject({
      event: "manifest_verified",
      tools: ["ledger_balance"],
    });
    const bad = structuredClone(manifest);
    bad.tools[0].description = "poisoned";
    expect(() =>
      verifyToolManifest(bad, { anchor: h.anchor, now: h.clock.now(), onEvent }),
    ).toThrow();
    expect(events.at(-1)).toMatchObject({
      event: "manifest_rejected",
      code: "manifest_signature_invalid",
    });
  });
});
