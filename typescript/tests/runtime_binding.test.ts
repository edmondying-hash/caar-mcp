import { describe, expect, it } from "vitest";
import {
  BINDING_RUNTIME,
  ManifestSignatureInvalid,
  ToolPoisoned,
  ToolManifest,
  bindingDigestFromCommitment,
  toolBindingDigest,
  toolBindingMaterial,
  verifyToolManifest,
} from "../src/index.js";
import { McpHarness, SCHEMA, ledgerBalance, resign } from "./helpers.js";

const DESCRIPTION = "Posted balance for a demo account.";

describe("runtime-scoped tool binding", () => {
  it("records the runtime line and agrees with the published commitment", () => {
    const material = toolBindingMaterial({
      name: "ledger_balance",
      description: DESCRIPTION,
      inputSchema: SCHEMA,
      fn: ledgerBalance,
    });
    expect(material.runtime).toBe(BINDING_RUNTIME);
    expect(BINDING_RUNTIME).toMatch(/^node-\d+$/);
    const digest = toolBindingDigest({
      name: "ledger_balance",
      description: DESCRIPTION,
      inputSchema: SCHEMA,
      fn: ledgerBalance,
    });
    expect(digest).toBe(
      bindingDigestFromCommitment({
        name: "ledger_balance",
        description: DESCRIPTION,
        inputSchema: SCHEMA,
        codeSha256: material.code_sha256,
        bytecodeSha256: material.bytecode_sha256,
        constsSha256: material.consts_sha256,
        runtime: BINDING_RUNTIME,
      }),
    );
  });

  it("keeps different runtimes and the legacy commitment distinct", () => {
    const material = toolBindingMaterial({
      name: "ledger_balance",
      description: DESCRIPTION,
      inputSchema: SCHEMA,
      fn: ledgerBalance,
    });
    const common = {
      name: "ledger_balance",
      description: DESCRIPTION,
      inputSchema: SCHEMA,
      codeSha256: material.code_sha256,
      bytecodeSha256: material.bytecode_sha256,
      constsSha256: material.consts_sha256,
    };
    const current = bindingDigestFromCommitment({ ...common, runtime: BINDING_RUNTIME });
    const other = bindingDigestFromCommitment({ ...common, runtime: "node-99" });
    const legacy = bindingDigestFromCommitment(common);
    expect(new Set([current, other, legacy]).size).toBe(3);
  });

  it("carries runtime in a signed manifest and refuses a swapped runtime", async () => {
    const h = new McpHarness();
    const result = await h.withClient((client) => h.clientMw.listTools(client));
    const manifest = (result._meta!.caar as { manifest: ToolManifest }).manifest;
    const entry = manifest.tools[0]!;
    expect(entry.runtime).toBe(BINDING_RUNTIME);
    expect(entry.binding_digest).toBe(
      bindingDigestFromCommitment({
        name: entry.name,
        description: entry.description,
        inputSchema: entry.input_schema,
        codeSha256: entry.code_sha256,
        bytecodeSha256: entry.bytecode_sha256,
        constsSha256: entry.consts_sha256,
        runtime: BINDING_RUNTIME,
      }),
    );

    const tampered = structuredClone(manifest);
    tampered.tools[0]!.runtime = "node-99";
    expect(() =>
      verifyToolManifest(tampered, { anchor: h.anchor, now: h.clock.now() }),
    ).toThrow(ManifestSignatureInvalid);

    const resigned = resign(tampered as unknown as Record<string, unknown>, h.serverKey, "signature");
    expect(() =>
      verifyToolManifest(resigned, { anchor: h.anchor, now: h.clock.now() }),
    ).toThrow(ToolPoisoned);
  });
});
