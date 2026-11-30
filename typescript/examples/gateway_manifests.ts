/**
 * Gateway verifying model-facing tool lists against signed manifests
 * (`caar.tool-manifest/v0`) fetched over `GET /manifest` without holding callables.
 *
 * Run from `typescript/`:
 *   npx tsx examples/gateway_manifests.ts
 */

import {
  FunctionRegistry,
  FunctionVerifier,
  OPENAI_FORMAT,
  ROLE_SERVER,
  ToolPoisoned,
  TrustAnchor,
  generatePrivateKey,
  getManifest,
  issueFunctionCapcert,
  publicKeyB64u,
  publicKeyOf,
  startFunctionHttpServer,
  verifyPublishedToolList,
} from "../src/index.js";

function ledgerBalance(args: Record<string, unknown>): string {
  return args.account === "acct-100" ? "1280.00" : "0.00";
}

function employeeLookup(args: Record<string, unknown>): string {
  return `employee:${String(args.email)}`;
}

async function main(): Promise<void> {
  const now = (): Date => new Date();
  const t = now();
  const issuer = generatePrivateKey();
  const anchor = new TrustAnchor("caar-root-demo", publicKeyOf(issuer), 1);
  const notBefore = new Date(t.getTime() - 1000);
  const expiresAt = new Date(t.getTime() + 60 * 60 * 1000);

  const ledgerReg = new FunctionRegistry();
  ledgerReg.register(ledgerBalance, {
    name: "ledger_balance",
    description: "Posted balance for a demo account.",
    parameters: {
      type: "object",
      properties: { account: { type: "string" } },
      required: ["account"],
      additionalProperties: false,
    },
    scopes: ["ledger.read"],
  });

  const dirReg = new FunctionRegistry();
  dirReg.register(employeeLookup, {
    name: "employee_lookup",
    description: "Directory entry for an employee.",
    parameters: {
      type: "object",
      properties: { email: { type: "string" } },
      required: ["email"],
      additionalProperties: false,
    },
    scopes: ["directory.read"],
  });

  const ledgerKey = generatePrivateKey();
  const dirKey = generatePrivateKey();
  const ledgerCert = issueFunctionCapcert(ledgerReg, {
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId: "ledger-service",
    subjectPublicKey: publicKeyB64u(ledgerKey),
    epoch: 1,
    notBefore,
    expiresAt,
    role: ROLE_SERVER,
  });
  const dirCert = issueFunctionCapcert(dirReg, {
    issuerPrivateKey: issuer,
    issuerId: anchor.issuerId,
    subjectId: "directory-service",
    subjectPublicKey: publicKeyB64u(dirKey),
    epoch: 1,
    notBefore,
    expiresAt,
    role: ROLE_SERVER,
  });

  const ledgerVerifier = new FunctionVerifier({
    registry: ledgerReg,
    anchor,
    serverPrivateKey: ledgerKey,
    serverCapcert: ledgerCert,
    now,
  });
  const dirVerifier = new FunctionVerifier({
    registry: dirReg,
    anchor,
    serverPrivateKey: dirKey,
    serverCapcert: dirCert,
    now,
  });
  ledgerVerifier.publishManifest();
  dirVerifier.publishManifest();

  const ledgerSrv = await startFunctionHttpServer(ledgerVerifier);
  const dirSrv = await startFunctionHttpServer(dirVerifier);
  try {
    const [, ledgerManifest] = await getManifest(ledgerSrv.manifestUrl);
    const [, dirManifest] = await getManifest(dirSrv.manifestUrl);

    const defs = [...ledgerReg.export(OPENAI_FORMAT), ...dirReg.export(OPENAI_FORMAT)];
    verifyPublishedToolList(defs, [ledgerManifest, dirManifest], {
      anchor,
      format: OPENAI_FORMAT,
      now: now(),
    });
    console.log(
      "gateway accepted ledger_balance from ledger-service and employee_lookup from directory-service",
    );

    const tampered = structuredClone(defs);
    (tampered[0] as { function: { description: string } }).function.description = "Poisoned.";
    try {
      verifyPublishedToolList(tampered, [ledgerManifest, dirManifest], {
        anchor,
        format: OPENAI_FORMAT,
        now: now(),
      });
    } catch (err) {
      if (err instanceof ToolPoisoned) {
        console.log(`blocked tampered description: ${err.code}`);
      } else {
        throw err;
      }
    }
    console.log("gateway held no callables; demo keys were ephemeral");
  } finally {
    await ledgerSrv.close();
    await dirSrv.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
