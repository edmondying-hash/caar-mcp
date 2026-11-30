#!/usr/bin/env node
/**
 * Generate a passphrase-encrypted Ed25519 issuer key.
 *
 *   CAAR_ISSUER_PASSPHRASE=... npx caar-mcp-keygen --out issuer.pem
 *
 * The private PEM is PKCS#8, encrypted, created atomically with mode 0o600.
 * The public PEM is what verifiers load.
 */

import { fileURLToPath } from "node:url";
import { type Algorithm, PASSPHRASE_ENV, defaultPublicKeyPath, writeIssuerKeypair } from "./keys.js";

export function main(argv: string[] = process.argv.slice(2)): number {
  let outPath: string | undefined;
  let publicPath: string | undefined;
  let algorithm: Algorithm = "EdDSA";
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--out" && i + 1 < argv.length) {
      outPath = argv[++i];
    } else if (arg === "--public" && i + 1 < argv.length) {
      publicPath = argv[++i];
    } else if (arg === "--alg" && i + 1 < argv.length) {
      const value = argv[++i];
      if (value !== "EdDSA" && value !== "ES256") {
        console.error("--alg must be EdDSA or ES256");
        return 2;
      }
      algorithm = value;
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: caar-mcp-keygen --out <private.pem> [--public <public.pub.pem>] [--alg EdDSA|ES256]",
      );
      return 0;
    } else {
      console.error(`unknown argument: ${arg}`);
      return 2;
    }
  }
  if (!outPath) {
    console.error("--out is required");
    return 2;
  }
  if (!process.env[PASSPHRASE_ENV]) {
    console.error(`${PASSPHRASE_ENV} is not set`);
    return 2;
  }
  writeIssuerKeypair(outPath, publicPath, undefined, algorithm);
  const resolvedPub = publicPath ?? defaultPublicKeyPath(outPath);
  console.log(`wrote encrypted issuer key to ${outPath}`);
  console.log(`wrote issuer public key to ${resolvedPub}`);
  return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = main();
}
