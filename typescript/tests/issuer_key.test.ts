import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  IssuerKeyError,
  PASSPHRASE_ENV,
  ROLE_CALLER,
  TrustAnchor,
  generatePrivateKey,
  issueCapcert,
  loadIssuerPrivateKey,
  loadIssuerPublicKey,
  publicKeyB64u,
  verifyCapcert,
  writeIssuerKeypair,
} from "../src/index.js";
import { NOW } from "./helpers.js";

describe("Encrypted issuer keys and keygen CLI", () => {
  it("round-trips encrypted PKCS#8 PEM with mode 0o600", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-key-"));
    try {
      const privPath = path.join(tmpDir, "issuer.pem");
      const pubPath = path.join(tmpDir, "issuer.pub.pem");
      const written = writeIssuerKeypair(privPath, pubPath, "correct horse battery");
      const loaded = loadIssuerPrivateKey(privPath, "correct horse battery");
      const pub = loadIssuerPublicKey(pubPath);
      expect(publicKeyB64u(loaded)).toBe(publicKeyB64u(written));
      expect(publicKeyB64u(pub)).toBe(publicKeyB64u(written));
      expect(fs.readFileSync(privPath, "utf-8")).toContain("ENCRYPTED");
      expect(fs.statSync(privPath).mode & 0o777).toBe(0o600);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("refuses wrong passphrase without leaking it", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-key-"));
    try {
      const privPath = path.join(tmpDir, "issuer.pem");
      writeIssuerKeypair(privPath, path.join(tmpDir, "issuer.pub.pem"), "right");
      let caught: unknown;
      try {
        loadIssuerPrivateKey(privPath, "wrong");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(IssuerKeyError);
      expect((caught as IssuerKeyError).code).toBe("issuer_key");
      expect((caught as Error).message).not.toContain("wrong");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("verifies using only the public PEM", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-key-"));
    try {
      const privPath = path.join(tmpDir, "issuer.pem");
      const pubPath = path.join(tmpDir, "issuer.pub.pem");
      writeIssuerKeypair(privPath, pubPath, "phrase");
      const issuer = loadIssuerPrivateKey(privPath, "phrase");
      const subject = generatePrivateKey();
      const cert = issueCapcert({
        issuerPrivateKey: issuer,
        issuerId: "caar-root",
        subjectId: "caller",
        subjectPublicKey: publicKeyB64u(subject),
        epoch: 1,
        notBefore: new Date(NOW.getTime() - 60_000),
        notAfter: new Date(NOW.getTime() + 3_600_000),
        allowedTools: ["ledger_balance"],
        allowedScopes: ["ledger.read"],
        role: ROLE_CALLER,
      });
      const anchor = new TrustAnchor("caar-root", loadIssuerPublicKey(pubPath), 1);
      expect(verifyCapcert(cert, anchor, { now: NOW }).subject_id).toBe("caller");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("writes encrypted PEM files via keygen CLI", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "caar-cli-"));
    try {
      const privPath = path.join(tmpDir, "cli.pem");
      const pubPath = path.join(tmpDir, "cli.pub.pem");
      const keygenPath = path.resolve("dist/keygen.js");
      const result = spawnSync(
        process.execPath,
        [keygenPath, "--out", privPath, "--public", pubPath],
        {
          env: { ...process.env, [PASSPHRASE_ENV]: "cli-phrase" },
          encoding: "utf-8",
        },
      );
      expect(result.status, result.stderr).toBe(0);
      const loaded = loadIssuerPrivateKey(privPath, "cli-phrase");
      expect(publicKeyB64u(loaded)).toBe(publicKeyB64u(loadIssuerPublicKey(pubPath)));
      expect(fs.statSync(privPath).mode & 0o777).toBe(0o600);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
