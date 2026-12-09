/**
 * Authenticated issuance. The caller has already presented an API key and a
 * proof of possession over the raw body. This checks policy, signs with the
 * active issuer key through `issueCapcertAsync`, and stores the certificate.
 */

import {
  issueCapcertAsync,
  parseTime,
  sha256Hex,
  verifyCapcert,
  type CapCert,
} from "caar-mcp";
import { HttpError } from "./http-error.js";
import { RemoteSignerError } from "./kms.js";
import { authorizeIssue, requireSubject, type ParsedIssueRequest, type SubjectAlg } from "./policy.js";
import type { Runtime } from "./runtime.js";
import type { ClientRecord } from "./store.js";

export interface IssueOutcome {
  status: number;
  cert: CapCert;
}

function subjectAlgorithm(runtime: Runtime, publicKey: string, declared: string | null): SubjectAlg {
  return requireSubject(publicKey, declared, "subject key algorithm is not supported", {
    allowPq: runtime.allowPqSubjects,
  }).alg;
}

function floorSeconds(date: Date): Date {
  return new Date(Math.floor(date.getTime() / 1000) * 1000);
}

function verifyStored(runtime: Runtime, cert: CapCert): void {
  let start: Date;
  try {
    start = parseTime(cert.not_before, "not_before");
  } catch {
    throw new HttpError(503, "unavailable", "stored certificate failed verification");
  }
  try {
    verifyCapcert(cert, runtime.registry, { now: start });
  } catch {
    throw new HttpError(503, "unavailable", "stored certificate failed verification");
  }
}

export async function issueCertificate(
  runtime: Runtime,
  client: ClientRecord,
  rawBody: Buffer,
  request: ParsedIssueRequest,
  idempotencyKey: string | null,
  requestId: string,
): Promise<IssueOutcome> {
  const actualAlg = subjectAlgorithm(runtime, request.subjectPublicKey, request.subjectAlg);
  if (request.subjectAlg !== null && request.subjectAlg !== actualAlg) {
    throw new HttpError(400, "malformed", "subject_alg does not match the subject key");
  }
  const issuerKeys = new Set(runtime.publishedKeys.map((key) => key.publicKey));
  authorizeIssue(runtime.policyView(client), request, {
    maxTtlSeconds: runtime.maxTtlSeconds,
    issuerPublicKeys: issuerKeys,
  });
  const keyId = request.issuerKeyId ?? runtime.activeKeyId;
  if (keyId !== runtime.activeKeyId) {
    throw new HttpError(403, "key_not_active", "only the active issuer key signs new certificates");
  }
  const now = runtime.clock();
  // Fail closed: the active key must hold a root delegation valid now.
  const { signer, delegation } = await runtime.issuingKey(now);
  let requestedStart = now;
  if (request.notBefore !== null) {
    try {
      requestedStart = parseTime(request.notBefore, "not_before");
    } catch {
      throw new HttpError(400, "malformed", "not_before must be an RFC 3339 timestamp");
    }
    if (Math.abs(requestedStart.getTime() - now.getTime()) > runtime.notBeforeSkewSeconds * 1000) {
      throw new HttpError(400, "malformed", "not_before is outside the allowed skew");
    }
  }
  const notBefore = floorSeconds(requestedStart);
  // A CapCert never outlives the delegation of the key that signs it.
  const notAfter = new Date(
    Math.min(notBefore.getTime() + request.ttlSeconds * 1000, delegation.notAfter.getTime()),
  );
  if (notAfter.getTime() <= now.getTime()) {
    throw new HttpError(400, "malformed", "certificate would already be expired");
  }
  const bodySha = sha256Hex(rawBody);
  if (idempotencyKey !== null) {
    const existing = await runtime.store.findIdempotent(client.clientId, idempotencyKey);
    if (existing !== null) {
      if (existing.bodySha256 !== bodySha) {
        throw new HttpError(409, "idempotency_conflict", "idempotency key was used with a different request");
      }
      verifyStored(runtime, existing.cert);
      return { status: 200, cert: existing.cert };
    }
  }
  let cert: CapCert;
  try {
    cert = await issueCapcertAsync({
    issuerPrivateKey: signer,
    issuerId: runtime.partyId,
    issuerPartyId: runtime.partyId,
    subjectId: request.subjectId,
    subjectPublicKey: request.subjectPublicKey,
    subjectAlg: actualAlg,
    epoch: runtime.epoch,
    notBefore,
    notAfter,
    allowedTools: request.tools,
    allowedScopes: request.scopes,
    toolDigests: request.toolDigests,
    role: request.role,
    anchor: "ten",
    includeAlg: true,
    issuerKeyId: keyId,
    });
  } catch (err) {
    if (err instanceof RemoteSignerError) {
      // Fail closed: no certificate, no store write, no provider error text.
      runtime.logger.error("signer_unavailable", {
        request_id: requestId,
        issuer_key_id: keyId,
        code: err.code,
      });
      throw new HttpError(503, "unavailable", "issuer signing key is unavailable");
    }
    throw err;
  }
  const saved = await runtime.store.saveIssued({
    cert,
    clientId: client.clientId,
    subjectId: request.subjectId,
    role: request.role,
    issuerKeyId: keyId,
    notBefore,
    notAfter,
    bodySha256: bodySha,
    idempotencyKey,
    audit: {
      event: "issued",
      clientId: client.clientId,
      certId: cert.cert_id,
      detail: {
        request_id: requestId,
        subject_id: request.subjectId,
        subject_public_key: request.subjectPublicKey,
        role: request.role,
        scopes: request.scopes,
        tools: request.tools,
        ttl_seconds: request.ttlSeconds,
        issuer_key_id: keyId,
      },
    },
  });
  if (saved.kind === "conflict") {
    throw new HttpError(409, "idempotency_conflict", "idempotency key was used with a different request");
  }
  if (saved.kind === "replay") {
    verifyStored(runtime, saved.cert);
    return { status: 200, cert: saved.cert };
  }
  runtime.logger.info("issued", {
    request_id: requestId,
    client_id: client.clientId,
    cert_id: cert.cert_id,
    subject_id: request.subjectId,
    role: request.role,
    issuer_key_id: keyId,
  });
  return { status: 201, cert };
}
