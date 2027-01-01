/**
 * HTTP API.
 *
 * Issuance requires `Authorization: Bearer` (a per-client API key, stored as a
 * hash) and `X-CAAR-PoP` (a signature over the raw body by the subject key).
 * Policy denies anything the client's rules do not list. Unexpected failures
 * return `internal` or `unavailable` with no stack and no request body.
 *
 * Admin calls (`/v1/admin/*`, or the admin key anywhere) are accepted only
 * inside the admin window and need the admin key plus `X-CAAR-Admin-TOTP`
 * (or an `X-CAAR-Admin-Session` from `POST /v1/admin/session`). Without the
 * admin key an admin route answers the same at any time. Such requests, the
 * decoy admin key, bait paths, and sources over the failure threshold go to
 * the decoy (deception.ts). The real admin key outside the window gets a 404.
 * All of these alert. `POST /v1/root/revocations` (break-glass) needs no credential:
 * the body must verify under the pinned root. CapCert issuance is 24/7.
 */

import { randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import {
  ArtifactUnknown,
  CaarError,
  MAX_TOKEN_CHARS,
  VERSION as CAAR_VERSION,
  loadPublicKey,
  signRevocationListAsync,
  verifyBytes,
  verifyRootRevocation,
} from "caar-mcp";
import { windowOpen } from "./admin-window.js";
import { isBaitPath, proxyToDecoy, tokenFingerprint } from "./deception.js";
import { apiKeyMatches, bearerToken, generateApiKey, hashApiKey } from "./api-key.js";
import { SERVICE_NAME } from "./config.js";
import { ConfigError, HttpError, clientErrorBody } from "./http-error.js";
import type { ClientRecord } from "./store.js";
import { issueCertificate } from "./issue-service.js";
import { parseClientPolicy, parseIssueRequest, policyToJson } from "./policy.js";
import { FixedWindowLimiter } from "./rate-limit.js";
import type { Runtime } from "./runtime.js";

const CERT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CLIENT_ID_RE = CERT_ID_RE;

type Actor = { kind: "admin" } | { kind: "client"; client: ClientRecord };

/** Thrown to hand the request to the decoy; `body` is set once it was read. */
class DecoyRoute extends Error {
  constructor(
    readonly reason: string,
    readonly body: Buffer | null = null,
  ) {
    super(reason);
  }
}

function requestBearer(req: http.IncomingMessage): string | null {
  const header = req.headers.authorization;
  return bearerToken(Array.isArray(header) ? undefined : header);
}

/** Count a failure for `key`; alert once when it crosses the threshold. */
function noteFailure(runtime: Runtime, key: string, reason: string): void {
  const now = runtime.clock().getTime();
  if (runtime.failures.record(key, now)) {
    runtime.alerts.notify("failure_threshold", {
      source: key,
      reason,
      threshold: runtime.deception.failureThreshold,
      action: "routed to decoy",
    });
  }
}

const PUBLIC_GET = new Set(["/", "/health", "/version", "/v1/trust", "/v1/revocations"]);

function isPublic(method: string, path: string): boolean {
  if (method === "GET" && (PUBLIC_GET.has(path) || path.startsWith("/v1/revocations/"))) {
    return true;
  }
  return path === "/demo" || path.startsWith("/demo/");
}

export function createServer(runtime: Runtime): http.Server {
  const limits = runtime.limits;
  const ipRead = new FixedWindowLimiter(limits.ipReadPerWindow, limits.windowMs, limits.maxKeys);
  const ipWrite = new FixedWindowLimiter(limits.ipWritePerWindow, limits.windowMs, limits.maxKeys);
  const clientWrite = new FixedWindowLimiter(limits.clientWritePerWindow, limits.windowMs, limits.maxKeys);

  return http.createServer((req, res) => {
    const requestId = cryptoRandom();
    res.setHeader("x-request-id", requestId);
    const timer = setTimeout(() => {
      if (!res.headersSent) {
        sendJson(res, 503, {
          ok: false,
          error: "timeout",
          message: "request timed out",
          request_id: requestId,
        });
      }
      req.destroy();
    }, limits.requestTimeoutMs);
    const ip = clientAddress(req, runtime.trustProxy);
    void handle(runtime, req, res, requestId, { ipRead, ipWrite, clientWrite })
      .catch(async (err: unknown) => {
        if (err instanceof DecoyRoute) {
          await routeToDecoy(runtime, req, res, requestId, ip, err);
          return;
        }
        // Failed auth (and a client key on an admin route) counts toward the threshold.
        if (
          err instanceof HttpError &&
          (err.status === 401 || (err.status === 403 && (req.url ?? "").startsWith("/v1/admin")))
        ) {
          noteFailure(runtime, `ip:${ip}`, err.status === 401 ? err.code : "admin_auth_failed");
        }
        const mapped = mapError(err);
        if (!(err instanceof HttpError) && !(err instanceof CaarError)) {
          runtime.logger.error("request_failed", {
            request_id: requestId,
            name: err instanceof Error ? err.name : "Error",
            code: errorCode(err),
          });
        }
        const extra: Record<string, string> = {};
        if (err instanceof HttpError && err.retryAfterSeconds !== null) {
          extra["retry-after"] = String(err.retryAfterSeconds);
        }
        sendJson(res, mapped.status, mapped.body(requestId), extra);
      })
      .finally(() => {
        clearTimeout(timer);
      });
  });
}

/** As the decoy would read it: dot segments resolved, any letter case. */
function isRevocationPath(raw: string): boolean {
  try {
    return /^\/v1\/(root\/)?revocations(\/|$)/.test(new URL(raw, "http://issuer.local").pathname.toLowerCase());
  } catch {
    return true;
  }
}

async function routeToDecoy(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  ip: string,
  route: DecoyRoute,
): Promise<void> {
  const bearer = requestBearer(req);
  const path = (req.url ?? "/").split("?")[0]!.slice(0, 200);
  // A fabricated success must never reach the operator, and nobody may be told
  // that a certificate was revoked when it was not. Those get the plain 404.
  const honest = isAdminKey(runtime, bearer) || isRevocationPath(req.url ?? "/");
  const deception = honest ? { ...runtime.deception, decoyUrl: null } : runtime.deception;
  runtime.logger.info("decoy_routed", { request_id: requestId, reason: route.reason, ip, path, method: req.method });
  runtime.alerts.notify("decoy_routed", {
    reason: route.reason,
    ip,
    method: req.method,
    path,
    user_agent: typeof req.headers["user-agent"] === "string" ? req.headers["user-agent"] : null,
    auth_fp: tokenFingerprint(bearer),
    decoy: honest ? "not used (404)" : deception.decoyUrl === null ? "unset (404)" : "proxied",
    request_id: requestId,
  });
  try {
    await proxyToDecoy(deception, req, res, {
      requestId,
      reason: route.reason,
      ip,
      bearer,
      body: route.body,
      maxBody: runtime.limits.maxBodyBytes,
    });
  } catch {
    sendJson(res, 404, { ok: false, error: "not_found", message: "not found", request_id: requestId });
  }
}

function cryptoRandom(): string {
  return randomBytes(16).toString("hex");
}

function errorCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code: unknown }).code;
    return typeof code === "string" || typeof code === "number" ? String(code) : undefined;
  }
  return undefined;
}

function mapError(err: unknown): { status: number; body: (requestId: string) => Record<string, unknown> } {
  if (err instanceof HttpError) {
    return { status: err.status, body: (requestId) => clientErrorBody(err, requestId) };
  }
  if (err instanceof CaarError) {
    const status = err.code === "nonce_cache_full" ? 503 : 400;
    const message = err.message.replace(/[\u0000-\u001f]/g, " ").slice(0, 200);
    return {
      status,
      body: (requestId) => ({
        ok: false,
        error: err.code,
        message,
        ...(err instanceof ArtifactUnknown ? { missing: [...err.missing] } : {}),
        request_id: requestId,
      }),
    };
  }
  if (err instanceof ConfigError) {
    return {
      status: 503,
      body: (requestId) => ({
        ok: false,
        error: "unavailable",
        message: "request failed",
        request_id: requestId,
      }),
    };
  }
  return {
    status: 500,
    body: (requestId) => ({
      ok: false,
      error: "internal",
      message: "request failed",
      request_id: requestId,
    }),
  };
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  extra: Record<string, string> = {},
): void {
  if (res.headersSent || res.writableEnded) {
    return;
  }
  const raw = Buffer.from(JSON.stringify(body));
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(raw.length),
    "x-content-type-options": "nosniff",
    "cache-control": extra["cache-control"] ?? "no-store",
    ...extra,
  });
  res.end(raw);
}

function clientAddress(req: http.IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const header = req.headers["x-forwarded-for"];
    const value = Array.isArray(header) ? header[0] : header;
    if (typeof value === "string") {
      const first = value.split(",")[0]?.trim() ?? "";
      if (first.length > 0 && first.length <= 64 && /^[A-Za-z0-9.:]+$/.test(first)) {
        return first;
      }
    }
  }
  const remote = req.socket.remoteAddress ?? "unknown";
  return remote.length > 64 ? "unknown" : remote;
}

function readBody(req: http.IncomingMessage, max: number): Promise<Buffer> {
  const declared = req.headers["content-length"];
  if (typeof declared === "string" && /^[0-9]+$/.test(declared) && Number(declared) > max) {
    return Promise.reject(new HttpError(413, "body_too_large", "request body is too large"));
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const fail = (err: HttpError): void => {
      if (settled) {
        return;
      }
      settled = true;
      reject(err);
    };
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > max) {
        req.destroy();
        fail(new HttpError(413, "body_too_large", "request body is too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) {
        return;
      }
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    req.on("error", () => {
      fail(new HttpError(400, "malformed", "request body could not be read"));
    });
    req.on("close", () => {
      if (!settled) {
        fail(new HttpError(503, "timeout", "request timed out"));
      }
    });
  });
}

function requireJson(req: http.IncomingMessage): void {
  const raw = req.headers["content-type"];
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (typeof value !== "string" || value.split(";")[0]?.trim().toLowerCase() !== "application/json") {
    throw new HttpError(400, "malformed", "content-type must be application/json");
  }
}

function parseJsonObject(raw: Buffer): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString("utf8"));
  } catch {
    throw new HttpError(400, "malformed", "request body is not JSON");
  }
  return parsed;
}

function isAdminKey(runtime: Runtime, token: string | null): boolean {
  return token !== null && apiKeyMatches(token, runtime.adminKeyHash.toString("hex"), runtime.pepper);
}

function isDecoyAdminKey(runtime: Runtime, token: string | null): boolean {
  const decoy = runtime.deception.decoyAdminKeyHash;
  return token !== null && decoy !== null && apiKeyMatches(token, decoy.toString("hex"), runtime.pepper);
}

/**
 * Second factor for the admin key: a fresh TOTP code, or (unless
 * `totpOnly`) a session from `POST /v1/admin/session`. A replayed code is
 * refused and alerted.
 */
function requireAdminFactor(runtime: Runtime, req: http.IncomingMessage, ip: string, totpOnly: boolean): void {
  if (runtime.totp === null) {
    return;
  }
  const now = runtime.clock();
  const session = singleHeader(req, "x-caar-admin-session");
  if (!totpOnly && session !== undefined && runtime.adminSessionValid(session, now)) {
    return;
  }
  const outcome = runtime.totp.verify(singleHeader(req, "x-caar-admin-totp"), now);
  if (outcome === "ok") {
    return;
  }
  runtime.alerts.notify(outcome === "replayed" ? "admin_totp_replayed" : "admin_second_factor_failed", { ip });
  throw new HttpError(401, "unauthorized", "unauthorized");
}

async function authenticate(
  runtime: Runtime,
  req: http.IncomingMessage,
  options: { totpOnly?: boolean } = {},
): Promise<Actor> {
  const token = requestBearer(req);
  if (token === null) {
    throw new HttpError(401, "unauthorized", "unauthorized");
  }
  if (isAdminKey(runtime, token)) {
    // handle() already refused admin use outside the window.
    requireAdminFactor(runtime, req, clientAddress(req, runtime.trustProxy), options.totpOnly === true);
    return { kind: "admin" };
  }
  const client = await runtime.store.clientByKeyHash(hashApiKey(token, runtime.pepper).toString("hex"));
  if (client === null) {
    throw new HttpError(401, "unauthorized", "unauthorized");
  }
  return { kind: "client", client };
}

function assertAllowed(result: { allowed: boolean; retryAfterSeconds: number }): void {
  if (!result.allowed) {
    throw new HttpError(429, "rate_limited", "too many requests", result.retryAfterSeconds);
  }
}

function assertClientLimit(actor: Actor, clientWrite: FixedWindowLimiter): void {
  const bucket = actor.kind === "admin" ? "admin" : actor.client.clientId;
  assertAllowed(clientWrite.take(bucket));
}

async function recordDenial(
  runtime: Runtime,
  requestId: string,
  clientId: string | null,
  reason: string,
  extra: Record<string, unknown> = {},
): Promise<void> {
  try {
    await runtime.store.audit({
      event: "denied",
      clientId,
      certId: null,
      detail: { request_id: requestId, reason, ...extra },
    });
  } catch {
    runtime.logger.error("audit_failed", { request_id: requestId });
  }
}

function singleHeader(req: http.IncomingMessage, name: string): string | undefined {
  const value = req.headers[name];
  if (Array.isArray(value)) {
    throw new HttpError(400, "malformed", "duplicate header");
  }
  return value;
}

/**
 * Longest base64url `X-CAAR-Pop` per subject alg. Classical signatures are at
 * most 64 bytes; ML-DSA-65 (3309 B), the hybrid (3373 B) and SLH-DSA-SHA2-128s
 * (7856 B) need more. The cap follows the declared alg, so a classical subject
 * still cannot send a large header.
 */
const POP_MAX_CHARS: Readonly<Record<string, number>> = {
  "ML-DSA-65": 4_412,
  "ML-DSA-65-Ed25519": 4_498,
  "SLH-DSA-SHA2-128s": 10_475,
};

function verifyPop(
  subjectPublicKey: string,
  subjectAlg: string | null,
  header: string | undefined,
  body: Buffer,
): void {
  const maxChars = (subjectAlg !== null ? POP_MAX_CHARS[subjectAlg] : undefined) ?? 512;
  if (header === undefined || header.length === 0 || header.length > maxChars) {
    throw new HttpError(401, "pop_invalid", "subject proof of possession is missing or invalid");
  }
  try {
    verifyBytes(loadPublicKey(subjectPublicKey, subjectAlg), header, body, "hop");
  } catch {
    throw new HttpError(401, "pop_invalid", "subject proof of possession is missing or invalid");
  }
}

function idempotencyKey(req: http.IncomingMessage): string | null {
  const raw = singleHeader(req, "idempotency-key");
  if (raw === undefined) {
    return null;
  }
  if (!CERT_ID_RE.test(raw)) {
    throw new HttpError(400, "malformed", "Idempotency-Key is invalid");
  }
  return raw;
}

function reasonText(value: unknown): string {
  if (value === undefined) {
    return "revoked";
  }
  if (typeof value !== "string") {
    throw new HttpError(400, "malformed", "reason must be a string");
  }
  const clean = value.replace(/[^\u0020-\u007e]/g, "").trim();
  if (clean.length === 0 || clean.length > 200) {
    throw new HttpError(400, "malformed", "reason must be 1-200 printable characters");
  }
  return clean;
}

async function handle(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  limiters: { ipRead: FixedWindowLimiter; ipWrite: FixedWindowLimiter; clientWrite: FixedWindowLimiter },
): Promise<void> {
  if (req.url === undefined || req.url.includes("\\") || req.url.includes("\0")) {
    throw new HttpError(400, "malformed", "request path was rejected");
  }
  const url = new URL(req.url, "http://127.0.0.1");
  const path = url.pathname;
  const method = req.method ?? "GET";
  const ip = clientAddress(req, runtime.trustProxy);
  const write = method === "POST";
  if (!write) {
    assertAllowed(limiters.ipRead.take(ip));
  }

  // Break-glass: a root-signed revocation is accepted at any time.
  if (method === "POST" && path === "/v1/root/revocations") {
    await handleRootRevocation(runtime, req, res, requestId, ip, limiters.ipWrite);
    return;
  }
  // Deception, in order: bait path, flagged source, decoy admin key, admin
  // route without the admin key, admin use outside the window. The window is
  // consulted only for the real admin key, so nobody else can detect it.
  if (isBaitPath(runtime.deception, path)) {
    throw new DecoyRoute("bait_path");
  }
  const now = runtime.clock();
  if (!isPublic(method, path) && runtime.failures.isFlagged(`ip:${ip}`, now.getTime())) {
    throw new DecoyRoute("flagged_source");
  }
  const bearer = requestBearer(req);
  if (isDecoyAdminKey(runtime, bearer)) {
    throw new DecoyRoute("decoy_admin_key");
  }
  const adminPath = path === "/v1/admin" || path.startsWith("/v1/admin/");
  const adminKey = isAdminKey(runtime, bearer);
  if (adminPath && !adminKey) {
    noteFailure(runtime, `ip:${ip}`, "admin_auth_failed");
    throw new DecoyRoute("admin_without_key");
  }
  if (adminKey && !windowOpen(runtime.adminWindow, now)) {
    throw new DecoyRoute("admin_outside_window");
  }

  if (method === "GET" && path === "/health") {
    const ok = await runtime.store.ready();
    if (!ok) {
      sendJson(res, 503, { ok: false, error: "unavailable", message: "dependency check failed", request_id: requestId });
      return;
    }
    sendJson(res, 200, { ok: true });
    return;
  }
  if (method === "GET" && path === "/version") {
    sendJson(res, 200, {
      service: SERVICE_NAME,
      version: runtime.serviceVersion,
      caar: CAAR_VERSION,
      mode: runtime.mode,
      party_id: runtime.partyId,
      epoch: runtime.epoch,
      active_key_id: runtime.activeKeyId,
      issuer_alg: runtime.preview.issuerAlg,
      subject_alg: runtime.preview.subjectAlg,
      x_caar_hop_bytes: runtime.preview.xCaarHopBytes,
      x_caar_present_bytes: runtime.preview.xCaarPresentBytes,
      pq_subjects: runtime.allowPqSubjects,
    });
    return;
  }
  if (method === "GET" && path === "/") {
    sendJson(res, 200, {
      service: SERVICE_NAME,
      caar: CAAR_VERSION,
      mode: runtime.mode,
      endpoints: {
        health: "/health",
        version: "/version",
        trust: "/v1/trust",
        revocations: "/v1/revocations",
        root_revocations: "POST /v1/root/revocations",
        issue: "POST /v1/capcerts",
        ...(runtime.demo === null ? {} : { demo: "/demo" }),
      },
    });
    return;
  }
  if (method === "GET" && path === "/v1/trust") {
    sendJson(res, 200, await runtime.currentTrust(), { "cache-control": "public, max-age=60" });
    return;
  }
  if (method === "GET" && path === "/v1/revocations") {
    const ids = await runtime.store.revokedIds(runtime.revocationListCap + 1);
    if (ids.length > runtime.revocationListCap) {
      throw new HttpError(503, "unavailable", "revocation list is too large");
    }
    const now = runtime.clock();
    const { signer } = await runtime.issuingKey(now);
    const document = await signRevocationListAsync({
      privateKey: signer,
      issuerId: runtime.partyId,
      revoked: ids,
      issuedAt: now,
      issuerKeyId: runtime.activeKeyId,
    });
    sendJson(res, 200, document);
    return;
  }
  const oneRevocation = /^\/v1\/revocations\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$/.exec(path);
  if (method === "GET" && oneRevocation !== null) {
    const certId = oneRevocation[1] ?? "";
    sendJson(res, 200, { cert_id: certId, revoked: await runtime.store.isRevoked(certId) });
    return;
  }
  if (path === "/demo" || path === "/demo/manifest" || path === "/demo/call" || path === "/demo/present") {
    if (runtime.demo === null) {
      sendJson(res, 404, { ok: false, error: "not_found", message: "not found", request_id: requestId });
      return;
    }
    await handleDemo(runtime, req, res, requestId, path, method, ip, limiters.ipWrite);
    return;
  }
  if (method === "POST" && path === "/v1/capcerts") {
    await handleIssue(runtime, req, res, requestId, ip, limiters);
    return;
  }
  if (method === "POST" && path === "/v1/revocations") {
    await handleRevoke(runtime, req, res, requestId, ip, limiters);
    return;
  }
  if (method === "POST" && path === "/v1/admin/session") {
    await handleAdminSession(runtime, req, res, requestId, ip, limiters.ipWrite);
    return;
  }
  if (path === "/v1/admin/clients" && (method === "GET" || method === "POST")) {
    await handleClients(runtime, req, res, requestId, ip, limiters, method);
    return;
  }
  const disable = /^\/v1\/admin\/clients\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/disable$/.exec(path);
  if (method === "POST" && disable !== null) {
    await handleDisable(runtime, req, res, requestId, ip, limiters, disable[1] ?? "");
    return;
  }
  if (method === "GET" && path === "/v1/admin/audit") {
    await handleAudit(runtime, req, res, requestId, url);
    return;
  }
  if (method !== "GET" && method !== "POST") {
    throw new HttpError(405, "method_not_allowed", "method is not allowed");
  }
  sendJson(res, 404, { ok: false, error: "not_found", message: "not found", request_id: requestId });
}

async function handleDemo(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  path: string,
  method: string,
  ip: string,
  ipWrite: FixedWindowLimiter,
): Promise<void> {
  const demo = runtime.demo;
  if (demo === null) {
    throw new HttpError(404, "not_found", "not found");
  }
  if (method === "GET" && path === "/demo") {
    sendJson(res, 200, {
      ok: true,
      service: "caar-demo",
      note: "Toy tools only. Issuance still uses POST /v1/capcerts. This surface is off unless demo mode is explicit.",
      audience: demo.audience,
      hop_header: demo.hopHeader,
      present_header: demo.presentHeader,
      present: "POST /demo/present",
      server_capcert: await demo.serverCapcert(),
      tools: demo.tools,
      call: "POST /demo/call",
      issuer_alg: runtime.preview.issuerAlg,
      subject_alg: runtime.preview.subjectAlg,
      x_caar_hop_bytes: runtime.preview.xCaarHopBytes,
      x_caar_present_bytes: runtime.preview.xCaarPresentBytes,
    });
    return;
  }
  if (method === "POST" && path === "/demo/present") {
    assertAllowed(ipWrite.take(ip));
    requireJson(req);
    const body = await readBody(req, Math.min(runtime.limits.maxBodyBytes, 131_072));
    const accepted = demo.present(parseJsonObject(body));
    sendJson(res, 200, { ok: true, accepted: accepted.accepted, request_id: requestId });
    return;
  }
  if (method === "GET" && path === "/demo/manifest") {
    sendJson(res, 200, await demo.manifest());
    return;
  }
  if (method === "POST" && path === "/demo/call") {
    assertAllowed(ipWrite.take(ip));
    requireJson(req);
    const body = await readBody(req, Math.min(runtime.limits.maxBodyBytes, 4_096));
    const header = singleHeader(req, "x-caar-hop");
    if (header === undefined || header.length === 0 || header.length > MAX_TOKEN_CHARS) {
      throw new HttpError(400, "malformed", "X-CAAR-Hop is missing or invalid");
    }
    const present = singleHeader(req, "x-caar-present");
    const outcome = await demo.call(header, body, present ?? null);
    sendJson(res, 200, {
      ok: true,
      tool: outcome.tool,
      result: outcome.result,
      receipt: outcome.receipt,
      server_capcert: outcome.serverCapcert,
      request_id: requestId,
    });
    return;
  }
  throw new HttpError(405, "method_not_allowed", "method is not allowed");
}

async function handleIssue(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  ip: string,
  limiters: { ipWrite: FixedWindowLimiter; clientWrite: FixedWindowLimiter },
): Promise<void> {
  assertAllowed(limiters.ipWrite.take(ip));
  requireJson(req);
  const raw = await readBody(req, runtime.limits.maxBodyBytes);
  const actor = await authenticate(runtime, req);
  assertClientLimit(actor, limiters.clientWrite);
  if (actor.kind !== "client") {
    throw new HttpError(403, "policy_denied", "admin credentials cannot issue certificates");
  }
  const client = actor.client;
  if (runtime.failures.isFlagged(`client:${client.clientId}`, runtime.clock().getTime())) {
    throw new DecoyRoute("flagged_client", raw);
  }
  if (client.disabled) {
    await recordDenial(runtime, requestId, client.clientId, "client_disabled");
    throw new HttpError(403, "client_disabled", "client is disabled");
  }
  let parsed: ReturnType<typeof parseIssueRequest>;
  try {
    parsed = parseIssueRequest(parseJsonObject(raw), { allowPq: runtime.allowPqSubjects });
  } catch (err) {
    if (err instanceof HttpError) {
      await recordDenial(runtime, requestId, client.clientId, err.code);
    }
    throw err;
  }
  try {
    verifyPop(parsed.subjectPublicKey, parsed.subjectAlg, singleHeader(req, "x-caar-pop"), raw);
  } catch (err) {
    await recordDenial(runtime, requestId, client.clientId, "pop_invalid", {
      subject_id: parsed.subjectId,
    });
    noteFailure(runtime, `client:${client.clientId}`, "pop_invalid");
    throw err;
  }
  try {
    const outcome = await issueCertificate(runtime, client, raw, parsed, idempotencyKey(req), requestId);
    sendJson(res, outcome.status, { ok: true, capcert: outcome.cert, request_id: requestId });
  } catch (err) {
    if (err instanceof HttpError && (err.status === 400 || err.status === 403 || err.status === 409)) {
      await recordDenial(runtime, requestId, client.clientId, err.code, {
        subject_id: parsed.subjectId,
        role: parsed.role,
        scopes: parsed.scopes,
        tools: parsed.tools,
        ttl_seconds: parsed.ttlSeconds,
      });
    }
    throw err;
  }
}

async function handleRevoke(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  ip: string,
  limiters: { ipWrite: FixedWindowLimiter; clientWrite: FixedWindowLimiter },
): Promise<void> {
  assertAllowed(limiters.ipWrite.take(ip));
  requireJson(req);
  const raw = await readBody(req, runtime.limits.maxBodyBytes);
  const actor = await authenticate(runtime, req);
  assertClientLimit(actor, limiters.clientWrite);
  if (actor.kind === "client" && actor.client.disabled) {
    throw new HttpError(403, "client_disabled", "client is disabled");
  }
  const body = parseJsonObject(raw);
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new HttpError(400, "malformed", "request body must be a JSON object");
  }
  const record = body as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (key !== "cert_id" && key !== "reason") {
      throw new HttpError(400, "malformed", "request has unknown fields");
    }
  }
  const certId = record.cert_id;
  if (typeof certId !== "string" || !CERT_ID_RE.test(certId)) {
    throw new HttpError(400, "malformed", "cert_id is invalid");
  }
  const result = await runtime.store.revoke({
    certId,
    actor: actor.kind === "admin" ? "admin" : actor.client.clientId,
    reason: reasonText(record.reason),
    ownerClientId: actor.kind === "admin" ? null : actor.client.clientId,
  });
  if (result === "missing" || result === "forbidden") {
    throw new HttpError(404, "not_found", "certificate was not found");
  }
  sendJson(res, 200, {
    ok: true,
    cert_id: certId,
    revoked: true,
    already: result === "already",
    request_id: requestId,
  });
}

async function handleClients(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  ip: string,
  limiters: { ipWrite: FixedWindowLimiter; clientWrite: FixedWindowLimiter },
  method: string,
): Promise<void> {
  if (method === "GET") {
    const actor = await authenticate(runtime, req);
    if (actor.kind !== "admin") {
      throw new HttpError(403, "policy_denied", "admin credentials are required");
    }
    const clients = await runtime.store.listClients();
    sendJson(res, 200, {
      ok: true,
      clients: clients.map((client) => ({
        client_id: client.clientId,
        disabled: client.disabled,
        policy: policyToJson(client.policy),
      })),
      request_id: requestId,
    });
    return;
  }
  assertAllowed(limiters.ipWrite.take(ip));
  requireJson(req);
  const raw = await readBody(req, runtime.limits.maxBodyBytes);
  const actor = await authenticate(runtime, req);
  assertClientLimit(actor, limiters.clientWrite);
  if (actor.kind !== "admin") {
    throw new HttpError(403, "policy_denied", "admin credentials are required");
  }
  const body = parseJsonObject(raw);
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new HttpError(400, "malformed", "request body must be a JSON object");
  }
  const record = body as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (key !== "client_id" && key !== "policy") {
      throw new HttpError(400, "malformed", "request has unknown fields");
    }
  }
  const clientId = record.client_id;
  if (typeof clientId !== "string" || !CLIENT_ID_RE.test(clientId) || clientId === "admin" || clientId === "demo") {
    throw new HttpError(400, "malformed", "client_id is invalid");
  }
  const policy = parseClientPolicy(record.policy, runtime.maxTtlSeconds, { allowPq: runtime.allowPqSubjects });
  let apiKey = "";
  let keyHash = "";
  for (let attempt = 0; attempt < 3; attempt += 1) {
    apiKey = generateApiKey();
    const hash = hashApiKey(apiKey, runtime.pepper);
    if (hash.length === runtime.adminKeyHash.length && timingSafeEqual(hash, runtime.adminKeyHash)) {
      continue;
    }
    keyHash = hash.toString("hex");
    break;
  }
  if (keyHash === "") {
    throw new HttpError(500, "internal", "request failed");
  }
  const created = await runtime.store.createClient({ clientId, keyHash, policy });
  if (created === "exists") {
    throw new HttpError(409, "client_exists", "client_id or key is already registered");
  }
  await runtime.store.audit({
    event: "client_created",
    clientId,
    certId: null,
    detail: { request_id: requestId },
  });
  runtime.logger.info("client_created", { request_id: requestId, client_id: clientId });
  sendJson(res, 201, { ok: true, client_id: clientId, api_key: apiKey, request_id: requestId });
}

async function handleDisable(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  ip: string,
  limiters: { ipWrite: FixedWindowLimiter; clientWrite: FixedWindowLimiter },
  clientId: string,
): Promise<void> {
  assertAllowed(limiters.ipWrite.take(ip));
  requireJson(req);
  const raw = await readBody(req, runtime.limits.maxBodyBytes);
  const actor = await authenticate(runtime, req);
  assertClientLimit(actor, limiters.clientWrite);
  if (actor.kind !== "admin") {
    throw new HttpError(403, "policy_denied", "admin credentials are required");
  }
  const body = parseJsonObject(raw);
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new HttpError(400, "malformed", "request body must be a JSON object");
  }
  const record = body as Record<string, unknown>;
  if (Object.keys(record).some((key) => key !== "disabled") || typeof record.disabled !== "boolean") {
    throw new HttpError(400, "malformed", "disabled must be a boolean");
  }
  const result = await runtime.store.setDisabled(clientId, record.disabled);
  if (result === "missing") {
    throw new HttpError(404, "not_found", "client was not found");
  }
  await runtime.store.audit({
    event: record.disabled ? "client_disabled" : "client_enabled",
    clientId,
    certId: null,
    detail: { request_id: requestId },
  });
  sendJson(res, 200, { ok: true, client_id: clientId, disabled: record.disabled, request_id: requestId });
}

async function handleAudit(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  url: URL,
): Promise<void> {
  const actor = await authenticate(runtime, req);
  if (actor.kind !== "admin") {
    throw new HttpError(403, "policy_denied", "admin credentials are required");
  }
  const rawLimit = url.searchParams.get("limit") ?? "50";
  if (!/^[0-9]+$/.test(rawLimit)) {
    throw new HttpError(400, "malformed", "limit is invalid");
  }
  const limit = Number(rawLimit);
  if (limit < 1 || limit > 200) {
    throw new HttpError(400, "malformed", "limit is invalid");
  }
  const events = await runtime.store.recentAudit(limit);
  sendJson(res, 200, {
    ok: true,
    events: events.map((event) => ({
      event: event.event,
      client_id: event.clientId,
      cert_id: event.certId,
      detail: event.detail,
    })),
    request_id: requestId,
  });
}

async function handleAdminSession(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  ip: string,
  ipWrite: FixedWindowLimiter,
): Promise<void> {
  assertAllowed(ipWrite.take(ip));
  await readBody(req, 1_024);
  const actor = await authenticate(runtime, req, { totpOnly: true });
  if (actor.kind !== "admin") {
    throw new HttpError(403, "policy_denied", "admin credentials are required");
  }
  const session = runtime.openAdminSession(runtime.clock());
  await runtime.store.audit({ event: "admin_session", clientId: null, certId: null, detail: { request_id: requestId } });
  runtime.alerts.notify("admin_session_opened", { ip, expires_at: session.expiresAt.toISOString() });
  sendJson(res, 200, {
    ok: true,
    session: session.token,
    expires_at: session.expiresAt.toISOString(),
    header: "X-CAAR-Admin-Session",
    request_id: requestId,
  });
}

/**
 * Break-glass: accept a root-signed `caar.root-revocation/v1` at any time,
 * with no credential. It must verify under the pinned root for this party.
 * It is stored, applied to the trust document at once, and alerted.
 */
async function handleRootRevocation(
  runtime: Runtime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  requestId: string,
  ip: string,
  ipWrite: FixedWindowLimiter,
): Promise<void> {
  assertAllowed(ipWrite.take(ip));
  requireJson(req);
  const raw = await readBody(req, Math.min(runtime.limits.maxBodyBytes, 16_384));
  let verified;
  try {
    verified = verifyRootRevocation(parseJsonObject(raw), runtime.chain.root, { partyId: runtime.partyId });
  } catch {
    noteFailure(runtime, `ip:${ip}`, "root_revocation_invalid");
    throw new HttpError(400, "malformed", "root revocation did not verify under the pinned root");
  }
  const stored = await runtime.store.saveRootRevocation({
    revocationId: verified.revocationId,
    keyId: verified.keyId,
    document: verified.document,
  });
  await runtime.applyRootRevocation(verified);
  if (stored === "created") {
    await runtime.store.audit({
      event: "root_revocation",
      clientId: null,
      certId: null,
      detail: { request_id: requestId, revocation_id: verified.revocationId, key_id: verified.keyId },
    });
    runtime.logger.info("root_revocation_applied", {
      revocation_id: verified.revocationId,
      key_id: verified.keyId,
      active_key_id: runtime.activeKeyId,
    });
    runtime.alerts.notify("root_revocation_applied", {
      revocation_id: verified.revocationId,
      key_id: verified.keyId,
      active_key_revoked: verified.keyId === runtime.activeKeyId,
      ip,
    });
  }
  sendJson(res, 200, {
    ok: true,
    revocation_id: verified.revocationId,
    key_id: verified.keyId,
    already: stored === "exists",
    request_id: requestId,
  });
}
