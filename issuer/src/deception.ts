/**
 * Deception: decoy routing for suspicious requests.
 *
 * Routed to the decoy (server-side proxy, never a redirect), with an alert:
 *
 * - an admin route without the real admin key, at any time of day;
 * - any use of the configured decoy admin key;
 * - bait routes (`/admin`, `/.env`, `/v1/admin/keys/export`, ...);
 * - a source (IP or API client) over the failure threshold for failed admin
 *   auth, failed API-key auth, or failed CapCert proof of possession.
 *
 * The real admin key outside the admin window is alerted and gets the normal
 * 404. The decoy never answers the real admin key or a revocation, because its
 * success would be fabricated.
 *
 * With no decoy URL configured, the response is the service's normal 404.
 * Credentials (Authorization, TOTP, PoP, cookies) are never forwarded; the
 * decoy gets a short SHA-256 fingerprint of the presented bearer token.
 */

import { createHash } from "node:crypto";
import type http from "node:http";
import { ConfigError } from "./http-error.js";

export const DEFAULT_BAIT_PATHS: readonly string[] = Object.freeze([
  "/admin",
  "/admin/login",
  "/administrator",
  "/.env",
  "/.env.production",
  "/.git/config",
  "/.aws/credentials",
  "/config.json",
  "/wp-login.php",
  "/phpmyadmin",
  "/server-status",
  "/api/admin",
  "/v1/admin/keys",
  "/v1/admin/keys/export",
  "/v1/admin/export",
  "/v1/admin/backup",
  "/v1/admin/root",
  "/v1/keys/export",
]);

export interface DeceptionConfig {
  decoyUrl: string | null;
  /** Sent as `x-caar-decoy-relay` so the decoy can trust the forwarded source IP. */
  relayToken: string | null;
  timeoutMs: number;
  baitPaths: ReadonlySet<string>;
  decoyAdminKeyHash: Buffer | null;
  failureThreshold: number;
  failureWindowMs: number;
  flagMs: number;
  maxTracked: number;
}

/** Bounded failure counter. The oldest entry is evicted when full (fails open: no lockout of real users). */
export class FailureTracker {
  private readonly entries = new Map<string, { start: number; count: number; flaggedUntil: number }>();

  constructor(
    private readonly threshold: number,
    private readonly windowMs: number,
    private readonly flagMs: number,
    private readonly maxTracked: number,
  ) {}

  get size(): number {
    return this.entries.size;
  }

  /** Count one failure. Returns true when this failure crosses the threshold. */
  record(key: string, now: number): boolean {
    let entry = this.entries.get(key);
    if (entry !== undefined) {
      this.entries.delete(key);
    }
    if (entry === undefined || (now - entry.start >= this.windowMs && entry.flaggedUntil <= now)) {
      entry = { start: now, count: 0, flaggedUntil: 0 };
    }
    entry.count += 1;
    let crossed = false;
    if (entry.count >= this.threshold && entry.flaggedUntil <= now) {
      entry.flaggedUntil = now + this.flagMs;
      crossed = true;
    }
    this.entries.set(key, entry);
    while (this.entries.size > this.maxTracked) {
      const oldest = this.entries.keys().next().value as string;
      this.entries.delete(oldest);
    }
    return crossed;
  }

  isFlagged(key: string, now: number): boolean {
    const entry = this.entries.get(key);
    return entry !== undefined && entry.flaggedUntil > now;
  }
}

export function isBaitPath(config: DeceptionConfig, path: string): boolean {
  const normal = path.length > 1 && path.endsWith("/") ? path.slice(0, -1) : path;
  return config.baitPaths.has(normal.toLowerCase());
}

export function tokenFingerprint(token: string | null): string | null {
  return token === null ? null : createHash("sha256").update(token).digest("hex").slice(0, 16);
}

const FORWARD_HEADERS = ["accept", "accept-language", "content-type", "user-agent", "referer", "origin"];

function drain(req: http.IncomingMessage, max: number): Promise<Buffer> {
  return new Promise((resolve) => {
    if (req.readableEnded) {
      resolve(Buffer.alloc(0));
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total <= max) {
        chunks.push(chunk);
      }
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", () => resolve(Buffer.concat(chunks)));
    req.on("close", () => resolve(Buffer.concat(chunks)));
  });
}

export function notFoundBody(requestId: string): Record<string, unknown> {
  return { ok: false, error: "not_found", message: "not found", request_id: requestId };
}

function sendNotFound(res: http.ServerResponse, requestId: string): void {
  if (res.headersSent || res.writableEnded) {
    return;
  }
  const raw = Buffer.from(JSON.stringify(notFoundBody(requestId)));
  res.writeHead(404, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(raw.length),
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
  });
  res.end(raw);
}

/**
 * Proxy the request to the decoy and relay its answer. Falls back to the
 * normal 404 when no decoy is set or the decoy fails.
 */
export async function proxyToDecoy(
  config: DeceptionConfig,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  options: { requestId: string; reason: string; ip: string; bearer: string | null; body: Buffer | null; maxBody: number },
): Promise<void> {
  const body = options.body ?? (await drain(req, options.maxBody));
  if (config.decoyUrl === null) {
    sendNotFound(res, options.requestId);
    return;
  }
  const target = new URL(req.url ?? "/", config.decoyUrl);
  const base = new URL(config.decoyUrl);
  target.protocol = base.protocol;
  target.host = base.host;
  const headers: Record<string, string> = {
    "x-caar-decoy-reason": options.reason,
    "x-caar-decoy-source-ip": options.ip,
    "x-caar-decoy-request-id": options.requestId,
  };
  const fingerprint = tokenFingerprint(options.bearer);
  if (fingerprint !== null) {
    headers["x-caar-decoy-auth-fp"] = fingerprint;
  }
  if (config.relayToken !== null) {
    headers["x-caar-decoy-relay"] = config.relayToken;
  }
  for (const name of FORWARD_HEADERS) {
    const value = req.headers[name];
    if (typeof value === "string") {
      headers[name] = value.slice(0, 1_024);
    }
  }
  const method = (req.method ?? "GET").toUpperCase();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.timeoutMs);
  timer.unref?.();
  try {
    const response = await fetch(target, {
      method,
      headers,
      body: method === "GET" || method === "HEAD" ? undefined : body,
      redirect: "manual",
      signal: controller.signal,
    });
    const raw = Buffer.from(await response.arrayBuffer());
    if (res.headersSent || res.writableEnded) {
      return;
    }
    const status = response.status >= 200 && response.status <= 599 ? response.status : 404;
    const contentType = response.headers.get("content-type") ?? "application/json; charset=utf-8";
    const capped = raw.subarray(0, 1_048_576);
    res.writeHead(status, {
      "content-type": contentType,
      "content-length": String(capped.length),
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
    });
    res.end(capped);
  } catch {
    sendNotFound(res, options.requestId);
  } finally {
    clearTimeout(timer);
  }
}

function intOr(raw: string | undefined, fallback: number, min: number, max: number, name: string): number {
  if (raw === undefined || raw === "") {
    return fallback;
  }
  if (!/^[0-9]+$/.test(raw) || Number(raw) < min || Number(raw) > max) {
    throw new ConfigError(`${name} must be an integer from ${min} to ${max}`);
  }
  return Number(raw);
}

export function parseDeception(
  env: NodeJS.ProcessEnv,
  mode: "production" | "demo",
  hashKey: (token: string) => Buffer,
): DeceptionConfig {
  let decoyUrl: string | null = null;
  const rawUrl = env.CAAR_ISSUER_DECOY_URL;
  if (rawUrl !== undefined && rawUrl !== "") {
    let url: URL;
    try {
      url = new URL(rawUrl);
    } catch {
      throw new ConfigError("CAAR_ISSUER_DECOY_URL is not a URL");
    }
    const local = url.hostname === "127.0.0.1" || url.hostname === "localhost";
    const railwayInternal = url.hostname.endsWith(".railway.internal");
    if (url.protocol !== "https:" && !(url.protocol === "http:" && (local || railwayInternal || mode === "demo"))) {
      throw new ConfigError("CAAR_ISSUER_DECOY_URL must be https (or http on *.railway.internal)");
    }
    decoyUrl = `${url.protocol}//${url.host}`;
  }
  const relay = env.CAAR_ISSUER_DECOY_RELAY_TOKEN;
  const decoyKey = env.CAAR_ISSUER_DECOY_ADMIN_KEY;
  if (decoyKey !== undefined && decoyKey !== "" && !/^[A-Za-z0-9._~+-]{16,256}$/.test(decoyKey)) {
    throw new ConfigError("CAAR_ISSUER_DECOY_ADMIN_KEY must be 16-256 URL-safe characters");
  }
  const extra = (env.CAAR_ISSUER_BAIT_PATHS ?? "")
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0);
  for (const item of extra) {
    if (!/^\/[A-Za-z0-9._~/-]{0,200}$/.test(item)) {
      throw new ConfigError("CAAR_ISSUER_BAIT_PATHS entries must be absolute paths");
    }
  }
  return {
    decoyUrl,
    relayToken: relay !== undefined && relay !== "" ? relay : null,
    timeoutMs: intOr(env.CAAR_ISSUER_DECOY_TIMEOUT_MS, 3_000, 100, 10_000, "CAAR_ISSUER_DECOY_TIMEOUT_MS"),
    baitPaths: new Set([...DEFAULT_BAIT_PATHS.map((item) => item.toLowerCase()), ...extra]),
    decoyAdminKeyHash: decoyKey !== undefined && decoyKey !== "" ? hashKey(decoyKey) : null,
    failureThreshold: intOr(env.CAAR_ISSUER_FAILURE_THRESHOLD, 10, 2, 1_000, "CAAR_ISSUER_FAILURE_THRESHOLD"),
    failureWindowMs:
      intOr(env.CAAR_ISSUER_FAILURE_WINDOW_SECONDS, 600, 10, 86_400, "CAAR_ISSUER_FAILURE_WINDOW_SECONDS") * 1000,
    flagMs: intOr(env.CAAR_ISSUER_FAILURE_FLAG_SECONDS, 3_600, 10, 604_800, "CAAR_ISSUER_FAILURE_FLAG_SECONDS") * 1000,
    maxTracked: intOr(env.CAAR_ISSUER_FAILURE_MAX_TRACKED, 10_000, 10, 1_000_000, "CAAR_ISSUER_FAILURE_MAX_TRACKED"),
  };
}
