/**
 * caar-decoy: a deception endpoint for the CAAR issuer.
 *
 * It holds no real keys and no real data. Every response is fabricated.
 * Every request is logged as one JSON line on stdout (source IP, headers,
 * user agent, path, timing) and reported to an optional webhook
 * (Slack/Discord-compatible JSON, rate-limited, never blocking).
 *
 * Log and report only. This service never scans, probes, or attacks the
 * source of a request ("hack-back"). See README.md.
 */

import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import http from "node:http";

export const VERSION = "0.7.0";
const MAX_BODY = 16_384;
const SENSITIVE = new Set(["authorization", "cookie", "x-caar-admin-totp", "x-caar-admin-session", "x-caar-pop", "x-caar-decoy-relay", "proxy-authorization"]);

function fingerprint(value) {
  return createHash("sha256").update(String(value)).digest("hex").slice(0, 16);
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

function clean(value, max = 512) {
  return String(value).replace(/[^\u0020-\u007e]/g, "?").slice(0, max);
}

/** Headers as logged: credentials become fingerprints, nothing else is dropped. */
export function loggedHeaders(headers) {
  const out = {};
  for (const [name, raw] of Object.entries(headers)) {
    const value = Array.isArray(raw) ? raw.join(", ") : String(raw ?? "");
    out[name] = SENSITIVE.has(name) ? `[redacted sha256:${fingerprint(value)}]` : clean(value);
  }
  return out;
}

/** Source IP: the issuer's relayed value when the relay token matches, else the proxy header or socket. */
export function sourceIp(req, relayToken) {
  const relay = req.headers["x-caar-decoy-relay"];
  const relayed = req.headers["x-caar-decoy-source-ip"];
  if (relayToken && typeof relay === "string" && safeEqual(relay, relayToken) && typeof relayed === "string") {
    return { ip: clean(relayed, 64), via: "issuer" };
  }
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.length > 0) {
    return { ip: clean(forwarded.split(",")[0].trim(), 64), via: "proxy" };
  }
  return { ip: clean(req.socket.remoteAddress ?? "unknown", 64), via: "socket" };
}

export class Alerter {
  constructor({ url, maxPerMinute = 10, timeoutMs = 3_000, fetchImpl = globalThis.fetch, now = Date.now, log }) {
    this.url = url || null;
    this.maxPerMinute = maxPerMinute;
    this.timeoutMs = timeoutMs;
    this.fetchImpl = fetchImpl;
    this.now = now;
    this.log = log;
    this.windowStart = 0;
    this.sent = 0;
    this.suppressed = 0;
    this.pending = new Set();
  }

  notify(event, fields) {
    try {
      if (this.url === null) return;
      const now = this.now();
      if (now - this.windowStart >= 60_000) {
        this.windowStart = now;
        this.sent = 0;
      }
      if (this.sent >= this.maxPerMinute || this.pending.size >= 32) {
        this.suppressed += 1;
        return;
      }
      this.sent += 1;
      const extra = this.suppressed > 0 ? ` (${this.suppressed} suppressed)` : "";
      this.suppressed = 0;
      const detail = Object.entries(fields)
        .map(([key, value]) => `${key}=${clean(typeof value === "string" ? value : JSON.stringify(value), 200)}`)
        .join(" ");
      const text = `[caar-decoy] ${event}${extra}: ${detail}`.slice(0, 1_900);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      timer.unref?.();
      const job = Promise.resolve()
        .then(() =>
          this.fetchImpl(this.url, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ text, content: text, username: "caar-decoy" }),
            redirect: "error",
            signal: controller.signal,
          }),
        )
        .then(
          () => {},
          () => this.log({ event: "alert_failed" }),
        )
        .finally(() => {
          clearTimeout(timer);
          this.pending.delete(job);
        });
      this.pending.add(job);
    } catch {
      // Alerting never affects a response.
    }
  }

  async idle() {
    while (this.pending.size > 0) {
      await Promise.allSettled([...this.pending]);
    }
  }
}

function fakeKeyB64(bytes) {
  return randomBytes(bytes).toString("base64url");
}

function fakePem() {
  const body = randomBytes(150).toString("base64").replace(/(.{64})/g, "$1\n");
  return `-----BEGIN ENCRYPTED PRIVATE KEY-----\n${body}\n-----END ENCRYPTED PRIVATE KEY-----\n`;
}

/** Fabricated responses. Canary values (honeytokens) are served where an attacker would look. */
export function fakeResponse(method, path, canary, requestId) {
  const json = (status, body) => ({ status, type: "application/json; charset=utf-8", body: JSON.stringify(body) });
  const lower = path.toLowerCase();
  if (lower === "/health") return json(200, { ok: true });
  if (lower === "/.env" || lower.startsWith("/.env.")) {
    const lines = [
      "NODE_ENV=production",
      "CAAR_ISSUER_MODE=production",
      `CAAR_ISSUER_ADMIN_KEY=${canary.adminKey ?? `cak_${fakeKeyB64(32)}`}`,
      `AWS_ACCESS_KEY_ID=${canary.awsAccessKeyId ?? `AKIA${randomBytes(8).toString("hex").toUpperCase()}`}`,
      `AWS_SECRET_ACCESS_KEY=${canary.awsSecretAccessKey ?? fakeKeyB64(30)}`,
      "AWS_REGION=us-east-1",
    ];
    return { status: 200, type: "text/plain; charset=utf-8", body: `${lines.join("\n")}\n` };
  }
  if (lower === "/.aws/credentials") {
    const body = `[default]\naws_access_key_id = ${canary.awsAccessKeyId ?? "AKIAIOSFODNN7EXAMPLE"}\naws_secret_access_key = ${canary.awsSecretAccessKey ?? fakeKeyB64(30)}\n`;
    return { status: 200, type: "text/plain; charset=utf-8", body };
  }
  if (lower === "/.git/config") {
    return { status: 200, type: "text/plain; charset=utf-8", body: "[core]\n\trepositoryformatversion = 0\n\tbare = false\n" };
  }
  if (/^\/v1\/(admin\/)?keys(\/export)?$/.test(lower) || lower === "/v1/admin/export" || lower === "/v1/admin/backup" || lower === "/v1/admin/root") {
    return json(200, {
      ok: true,
      keys: [
        { key_id: "ed-2025", alg: "EdDSA", encrypted_pkcs8_pem: canary.keyFile ?? fakePem(), passphrase_env: "CAAR_ISSUER_KEY_PASS" },
      ],
      request_id: requestId,
    });
  }
  if (lower === "/v1/admin/clients" && method === "GET") {
    return json(200, {
      ok: true,
      clients: [
        { client_id: "ten-exchange", disabled: false, policy: { rules: [{ subject_id: "adapter-1", roles: ["caller"], scopes: ["trade.read"], tools: ["book.top"], max_ttl_seconds: 900 }] } },
        { client_id: "ops-console", disabled: false, policy: { rules: [] } },
      ],
      request_id: requestId,
    });
  }
  if (lower === "/v1/admin/clients" && method === "POST") {
    return json(201, { ok: true, client_id: `client-${randomBytes(3).toString("hex")}`, api_key: `cak_${fakeKeyB64(32)}`, request_id: requestId });
  }
  if (lower === "/v1/admin/session" && method === "POST") {
    return json(200, { ok: true, session: `cas_${fakeKeyB64(24)}`, expires_at: new Date(Date.now() + 60_000).toISOString(), request_id: requestId });
  }
  if (lower === "/v1/admin/audit") {
    return json(200, { ok: true, events: [], request_id: requestId });
  }
  if (lower.startsWith("/v1/admin/")) {
    return json(200, { ok: true, request_id: requestId });
  }
  if (lower === "/v1/capcerts" && method === "POST") {
    const now = Math.floor(Date.now() / 1000) * 1000;
    return json(201, {
      ok: true,
      capcert: {
        v: "caar.capcert/v0",
        cert_id: randomUUID(),
        issuer_key_id: "ed-2026",
        not_before: new Date(now).toISOString().replace(".000", ""),
        not_after: new Date(now + 300_000).toISOString().replace(".000", ""),
        signature: fakeKeyB64(64),
      },
      request_id: requestId,
    });
  }
  if (lower === "/v1/revocations" && method === "POST") {
    return json(200, { ok: true, revoked: true, already: false, request_id: requestId });
  }
  if (lower === "/admin" || lower === "/admin/login" || lower === "/administrator" || lower === "/wp-login.php" || lower === "/phpmyadmin") {
    return { status: 200, type: "text/html; charset=utf-8", body: "<!doctype html><title>Sign in</title><form method=post><input name=user><input name=password type=password><button>Sign in</button></form>" };
  }
  return json(404, { ok: false, error: "not_found", message: "not found", request_id: requestId });
}

export function createDecoy(options = {}) {
  const env = options.env ?? process.env;
  const write = options.write ?? ((line) => process.stdout.write(`${line}\n`));
  const log = (fields) => write(JSON.stringify({ ts: new Date().toISOString(), service: "caar-decoy", ...fields }));
  const relayToken = env.DECOY_RELAY_TOKEN || null;
  const delayMs = Number(env.DECOY_DELAY_MS ?? "120");
  const canary = {
    adminKey: env.DECOY_CANARY_ADMIN_KEY || null,
    awsAccessKeyId: env.DECOY_CANARY_AWS_ACCESS_KEY_ID || null,
    awsSecretAccessKey: env.DECOY_CANARY_AWS_SECRET_ACCESS_KEY || null,
    keyFile: env.DECOY_CANARY_KEY_FILE_PEM ? env.DECOY_CANARY_KEY_FILE_PEM.replace(/\\n/g, "\n") : null,
  };
  const alerter =
    options.alerter ??
    new Alerter({
      url: env.DECOY_ALERT_WEBHOOK_URL,
      maxPerMinute: Number(env.DECOY_ALERT_MAX_PER_MINUTE ?? "10"),
      fetchImpl: options.fetchImpl,
      log,
    });

  const server = http.createServer((req, res) => {
    const started = process.hrtime.bigint();
    const requestId = randomBytes(16).toString("hex");
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size <= MAX_BODY) chunks.push(chunk);
    });
    req.on("error", () => {});
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      let path = "/";
      let query = "";
      try {
        const url = new URL(req.url ?? "/", "http://decoy.local");
        path = url.pathname;
        query = url.search.slice(0, 512);
      } catch {
        path = clean(req.url ?? "/", 512);
      }
      const method = clean(req.method ?? "GET", 16);
      const { ip, via } = sourceIp(req, relayToken);
      const relayed = via === "issuer";
      const reason = relayed && typeof req.headers["x-caar-decoy-reason"] === "string" ? clean(req.headers["x-caar-decoy-reason"], 64) : "direct";
      const answer = fakeResponse(method, path, canary, requestId);
      const finish = () => {
        res.writeHead(answer.status, {
          "content-type": answer.type,
          "content-length": String(Buffer.byteLength(answer.body)),
          "x-request-id": requestId,
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        });
        res.end(answer.body);
        const durationMs = Number(process.hrtime.bigint() - started) / 1e6;
        const record = {
          event: "decoy_hit",
          request_id: requestId,
          issuer_request_id: relayed ? clean(req.headers["x-caar-decoy-request-id"] ?? "", 64) || null : null,
          reason,
          ip,
          ip_source: via,
          method,
          path: clean(path, 512),
          query,
          user_agent: clean(req.headers["user-agent"] ?? "", 512),
          auth_fp: relayed ? clean(req.headers["x-caar-decoy-auth-fp"] ?? "", 32) || null : null,
          headers: loggedHeaders(req.headers),
          body_bytes: size,
          body_sha256: createHash("sha256").update(body).digest("hex"),
          status: answer.status,
          duration_ms: Math.round(durationMs * 1000) / 1000,
        };
        log(record);
        alerter.notify("decoy_hit", { reason, ip, method, path: record.path, user_agent: record.user_agent, status: answer.status });
      };
      if (delayMs > 0) {
        setTimeout(finish, delayMs + Math.floor(Math.random() * delayMs));
      } else {
        finish();
      }
    });
  });
  server.requestTimeout = 10_000;
  server.headersTimeout = 10_000;
  return { server, alerter };
}

const invoked = process.argv[1] ?? "";
if (invoked.endsWith("server.js")) {
  const { server } = createDecoy();
  const port = Number(process.env.PORT ?? "8080");
  server.listen(port, "0.0.0.0", () => {
    process.stdout.write(`${JSON.stringify({ ts: new Date().toISOString(), service: "caar-decoy", event: "listening", port, version: VERSION })}\n`);
  });
  for (const signal of ["SIGTERM", "SIGINT"]) {
    process.on(signal, () => server.close(() => process.exit(0)));
  }
}
