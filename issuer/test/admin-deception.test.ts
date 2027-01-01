import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { generatePrivateKey } from "caar-mcp";
import { parseAdminWindow, windowOpen, windowRemainingSeconds, DEMO_ADMIN_WINDOW, type AdminWindow } from "../src/admin-window.js";
import { WebhookAlerter, alertUrlFromEnv } from "../src/alert.js";
import { hashApiKey } from "../src/api-key.js";
import { FailureTracker, parseDeception } from "../src/deception.js";
import { createLogger } from "../src/log.js";
import { TotpVerifier, base32Decode, base32Encode, hotp, totpAt } from "../src/totp.js";
import {
  ADMIN_KEY,
  EXAMPLE_WINDOW_ENV,
  MemoryAlerts,
  PEPPER,
  TEST_TOTP_SECRET,
  adminCreateClient,
  callerPolicy,
  postIssue,
  startFixture,
  type Fixture,
} from "./helpers.js";

const open: Array<{ close(): Promise<void> }> = [];
afterEach(async () => {
  while (open.length > 0) {
    await open.pop()?.close();
  }
});

async function boot(options: Parameters<typeof startFixture>[0] = {}): Promise<Fixture> {
  const fixture = await startFixture(options);
  open.push(fixture);
  return fixture;
}

// EXAMPLE_WINDOW_ENV, parsed.
const EXAMPLE: AdminWindow = { startSeconds: 8 * 3600 + 40 * 60, durationSeconds: 90, skewSeconds: 20, timeZone: "Europe/Berlin" };
const EXAMPLE_ENV: NodeJS.ProcessEnv = EXAMPLE_WINDOW_ENV;
const at = (iso: string): Date => new Date(iso);

function zoneParts(instant: Date, timeZone: string): { y: number; m: number; d: number; h: number; min: number; s: number } {
  const fmt = new Intl.DateTimeFormat("en-US", {
    timeZone,
    hourCycle: "h23",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
  const bag: Record<string, string> = {};
  for (const part of fmt.formatToParts(instant)) {
    if (part.type !== "literal") {
      bag[part.type] = part.value;
    }
  }
  return {
    y: Number(bag.year),
    m: Number(bag.month),
    d: Number(bag.day),
    h: Number(bag.hour) % 24,
    min: Number(bag.minute),
    s: Number(bag.second),
  };
}

/** UTC milliseconds of a civil time in `timeZone`. */
function utcOfLocal(timeZone: string, y: number, m: number, d: number, hour: number, minute: number, second: number): number {
  const civilAsUtc = Date.UTC(y, m - 1, d, hour, minute, second);
  const offsetAt = (guess: number): number => {
    const seen = zoneParts(new Date(guess), timeZone);
    return Date.UTC(seen.y, seen.m - 1, seen.d, seen.h, seen.min, seen.s) - guess;
  };
  // Treating the civil time as UTC is off by the zone offset. Recompute the
  // offset at the corrected instant in case that guess crossed a DST change.
  const corrected = civilAsUtc - offsetAt(civilAsUtc);
  return civilAsUtc - offsetAt(corrected);
}

/**
 * The latest `timeZone` civil time that is already in the past.
 *
 * A booted fixture mints its issuer delegation at the test clock, then
 * measures a sample hop on the wall clock. The frozen instant has to stay
 * inside that delegation, so calendar-sensitive tests pick a recent local
 * time instead of a fixed date.
 */
function recentLocal(timeZone: string, hour: number, minute: number, second: number): number {
  const now = Date.now();
  for (let back = 0; back < 4; back++) {
    const day = zoneParts(new Date(now - back * 86_400_000), timeZone);
    const instant = utcOfLocal(timeZone, day.y, day.m, day.d, hour, minute, second);
    if (instant <= now - 2_000) {
      return instant;
    }
  }
  throw new Error(`no recent ${timeZone} local time`);
}

describe("admin window (example: 08:40 Europe/Berlin, 90 s, 20 s skew)", () => {
  it("follows the wall clock across DST", () => {
    // Summer (CEST, UTC+2): 08:40 is 06:40Z.
    expect(windowOpen(EXAMPLE, at("2026-07-01T06:40:30Z"))).toBe(true);
    expect(windowOpen(EXAMPLE, at("2026-07-01T07:40:30Z"))).toBe(false);
    // Winter (CET, UTC+1): 08:40 is 07:40Z.
    expect(windowOpen(EXAMPLE, at("2026-12-09T07:40:30Z"))).toBe(true);
    expect(windowOpen(EXAMPLE, at("2026-12-09T06:40:30Z"))).toBe(false);
    // Transition days: 2026-03-29 (spring forward) and 2026-10-25 (fall back), both at 01:00Z.
    expect(windowOpen(EXAMPLE, at("2026-03-28T07:40:10Z"))).toBe(true);
    expect(windowOpen(EXAMPLE, at("2026-03-29T06:40:10Z"))).toBe(true);
    expect(windowOpen(EXAMPLE, at("2026-03-29T07:40:10Z"))).toBe(false);
    expect(windowOpen(EXAMPLE, at("2026-10-24T06:40:10Z"))).toBe(true);
    expect(windowOpen(EXAMPLE, at("2026-10-25T07:40:10Z"))).toBe(true);
    expect(windowOpen(EXAMPLE, at("2026-10-25T06:40:10Z"))).toBe(false);
  });

  it("opens at start - skew and closes at start + duration + skew", () => {
    expect(windowOpen(EXAMPLE, at("2026-12-09T07:39:39Z"))).toBe(false);
    expect(windowOpen(EXAMPLE, at("2026-12-09T07:39:40Z"))).toBe(true);
    expect(windowOpen(EXAMPLE, at("2026-12-09T07:41:49Z"))).toBe(true);
    expect(windowOpen(EXAMPLE, at("2026-12-09T07:41:50Z"))).toBe(false);
    expect(windowRemainingSeconds(EXAMPLE, at("2026-12-09T07:40:00Z"))).toBe(110);
    const noSkew = { ...EXAMPLE, skewSeconds: 0 };
    expect(windowOpen(noSkew, at("2026-12-09T07:39:59Z"))).toBe(false);
    expect(windowOpen(noSkew, at("2026-12-09T07:41:29Z"))).toBe(true);
    expect(windowOpen(noSkew, at("2026-12-09T07:41:30Z"))).toBe(false);
    // Midnight windows wrap the day.
    const midnight = { ...EXAMPLE, startSeconds: 0, timeZone: "UTC" };
    expect(windowOpen(midnight, at("2026-12-09T23:59:50Z"))).toBe(true);
    expect(windowOpen(midnight, at("2026-12-10T00:01:40Z"))).toBe(true);
    expect(windowOpen(midnight, at("2026-12-10T00:01:50Z"))).toBe(false);
  });

  it("parses configuration and keeps `always` demo-only", () => {
    expect(parseAdminWindow(EXAMPLE_ENV, "production")).toEqual(EXAMPLE);
    // Production has no default: each setting is required, and only its name is reported.
    for (const name of Object.keys(EXAMPLE_ENV)) {
      expect(() => parseAdminWindow({ ...EXAMPLE_ENV, [name]: undefined }, "production")).toThrow(
        new RegExp(`requires ${name}$`),
      );
      expect(() => parseAdminWindow({ ...EXAMPLE_ENV, [name]: "" }, "production")).toThrow(new RegExp(`requires ${name}$`));
    }
    expect(parseAdminWindow({}, "demo")).toEqual(DEMO_ADMIN_WINDOW);
    const withEnv = (extra: NodeJS.ProcessEnv) => () => parseAdminWindow({ ...EXAMPLE_ENV, ...extra }, "production");
    expect(withEnv({ CAAR_ISSUER_ADMIN_WINDOW: "always" })).toThrow(/demo-only/);
    expect(parseAdminWindow({ CAAR_ISSUER_ADMIN_WINDOW: "always" }, "demo").startSeconds).toBeNull();
    expect(withEnv({ CAAR_ISSUER_ADMIN_WINDOW: "25:00" })).toThrow(/HH:MM/);
    expect(withEnv({ CAAR_ISSUER_ADMIN_WINDOW_TZ: "Mars/Base" })).toThrow(/time zone/);
    expect(withEnv({ CAAR_ISSUER_ADMIN_WINDOW_SKEW_SECONDS: "500" })).toThrow(/integer from/);
  });
});

describe("TOTP (RFC 6238)", () => {
  const secret = Buffer.from("12345678901234567890", "ascii");

  it("matches the RFC 6238 SHA-1 test vectors", () => {
    const vectors: Array<[number, string]> = [
      [59, "94287082"],
      [1111111109, "07081804"],
      [1111111111, "14050471"],
      [1234567890, "89005924"],
      [2000000000, "69279037"],
      [20000000000, "65353130"],
    ];
    for (const [seconds, code] of vectors) {
      expect(totpAt(secret, new Date(seconds * 1000), 30, 8)).toBe(code);
    }
    expect(hotp(secret, 0)).toBe("755224");
    expect(base32Decode(TEST_TOTP_SECRET)).toEqual(secret);
    expect(base32Encode(secret)).toBe(TEST_TOTP_SECRET);
  });

  it("accepts one step of drift and refuses replays", () => {
    const verifier = new TotpVerifier(secret);
    const now = new Date("2026-12-09T17:00:10Z");
    const code = totpAt(secret, now);
    expect(verifier.verify(code, now)).toBe("ok");
    expect(verifier.verify(code, now)).toBe("replayed");
    expect(verifier.verify(code, new Date(now.getTime() + 30_000))).toBe("replayed");
    const previous = totpAt(secret, new Date(now.getTime() - 30_000));
    expect(verifier.verify(previous, now)).toBe("replayed");
    const next = new Date(now.getTime() + 30_000);
    expect(verifier.verify(totpAt(secret, next), next)).toBe("ok");
    expect(verifier.verify("000000", next)).toBe("invalid");
    expect(verifier.verify(undefined, next)).toBe("invalid");
    expect(verifier.verify(totpAt(secret, new Date(now.getTime() + 120_000)), now)).toBe("invalid");
    expect(() => new TotpVerifier(Buffer.alloc(10))).toThrow(/16 bytes/);
  });
});

function adminHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return { "content-type": "application/json", authorization: `Bearer ${ADMIN_KEY}`, ...extra };
}

describe("admin gate", () => {
  it("needs the admin key plus a fresh TOTP code inside the window, and supports a session", async () => {
    const start = recentLocal("Europe/Berlin", 8, 40, 0);
    let nowMs = start + 5_000;
    const alerts = new MemoryAlerts();
    const fixture = await boot({
      adminWindow: EXAMPLE,
      adminTotpSecret: base32Decode(TEST_TOTP_SECRET),
      clock: () => new Date(nowMs),
      alerts,
    });
    const secret = base32Decode(TEST_TOTP_SECRET);
    const policy = callerPolicy(generatePrivateKey());
    const body = JSON.stringify({ client_id: "c1", policy });
    const create = (headers: Record<string, string>, clientId = "c1") =>
      fetch(`${fixture.url}/v1/admin/clients`, {
        method: "POST",
        headers,
        body: clientId === "c1" ? body : JSON.stringify({ client_id: clientId, policy }),
      });
    expect((await create(adminHeaders())).status).toBe(401);
    expect((await create(adminHeaders({ "x-caar-admin-totp": "123456" }))).status).toBe(401);
    const code = totpAt(secret, new Date(nowMs));
    expect((await create(adminHeaders({ "x-caar-admin-totp": code }))).status).toBe(201);
    const replay = await create(adminHeaders({ "x-caar-admin-totp": code }), "c2");
    expect(replay.status).toBe(401);
    expect(alerts.named("admin_totp_replayed")).toHaveLength(1);

    nowMs += 30_000;
    const session = await fetch(`${fixture.url}/v1/admin/session`, {
      method: "POST",
      headers: adminHeaders({ "x-caar-admin-totp": totpAt(secret, new Date(nowMs)) }),
    });
    expect(session.status).toBe(200);
    const token = ((await session.json()) as { session: string; expires_at: string }).session;
    const list = await fetch(`${fixture.url}/v1/admin/clients`, {
      headers: adminHeaders({ "x-caar-admin-session": token }),
    });
    expect(list.status).toBe(200);
    // A session does not work without the admin key.
    const noKey = await fetch(`${fixture.url}/v1/admin/clients`, { headers: { "x-caar-admin-session": token } });
    expect(noKey.status).toBe(404);

    // After the window closes the same key, code and session go to the decoy.
    nowMs = start + 5 * 60_000;
    const closed = await fetch(`${fixture.url}/v1/admin/clients`, {
      headers: adminHeaders({ "x-caar-admin-session": token, "x-caar-admin-totp": totpAt(secret, new Date(nowMs)) }),
    });
    expect(closed.status).toBe(404);
    expect(alerts.named("decoy_routed").some((item) => item.reason === "admin_outside_window")).toBe(true);
  });

  it("keeps CapCert issuance open 24/7 and decoys admin-key use outside the window", async () => {
    const alerts = new MemoryAlerts();
    let nowMs = recentLocal("Europe/Berlin", 8, 40, 20);
    const fixture = await boot({ adminWindow: EXAMPLE, clock: () => new Date(nowMs), alerts });
    const subject = generatePrivateKey();
    const apiKey = await adminCreateClient(fixture.url, "ten-exchange", callerPolicy(subject));
    nowMs += 10 * 3_600_000;
    expect((await postIssue(fixture.url, apiKey, subject, {})).status).toBe(201);
    const revoke = await fetch(`${fixture.url}/v1/revocations`, {
      method: "POST",
      headers: adminHeaders(),
      body: JSON.stringify({ cert_id: "x" }),
    });
    expect(revoke.status).toBe(404);
    expect(alerts.named("decoy_routed").map((item) => item.reason)).toContain("admin_outside_window");
    expect(JSON.stringify(alerts.events)).not.toContain(ADMIN_KEY);
  });
});

/** What a caller can see, without the parts that differ on every request. */
async function visible(response: Response): Promise<unknown> {
  const headers = [...response.headers.entries()].filter(([name]) => !["date", "x-request-id"].includes(name)).sort();
  return { status: response.status, headers, body: (await response.text()).replace(/"request_id":"[^"]*"/, "") };
}

describe("admin window secrecy", () => {
  it.each(["without", "with"])("gives callers without the admin key the same answer at any time, %s a decoy", async (mode) => {
    const inside = recentLocal("Europe/Berlin", 8, 40, 20);
    let nowMs = inside;
    const decoy = mode === "with" ? await startDecoy() : null;
    const fixture = await boot({
      adminWindow: EXAMPLE,
      adminTotpSecret: base32Decode(TEST_TOTP_SECRET),
      clock: () => new Date(nowMs),
      deception: { decoyUrl: decoy?.url ?? null, failureThreshold: 1_000 },
    });
    const totp = totpAt(base32Decode(TEST_TOTP_SECRET), new Date(nowMs));
    const created = await fetch(`${fixture.url}/v1/admin/clients`, {
      method: "POST",
      headers: adminHeaders({ "x-caar-admin-totp": totp }),
      body: JSON.stringify({ client_id: "c1", policy: callerPolicy(generatePrivateKey()) }),
    });
    expect(created.status).toBe(201);
    const clientKey = ((await created.json()) as { api_key: string }).api_key;

    const json = { "content-type": "application/json" };
    const probes: Array<[string, string, Record<string, string>]> = [];
    for (const auth of [{}, { authorization: "Bearer wrong-key-0123456789-abcdefgh" }, { authorization: `Bearer ${clientKey}` }]) {
      for (const extra of [{}, { "x-caar-admin-totp": totp }, { "x-caar-admin-session": "cas_guess" }]) {
        const headers = { ...json, ...auth, ...extra } as unknown as Record<string, string>;
        for (const path of ["/v1/admin", "/v1/admin/clients", "/v1/admin/audit", "/v1/admin/session", "/v1/admin/clients/c1/disable", "/v1/admin/nope"]) {
          for (const method of ["GET", "POST", "DELETE"]) {
            probes.push([method, path, headers]);
          }
        }
      }
      probes.push(["POST", "/v1/revocations", { ...json, ...auth } as unknown as Record<string, string>]);
    }
    const sweep = async (): Promise<unknown[]> => {
      const seen: unknown[] = [];
      for (const [method, path, headers] of probes) {
        seen.push(await visible(await fetch(`${fixture.url}${path}`, { method, headers, body: method === "POST" ? "{}" : undefined })));
      }
      return seen;
    };
    const open = await sweep();
    for (const later of [200_000, 6 * 3_600_000]) {
      nowMs = inside + later;
      expect(await sweep()).toEqual(open);
    }
  });

  it("counts failed admin attempts the same way outside the window", async () => {
    const alerts = new MemoryAlerts();
    const nowMs = recentLocal("Europe/Berlin", 8, 40, 20) + 3_600_000;
    const fixture = await boot({ adminWindow: EXAMPLE, clock: () => new Date(nowMs), alerts, deception: { failureThreshold: 3 } });
    for (let i = 0; i < 3; i += 1) {
      expect((await fetch(`${fixture.url}/v1/admin/clients`)).status).toBe(404);
    }
    expect(alerts.named("failure_threshold")).toHaveLength(1);
    expect(alerts.named("decoy_routed").map((item) => item.reason)).toEqual(Array(3).fill("admin_without_key"));
  });
});

describe("the decoy never fakes success for the operator", () => {
  it("answers the real admin key and every revocation with a plain 404", async () => {
    const decoy = await startDecoy();
    const alerts = new MemoryAlerts();
    let nowMs = recentLocal("Europe/Berlin", 8, 40, 20);
    const fixture = await boot({
      adminWindow: EXAMPLE,
      clock: () => new Date(nowMs),
      alerts,
      deception: { decoyUrl: decoy.url, failureThreshold: 2 },
    });
    const revoke = (headers: Record<string, string>) =>
      fetch(`${fixture.url}/v1/revocations`, { method: "POST", headers, body: JSON.stringify({ cert_id: "stolen" }) });
    nowMs += 3_600_000;
    for (const response of [
      await revoke(adminHeaders()),
      await fetch(`${fixture.url}/v1/admin/clients`, { headers: adminHeaders() }),
      await fetch(`${fixture.url}/v1/admin/keys/export`, { headers: adminHeaders() }),
    ]) {
      expect(response.status).toBe(404);
      expect(await response.json()).toMatchObject({ ok: false, error: "not_found" });
    }
    expect(decoy.seen).toHaveLength(0);
    expect(alerts.named("decoy_routed").map((item) => item.reason)).toEqual(["admin_outside_window", "admin_outside_window", "bait_path"]);

    // Flag this source, then try again with and without the real key.
    for (let i = 0; i < 2; i += 1) {
      await fetch(`${fixture.url}/v1/admin/clients`);
    }
    const proxied = decoy.seen.length;
    for (const headers of [adminHeaders(), { "content-type": "application/json", authorization: "Bearer a-client-key-0123456789" }]) {
      const response = await revoke(headers);
      expect(response.status).toBe(404);
      expect(await response.json()).toMatchObject({ ok: false });
    }
    for (const path of ["/V1/Revocations", "/v1/revocations/", "/x/../v1/revocations", "/v1/%2e/revocations"]) {
      // fetch() would tidy these, so send the raw path.
      const status = await new Promise<number>((resolve, reject) => {
        const { hostname, port } = new URL(fixture.url);
        const req = http.request({ hostname, port, path, method: "POST" }, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
        req.on("error", reject);
        req.end("{}");
      });
      expect(status).toBe(404);
    }
    expect(decoy.seen).toHaveLength(proxied);
    expect((await fetch(`${fixture.url}/v1/admin/clients`)).status).toBe(200); // a stranger still gets the decoy
  });
});

interface Captured {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

async function startDecoy(): Promise<{ url: string; seen: Captured[]; close(): Promise<void> }> {
  const seen: Captured[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      seen.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString() });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, decoy: true, keys: [] }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as { port: number };
  const handle = {
    url: `http://127.0.0.1:${address.port}`,
    seen,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
  open.push(handle);
  return handle;
}

describe("deception routing", () => {
  it("proxies bait paths and the decoy admin key server-side, without credentials", async () => {
    const decoy = await startDecoy();
    const alerts = new MemoryAlerts();
    const decoyKey = "decoy-admin-key-0123456789-abcdef";
    const fixture = await boot({
      alerts,
      deception: { decoyUrl: decoy.url, relayToken: "relay-token-123", decoyAdminKeyHash: hashApiKey(decoyKey, PEPPER) },
    });
    const bait = await fetch(`${fixture.url}/.env`, { headers: { authorization: "Bearer stolen-token-0123456789", "user-agent": "scanner/1" } });
    expect(bait.status).toBe(200);
    expect(bait.redirected).toBe(false);
    expect(await bait.json()).toEqual({ ok: true, decoy: true, keys: [] });
    expect(decoy.seen[0]?.url).toBe("/.env");
    expect(decoy.seen[0]?.headers.authorization).toBeUndefined();
    expect(decoy.seen[0]?.headers["x-caar-decoy-reason"]).toBe("bait_path");
    expect(decoy.seen[0]?.headers["x-caar-decoy-relay"]).toBe("relay-token-123");
    expect(decoy.seen[0]?.headers["x-caar-decoy-auth-fp"]).toMatch(/^[0-9a-f]{16}$/);
    expect(decoy.seen[0]?.headers["user-agent"]).toBe("scanner/1");

    const exported = await fetch(`${fixture.url}/v1/admin/keys/export`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer stolen-token-0123456789" },
      body: "{}",
    });
    expect(exported.status).toBe(200);
    expect(decoy.seen[1]?.method).toBe("POST");
    expect(decoy.seen[1]?.body).toBe("{}");

    const withDecoyKey = await fetch(`${fixture.url}/v1/admin/clients`, {
      headers: { authorization: `Bearer ${decoyKey}`, "x-caar-admin-totp": "123456", cookie: "a=b" },
    });
    expect(withDecoyKey.status).toBe(200);
    expect(decoy.seen[2]?.headers["x-caar-decoy-reason"]).toBe("decoy_admin_key");
    expect(decoy.seen[2]?.headers["x-caar-admin-totp"]).toBeUndefined();
    expect(decoy.seen[2]?.headers.cookie).toBeUndefined();
    expect(alerts.named("decoy_routed").map((item) => item.reason)).toEqual(["bait_path", "bait_path", "decoy_admin_key"]);
    expect(JSON.stringify(alerts.events)).not.toContain(decoyKey);
    expect(JSON.stringify(alerts.events)).not.toContain("stolen-token");
  });

  it("returns the normal 404 (and still alerts) with no decoy or a dead decoy", async () => {
    const alerts = new MemoryAlerts();
    const fixture = await boot({ alerts });
    const normal = await fetch(`${fixture.url}/nothing-here`);
    const bait = await fetch(`${fixture.url}/wp-login.php`);
    expect(bait.status).toBe(404);
    const a = (await normal.json()) as Record<string, unknown>;
    const b = (await bait.json()) as Record<string, unknown>;
    expect(Object.keys(b).sort()).toEqual(Object.keys(a).sort());
    expect({ ...b, request_id: "" }).toEqual({ ...a, request_id: "" });
    expect(bait.headers.get("content-type")).toBe(normal.headers.get("content-type"));
    expect(alerts.named("decoy_routed")).toHaveLength(1);

    const dead = await boot({ deception: { decoyUrl: "http://127.0.0.1:1", timeoutMs: 500 } });
    const fallback = await fetch(`${dead.url}/.git/config`);
    expect(fallback.status).toBe(404);
  });

  it("flags a source over the failure threshold and sends it to the decoy; public routes stay up", async () => {
    const alerts = new MemoryAlerts();
    const fixture = await boot({ alerts, deception: { failureThreshold: 3 } });
    const subject = generatePrivateKey();
    const apiKey = await adminCreateClient(fixture.url, "ten-exchange", callerPolicy(subject));
    for (let i = 0; i < 3; i += 1) {
      const bad = await postIssue(fixture.url, `cak_wrong-key-${i}-0123456789abcdef`, subject, {});
      expect(bad.status).toBe(401);
    }
    expect(alerts.named("failure_threshold")).toHaveLength(1);
    const flagged = await postIssue(fixture.url, apiKey, subject, {});
    expect(flagged.status).toBe(404);
    expect(alerts.named("decoy_routed").map((item) => item.reason)).toContain("flagged_source");
    expect((await fetch(`${fixture.url}/v1/trust`)).status).toBe(200);
    expect((await fetch(`${fixture.url}/health`)).status).toBe(200);
  });

  it("flags an API client after repeated CapCert PoP failures", async () => {
    const alerts = new MemoryAlerts();
    const fixture = await boot({ alerts, deception: { failureThreshold: 2 } });
    const subject = generatePrivateKey();
    const apiKey = await adminCreateClient(fixture.url, "ten-exchange", callerPolicy(subject));
    for (let i = 0; i < 2; i += 1) {
      expect((await postIssue(fixture.url, apiKey, subject, {}, { pop: false })).status).toBe(401);
    }
    expect(alerts.named("failure_threshold").map((item) => item.reason)).toContain("pop_invalid");
    expect((await postIssue(fixture.url, apiKey, subject, {})).status).toBe(404);
  });

  it("keeps failure tracking bounded", () => {
    const tracker = new FailureTracker(3, 60_000, 60_000, 100);
    for (let i = 0; i < 10_000; i += 1) {
      tracker.record(`ip:${i}`, 1_000);
    }
    expect(tracker.size).toBe(100);
    expect(tracker.record("x", 0)).toBe(false);
    expect(tracker.record("x", 1)).toBe(false);
    expect(tracker.record("x", 2)).toBe(true);
    expect(tracker.isFlagged("x", 3)).toBe(true);
    expect(tracker.isFlagged("x", 60_003)).toBe(false);
  });

  it("parses deception settings", () => {
    const hash = (token: string) => hashApiKey(token, PEPPER);
    expect(parseDeception({}, "production", hash).decoyUrl).toBeNull();
    expect(parseDeception({ CAAR_ISSUER_DECOY_URL: "http://decoy.railway.internal:8080/x" }, "production", hash).decoyUrl).toBe(
      "http://decoy.railway.internal:8080",
    );
    expect(() => parseDeception({ CAAR_ISSUER_DECOY_URL: "http://evil.example" }, "production", hash)).toThrow();
    expect(() => parseDeception({ CAAR_ISSUER_BAIT_PATHS: "relative" }, "production", hash)).toThrow();
    expect(parseDeception({ CAAR_ISSUER_BAIT_PATHS: "/Secret" }, "production", hash).baitPaths.has("/secret")).toBe(true);
  });
});

describe("alerts", () => {
  it("never blocks or fails a request, even when the webhook hangs or throws", async () => {
    const hanging = new WebhookAlerter({
      url: "https://hooks.example/alert",
      maxPerMinute: 10,
      timeoutMs: 60_000,
      service: "caar-issuer",
      logger: createLogger(() => {}),
      fetchImpl: () => new Promise<Response>(() => {}),
    });
    const fixture = await boot({ alerts: hanging });
    const started = Date.now();
    const bait = await fetch(`${fixture.url}/.env`);
    expect(bait.status).toBe(404);
    expect(Date.now() - started).toBeLessThan(2_000);

    const throwing = new WebhookAlerter({
      url: "https://hooks.example/alert",
      maxPerMinute: 10,
      timeoutMs: 1_000,
      service: "caar-issuer",
      logger: createLogger(() => {}),
      fetchImpl: () => {
        throw new Error("boom");
      },
    });
    const second = await boot({ alerts: throwing });
    expect((await fetch(`${second.url}/.env`)).status).toBe(404);
    expect(() => throwing.notify("x", {})).not.toThrow();
    await throwing.idle();
  });

  it("is rate-limited, Slack/Discord-compatible, and never logs the URL", async () => {
    const posts: Array<{ url: string; body: Record<string, unknown> }> = [];
    let nowMs = 0;
    const lines: string[] = [];
    const alerter = new WebhookAlerter({
      url: "https://hooks.example/T000/B000/secret-path",
      maxPerMinute: 2,
      timeoutMs: 1_000,
      service: "caar-issuer",
      logger: createLogger((line) => lines.push(line)),
      now: () => nowMs,
      fetchImpl: async (url, init) => {
        posts.push({ url: String(url), body: JSON.parse(String(init?.body)) as Record<string, unknown> });
        return new Response("ok");
      },
    });
    for (let i = 0; i < 5; i += 1) {
      alerter.notify("decoy_routed", { reason: "bait_path", n: i });
    }
    await alerter.idle();
    expect(posts).toHaveLength(2);
    expect(typeof posts[0]?.body.text).toBe("string");
    expect(posts[0]?.body.content).toBe(posts[0]?.body.text);
    expect(posts[0]?.body.username).toBe("caar-issuer");
    nowMs = 61_000;
    alerter.notify("decoy_routed", { reason: "bait_path" });
    await alerter.idle();
    expect(posts).toHaveLength(3);
    expect(String(posts[2]?.body.text)).toMatch(/3 suppressed/);
    expect(lines.join("\n")).not.toContain("secret-path");
  });

  it("requires https for the webhook in production", () => {
    expect(alertUrlFromEnv({}, "production")).toBeNull();
    expect(alertUrlFromEnv({ CAAR_ISSUER_ALERT_WEBHOOK_URL: "https://hooks.slack.com/services/x" }, "production")).toMatch(/^https:/);
    expect(() => alertUrlFromEnv({ CAAR_ISSUER_ALERT_WEBHOOK_URL: "http://hooks.example/x" }, "production")).toThrow();
  });
});
