import assert from "node:assert/strict";
import { test } from "node:test";
import { Alerter, createDecoy, fakeResponse, loggedHeaders } from "../src/server.js";

async function start(env = {}, extra = {}) {
  const lines = [];
  const posts = [];
  const { server, alerter } = createDecoy({
    env: { DECOY_DELAY_MS: "0", ...env },
    write: (line) => lines.push(JSON.parse(line)),
    fetchImpl: async (url, init) => {
      posts.push({ url: String(url), body: JSON.parse(init.body) });
      return new Response("ok");
    },
    ...extra,
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, lines, posts, alerter, close: () => new Promise((resolve) => server.close(resolve)) };
}

test("logs every request as structured JSON and redacts credentials", async () => {
  const d = await start({ DECOY_RELAY_TOKEN: "relay-1", DECOY_ALERT_WEBHOOK_URL: "https://hooks.example/x" });
  try {
    const res = await fetch(`${d.url}/v1/admin/clients?x=1`, {
      headers: {
        authorization: "Bearer secret-token-0123456789",
        "user-agent": "curl/8",
        "x-caar-decoy-relay": "relay-1",
        "x-caar-decoy-source-ip": "203.0.113.9",
        "x-caar-decoy-reason": "admin_outside_window",
        "x-caar-decoy-auth-fp": "0123456789abcdef",
      },
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.clients.length, 2);
    const hit = d.lines.find((line) => line.event === "decoy_hit");
    assert.equal(hit.ip, "203.0.113.9");
    assert.equal(hit.ip_source, "issuer");
    assert.equal(hit.reason, "admin_outside_window");
    assert.equal(hit.path, "/v1/admin/clients");
    assert.equal(hit.query, "?x=1");
    assert.equal(hit.user_agent, "curl/8");
    assert.equal(typeof hit.duration_ms, "number");
    assert.match(hit.headers.authorization, /^\[redacted sha256:[0-9a-f]{16}\]$/);
    assert.ok(!JSON.stringify(d.lines).includes("secret-token"));
    assert.ok(!JSON.stringify(d.lines).includes("relay-1"));
    await d.alerter.idle();
    assert.equal(d.posts.length, 1);
    assert.equal(d.posts[0].body.username, "caar-decoy");
    assert.equal(d.posts[0].body.text, d.posts[0].body.content);
  } finally {
    await d.close();
  }
});

test("ignores relayed IPs without the relay token", async () => {
  const d = await start({ DECOY_RELAY_TOKEN: "relay-1" });
  try {
    await fetch(`${d.url}/.env`, { headers: { "x-caar-decoy-source-ip": "198.51.100.1", "x-caar-decoy-relay": "wrong" } });
    const hit = d.lines.find((line) => line.event === "decoy_hit");
    assert.notEqual(hit.ip, "198.51.100.1");
    assert.equal(hit.reason, "direct");
  } finally {
    await d.close();
  }
});

test("serves canary credentials and fake key material, never real keys", async () => {
  const d = await start({ DECOY_CANARY_AWS_ACCESS_KEY_ID: "AKIACANARY0000000000", DECOY_CANARY_AWS_SECRET_ACCESS_KEY: "canary-secret" });
  try {
    const env = await (await fetch(`${d.url}/.env`)).text();
    assert.match(env, /AWS_ACCESS_KEY_ID=AKIACANARY0000000000/);
    const keys = await (await fetch(`${d.url}/v1/admin/keys/export`, { method: "POST" })).json();
    assert.match(keys.keys[0].encrypted_pkcs8_pem, /BEGIN ENCRYPTED PRIVATE KEY/);
    const cert = await (await fetch(`${d.url}/v1/capcerts`, { method: "POST", body: "{}" })).json();
    assert.equal(cert.ok, true);
    const missing = await fetch(`${d.url}/nothing`);
    assert.equal(missing.status, 404);
  } finally {
    await d.close();
  }
});

test("alerts are rate-limited and never block", async () => {
  let now = 0;
  const posts = [];
  const alerter = new Alerter({ url: "https://hooks.example/x", maxPerMinute: 2, now: () => now, fetchImpl: async (_u, init) => { posts.push(JSON.parse(init.body)); return new Response("ok"); }, log: () => {} });
  for (let i = 0; i < 5; i += 1) alerter.notify("decoy_hit", { i });
  await alerter.idle();
  assert.equal(posts.length, 2);
  now = 61_000;
  alerter.notify("decoy_hit", {});
  await alerter.idle();
  assert.match(posts[2].text, /3 suppressed/);
  const hanging = new Alerter({ url: "https://hooks.example/x", fetchImpl: () => new Promise(() => {}), timeoutMs: 50, log: () => {} });
  const d = await start({}, { alerter: hanging });
  try {
    const started = Date.now();
    assert.equal((await fetch(`${d.url}/admin`)).status, 200);
    assert.ok(Date.now() - started < 2_000);
  } finally {
    await d.close();
  }
});

test("helpers", () => {
  assert.equal(loggedHeaders({ cookie: "a=b", accept: "x" }).accept, "x");
  assert.match(loggedHeaders({ cookie: "a=b" }).cookie, /redacted/);
  assert.equal(fakeResponse("GET", "/health", {}, "r").status, 200);
});
