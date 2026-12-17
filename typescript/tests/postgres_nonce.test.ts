import pg from "pg";
import { beforeEach, describe, expect, it } from "vitest";
import { PostgresNonceStore } from "../src/index.js";
import { Clock, NOW } from "./helpers.js";

const databaseUrl = process.env.DATABASE_URL;

function tableFor(name: string): string {
  const safe = name.replace(/[^A-Za-z0-9_$]/g, "_");
  return `caar_nct_${safe}`.slice(0, 63);
}

async function connect(): Promise<pg.Client> {
  const client = new pg.Client({ connectionString: databaseUrl });
  await client.connect();
  return client;
}

describe.skipIf(databaseUrl === undefined)("postgres nonce store", () => {
  beforeEach(async () => {
    // Drop the whole caar_nct_* family so runs are repeatable even after an
    // aborted one, mirroring the Python test suite's cleanup.
    const client = await connect();
    try {
      const rows = await client.query(
        "SELECT tablename FROM pg_tables" +
          " WHERE schemaname = current_schema() AND LEFT(tablename, 9) = 'caar_nct_'",
      );
      for (const row of rows.rows as { tablename: string }[]) {
        await client.query(`DROP TABLE IF EXISTS "${row.tablename}"`);
      }
    } finally {
      await client.end();
    }
  });

  it("rejects a replayed nonce across a new store instance", async () => {
    const table = tableFor("restart");
    const clock = new Clock(NOW);

    const firstClient = await connect();
    const first = new PostgresNonceStore(firstClient, { table, now: clock.now });
    expect(await first.checkAndRecord("nonce-restart", clock.now())).toBe(true);
    await firstClient.end();

    // Simulated second host: new store instance, new connection, same database.
    const secondClient = await connect();
    const second = new PostgresNonceStore(secondClient, { table, now: clock.now });
    expect(await second.checkAndRecord("nonce-restart", clock.now())).toBe(false);
    expect(await second.checkAndRecord("nonce-other", clock.now())).toBe(true);
    await secondClient.end();
  });

  it("creates the issued_at index", async () => {
    const table = tableFor("index");
    const client = await connect();
    try {
      const store = new PostgresNonceStore(client, { table, now: () => NOW });
      expect(await store.checkAndRecord("index-nonce", NOW)).toBe(true);
      const rows = await client.query(
        "SELECT indexname FROM pg_indexes WHERE tablename = $1",
        [table],
      );
      expect(rows.rows.map((r: { indexname: string }) => r.indexname)).toContain(
        `${table}_issued_at_idx`,
      );
    } finally {
      await client.end();
    }
  });

  it("allows exactly one winner across 8 concurrent writers", async () => {
    const table = tableFor("concurrent");
    // Warm up the table first, exactly like the SQLite concurrency test.
    const warmClient = await connect();
    const warm = new PostgresNonceStore(warmClient, { table, now: () => NOW });
    expect(await warm.checkAndRecord("warmup", new Date(NOW.getTime() - 1000))).toBe(true);
    await warmClient.end();

    const accepted = await Promise.all(
      Array.from({ length: 8 }, async () => {
        const client = await connect();
        try {
          const store = new PostgresNonceStore(client, { table, now: () => NOW });
          return await store.checkAndRecord("same-nonce", NOW);
        } finally {
          await client.end();
        }
      }),
    );

    expect(accepted.filter(Boolean)).toHaveLength(1);
    expect(accepted.filter((a) => !a)).toHaveLength(7);
    const after = await connect();
    try {
      const store = new PostgresNonceStore(after, { table, now: () => NOW });
      expect(await store.checkAndRecord("same-nonce", NOW)).toBe(false);
    } finally {
      await after.end();
    }
  });

  it("works with a node-postgres pool", async () => {
    const table = tableFor("pool");
    const clock = new Clock(NOW);
    const pool = new pg.Pool({ connectionString: databaseUrl, max: 2 });
    try {
      const store = new PostgresNonceStore(pool, { table, now: clock.now });
      expect(await store.checkAndRecord("pooled-nonce", clock.now())).toBe(true);
      expect(await store.checkAndRecord("pooled-nonce", clock.now())).toBe(false);
      expect(await store.checkAndRecord("pooled-other", clock.now())).toBe(true);
    } finally {
      await pool.end();
    }
  });

  it("prunes rows outside the freshness window", async () => {
    const table = tableFor("prune");
    const clock = new Clock(NOW);
    const client = await connect();
    try {
      const store = new PostgresNonceStore(client, {
        table,
        windowMs: 300_000,
        now: clock.now,
      });
      expect(await store.checkAndRecord("aged", NOW)).toBe(true);
      clock.advanceMs(301_000);
      expect(await store.checkAndRecord("fresh", clock.now())).toBe(true);
      // The aged row was pruned, so the nonce can be recorded again at the new time.
      expect(await store.checkAndRecord("aged", clock.now())).toBe(true);
    } finally {
      await client.end();
    }
  });
});

describe("postgres nonce store validation (no database needed)", () => {
  it("rejects invalid table names and windows", () => {
    const noop = { query: async () => ({}) };
    for (const bad of ["", "1abc", "bad;drop", "two words", "a".repeat(64)]) {
      expect(() => new PostgresNonceStore(noop, { table: bad })).toThrow(RangeError);
    }
    expect(() => new PostgresNonceStore(noop, { windowMs: 0 })).toThrow(RangeError);
    expect(() => new PostgresNonceStore(noop, { windowMs: Number.NaN })).toThrow(RangeError);
  });
});
