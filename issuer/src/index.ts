/**
 * CapCert issuer entrypoint. Listens on 0.0.0.0 and process.env.PORT.
 * Secrets stay in the environment; this file does not print them.
 */

import { LISTEN_HOST, loadConfig } from "./config.js";
import { ConfigError } from "./http-error.js";
import { createLogger } from "./log.js";
import { demoCallerPolicy, DEMO_CLIENT_ID } from "./demo.js";
import { buildRuntime } from "./runtime.js";
import { createServer } from "./server.js";
import { openStore } from "./store.js";

function exitConfig(err: unknown): never {
  const message = err instanceof ConfigError ? err.message : "issuer configuration was rejected";
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

async function main(): Promise<void> {
  const logger = createLogger();
  const config = loadConfig(process.env, logger);
  const store = await openStore({
    kind: config.storeKind,
    databaseUrl: config.databaseUrl,
    ssl: config.pgSsl,
    maxTtlCeiling: config.maxTtlSeconds,
  });
  try {
    await store.migrate();
  } catch (err) {
    logger.error("migrate_failed", {
      name: err instanceof Error ? err.name : "Error",
      code: typeof err === "object" && err !== null && "code" in err ? String((err as { code: unknown }).code) : undefined,
    });
    await store.close();
    process.exit(1);
  }
  if (config.demoClientKeyHash !== null) {
    await store.upsertDemoClient({
      clientId: DEMO_CLIENT_ID,
      keyHash: config.demoClientKeyHash,
      policy: demoCallerPolicy(config.maxTtlSeconds),
    });
    logger.info("demo_client_ready", { client_id: DEMO_CLIENT_ID });
  }
  const runtime = await buildRuntime(config, store, logger);
  const server = createServer(runtime);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(config.port, LISTEN_HOST, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  logger.info("listening", {
    host: LISTEN_HOST,
    port: config.port,
    mode: config.mode,
    party_id: config.partyId,
    epoch: config.epoch,
    active_key_id: config.keys.activeKeyId,
    demo_tools: config.demoTools,
  });

  const shutdown = (signal: string): void => {
    logger.info("shutdown", { signal });
    server.close(() => {
      void store.close().finally(() => process.exit(0));
    });
    setTimeout(() => process.exit(0), 5_000).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

main().catch((err: unknown) => {
  if (err instanceof ConfigError) {
    exitConfig(err);
  }
  process.stderr.write("issuer failed to start\n");
  process.exit(1);
});
