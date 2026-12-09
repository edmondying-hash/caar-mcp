/**
 * Async webhook alerts (Slack- and Discord-compatible JSON).
 *
 * `notify` returns at once. Delivery runs in the background with a timeout,
 * never throws into a request, and is rate limited: past the per-minute cap,
 * alerts are counted and the count rides on the next delivered alert. The
 * webhook URL is a secret and is never logged.
 */

import { ConfigError } from "./http-error.js";
import type { Logger } from "./log.js";

export interface AlertSink {
  notify(event: string, fields: Record<string, unknown>): void;
  /** Resolves when queued deliveries have settled (tests). */
  idle(): Promise<void>;
}

export interface AlertOptions {
  url: string | null;
  maxPerMinute: number;
  timeoutMs: number;
  service: string;
  logger: Logger;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

const SAFE = /[^\u0020-\u007e]/g;

function clean(value: unknown, max = 200): string {
  const text = typeof value === "string" ? value : JSON.stringify(value) ?? "";
  return text.replace(SAFE, "?").slice(0, max);
}

export class WebhookAlerter implements AlertSink {
  private windowStart = 0;
  private sentInWindow = 0;
  private suppressed = 0;
  private readonly pending = new Set<Promise<void>>();
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;

  constructor(private readonly options: AlertOptions) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.now = options.now ?? Date.now;
  }

  notify(event: string, fields: Record<string, unknown>): void {
    try {
      this.options.logger.info("alert", { alert: event, ...fields });
      if (this.options.url === null) {
        return;
      }
      const now = this.now();
      if (now - this.windowStart >= 60_000) {
        this.windowStart = now;
        this.sentInWindow = 0;
      }
      if (this.sentInWindow >= this.options.maxPerMinute || this.pending.size >= 32) {
        this.suppressed += 1;
        return;
      }
      this.sentInWindow += 1;
      const suppressed = this.suppressed;
      this.suppressed = 0;
      const lines = Object.entries(fields).map(([key, value]) => `${clean(key, 40)}=${clean(value)}`);
      let text = `[${this.options.service}] ${clean(event, 60)}${lines.length ? `: ${lines.join(" ")}` : ""}`;
      if (suppressed > 0) {
        text += ` (+${suppressed} suppressed)`;
      }
      text = text.slice(0, 1_900);
      const body = JSON.stringify({ text, content: text, username: this.options.service });
      const task = this.deliver(body).finally(() => {
        this.pending.delete(task);
      });
      this.pending.add(task);
    } catch {
      // Alerts never fail a request.
    }
  }

  private async deliver(body: string): Promise<void> {
    await new Promise<void>((resolve) => setImmediate(resolve));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.options.timeoutMs);
    timer.unref?.();
    try {
      const response = await this.fetchImpl(this.options.url as string, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body,
        signal: controller.signal,
        redirect: "error",
      });
      if (!response.ok) {
        this.options.logger.error("alert_failed", { status: response.status });
      }
      await response.body?.cancel().catch(() => undefined);
    } catch {
      this.options.logger.error("alert_failed", { status: "network" });
    } finally {
      clearTimeout(timer);
    }
  }

  async idle(): Promise<void> {
    while (this.pending.size > 0) {
      await Promise.allSettled([...this.pending]);
    }
  }
}

export function alertUrlFromEnv(env: NodeJS.ProcessEnv, mode: "production" | "demo"): string | null {
  const raw = env.CAAR_ISSUER_ALERT_WEBHOOK_URL;
  if (raw === undefined || raw === "") {
    return null;
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ConfigError("CAAR_ISSUER_ALERT_WEBHOOK_URL is not a URL");
  }
  const local = url.hostname === "127.0.0.1" || url.hostname === "localhost";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && (local || mode === "demo"))) {
    throw new ConfigError("CAAR_ISSUER_ALERT_WEBHOOK_URL must be https");
  }
  return url.toString();
}
