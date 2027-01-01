/**
 * Admin time window.
 *
 * Admin API calls are accepted only while the wall clock in `timeZone` is
 * within `[start - skew, start + duration + skew)`. The start, duration, skew,
 * and zone are deployment settings. The window follows the zone's wall clock,
 * so it moves with daylight saving time. A start time inside a DST gap does
 * not occur that day; one inside a repeated hour occurs twice.
 */

import { ConfigError } from "./http-error.js";

export interface AdminWindow {
  /** `null` = always open (demo mode only). */
  startSeconds: number | null;
  durationSeconds: number;
  skewSeconds: number;
  timeZone: string;
}

/** Demo-mode fallback. Production has no default and must set every value. */
export const DEMO_ADMIN_WINDOW: AdminWindow = Object.freeze({
  startSeconds: 0,
  durationSeconds: 60,
  skewSeconds: 15,
  timeZone: "UTC",
});

const WINDOW_SETTINGS = [
  "CAAR_ISSUER_ADMIN_WINDOW",
  "CAAR_ISSUER_ADMIN_WINDOW_TZ",
  "CAAR_ISSUER_ADMIN_WINDOW_SECONDS",
  "CAAR_ISSUER_ADMIN_WINDOW_SKEW_SECONDS",
] as const;

const formatters = new Map<string, Intl.DateTimeFormat>();

function formatter(timeZone: string): Intl.DateTimeFormat {
  let item = formatters.get(timeZone);
  if (item === undefined) {
    item = new Intl.DateTimeFormat("en-US", {
      timeZone,
      hourCycle: "h23",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    formatters.set(timeZone, item);
  }
  return item;
}

/** Seconds since local midnight in `timeZone`. */
export function localSecondsOfDay(now: Date, timeZone: string): number {
  const parts = formatter(timeZone).formatToParts(now);
  const get = (type: string): number => Number(parts.find((part) => part.type === type)?.value ?? "0");
  return (get("hour") % 24) * 3600 + get("minute") * 60 + get("second");
}

/** Seconds left in the window at `now` (with skew), or 0 when closed. */
export function windowRemainingSeconds(window: AdminWindow, now: Date): number {
  if (window.startSeconds === null) {
    return Number.POSITIVE_INFINITY;
  }
  const tod = localSecondsOfDay(now, window.timeZone);
  const day = 86_400;
  const since = (tod - window.startSeconds + day) % day;
  const until = (window.startSeconds - tod + day) % day;
  const end = window.durationSeconds + window.skewSeconds;
  if (since < end) {
    return end - since;
  }
  if (until > 0 && until <= window.skewSeconds) {
    return until + end;
  }
  return 0;
}

export function windowOpen(window: AdminWindow, now: Date): boolean {
  return windowRemainingSeconds(window, now) > 0;
}

export function parseAdminWindow(env: NodeJS.ProcessEnv, mode: "production" | "demo"): AdminWindow {
  const raw = env.CAAR_ISSUER_ADMIN_WINDOW;
  if (raw === "always") {
    if (mode !== "demo") {
      throw new ConfigError("CAAR_ISSUER_ADMIN_WINDOW=always is demo-only");
    }
    return { ...DEMO_ADMIN_WINDOW, startSeconds: null };
  }
  if (mode === "production") {
    const missing = WINDOW_SETTINGS.filter((name) => !env[name]);
    if (missing.length > 0) {
      throw new ConfigError(`production mode requires ${missing.join(", ")}`);
    }
  }
  let startSeconds = DEMO_ADMIN_WINDOW.startSeconds;
  if (raw !== undefined && raw !== "") {
    const match = /^([01][0-9]|2[0-3]):([0-5][0-9])$/.exec(raw);
    if (match === null) {
      throw new ConfigError("CAAR_ISSUER_ADMIN_WINDOW must be HH:MM (24h) or, in demo mode, always");
    }
    startSeconds = Number(match[1]) * 3600 + Number(match[2]) * 60;
  }
  const timeZone = env.CAAR_ISSUER_ADMIN_WINDOW_TZ || DEMO_ADMIN_WINDOW.timeZone;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone }).format(0);
  } catch {
    throw new ConfigError("CAAR_ISSUER_ADMIN_WINDOW_TZ is not a known IANA time zone");
  }
  const durationSeconds = intOr(env.CAAR_ISSUER_ADMIN_WINDOW_SECONDS, DEMO_ADMIN_WINDOW.durationSeconds, 10, 3_600, "CAAR_ISSUER_ADMIN_WINDOW_SECONDS");
  const skewSeconds = intOr(env.CAAR_ISSUER_ADMIN_WINDOW_SKEW_SECONDS, DEMO_ADMIN_WINDOW.skewSeconds, 0, 120, "CAAR_ISSUER_ADMIN_WINDOW_SKEW_SECONDS");
  return { startSeconds, durationSeconds, skewSeconds, timeZone };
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

export function describeWindow(window: AdminWindow): Record<string, unknown> {
  if (window.startSeconds === null) {
    return { always_open: true };
  }
  const hh = String(Math.floor(window.startSeconds / 3600)).padStart(2, "0");
  const mm = String(Math.floor((window.startSeconds % 3600) / 60)).padStart(2, "0");
  return {
    start: `${hh}:${mm}`,
    time_zone: window.timeZone,
    duration_seconds: window.durationSeconds,
    skew_seconds: window.skewSeconds,
  };
}
