/**
 * UTC timestamps. Wire format is RFC 3339 with a `Z` suffix and second resolution.
 */

import { Malformed } from "./errors.js";

const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/;

export function utcNow(): Date {
  return new Date();
}

export function ensureUtc(value: unknown, what: string): Date {
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new Malformed(`${what} must be a valid Date`);
  }
  return new Date(value.getTime());
}

/** Format `value` as RFC 3339 UTC with second resolution (matching Python's format_time). */
export function formatTime(value: Date): string {
  const date = ensureUtc(value, "timestamp");
  const truncated = new Date(Math.floor(date.getTime() / 1000) * 1000);
  return truncated.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function parseTime(value: unknown, what: string): Date {
  if (typeof value !== "string" || !value) {
    throw new Malformed(`${what} must be an RFC 3339 string`);
  }
  const match = RFC3339_RE.exec(value);
  if (!match) {
    throw new Malformed(`${what} is not RFC 3339`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const tz = match[8];
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    throw new Malformed(`${what} is not a valid RFC 3339 timestamp`);
  }
  // Reject calendar rollovers like 2026-02-30.
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    throw new Malformed(`${what} is not a valid calendar date`);
  }
  if (tz !== "Z") {
    const offsetHours = Number(tz.slice(1, 3));
    const offsetMinutes = Number(tz.slice(4, 6));
    if (offsetHours > 23 || offsetMinutes > 59) {
      throw new Malformed(`${what} has an invalid timezone offset`);
    }
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    throw new Malformed(`${what} is not RFC 3339`);
  }
  return parsed;
}
