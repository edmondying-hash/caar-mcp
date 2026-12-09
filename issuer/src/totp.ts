/**
 * RFC 6238 TOTP (HMAC-SHA1, 30-second steps, 6 digits) with replay refusal.
 *
 * A code is accepted for the current step or one step either side. Once a
 * step is used, it and every earlier step are refused, so the same code
 * cannot be replayed. The record is in memory; the issuer runs one replica.
 */

import { createHmac, timingSafeEqual } from "node:crypto";
import { ConfigError } from "./http-error.js";

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Decode(text: string): Buffer {
  const clean = text.replace(/[\s=-]/g, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const char of clean) {
    const index = BASE32.indexOf(char);
    if (index < 0) {
      throw new ConfigError("TOTP secret must be base32");
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function base32Encode(raw: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of raw) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32[(value << (5 - bits)) & 31];
  }
  return out;
}

/** HOTP value (RFC 4226) for one counter. */
export function hotp(secret: Buffer, counter: number, digits = 6): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", secret).update(message).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) | (digest[offset + 1]! << 16) | (digest[offset + 2]! << 8) | digest[offset + 3]!;
  return String(binary % 10 ** digits).padStart(digits, "0");
}

export function totpAt(secret: Buffer, at: Date, step = 30, digits = 6): string {
  return hotp(secret, Math.floor(at.getTime() / 1000 / step), digits);
}

export class TotpVerifier {
  private lastStep = -1;

  constructor(
    private readonly secret: Buffer,
    private readonly stepSeconds = 30,
    private readonly window = 1,
  ) {
    if (secret.length < 16) {
      throw new ConfigError("CAAR_ISSUER_ADMIN_TOTP_SECRET must decode to at least 16 bytes (26+ base32 characters)");
    }
  }

  /** "ok", "invalid", or "replayed". A replayed code never succeeds. */
  verify(code: string | undefined, now: Date): "ok" | "invalid" | "replayed" {
    if (code === undefined || !/^[0-9]{6}$/.test(code)) {
      return "invalid";
    }
    const current = Math.floor(now.getTime() / 1000 / this.stepSeconds);
    for (let offset = -this.window; offset <= this.window; offset += 1) {
      const step = current + offset;
      const expected = Buffer.from(hotp(this.secret, step));
      if (timingSafeEqual(expected, Buffer.from(code))) {
        if (step <= this.lastStep) {
          return "replayed";
        }
        this.lastStep = step;
        return "ok";
      }
    }
    return "invalid";
  }
}
