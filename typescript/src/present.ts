/**
 * Presentation bundles and the verified-artifact cache (`caar.present/v1`).
 *
 * A v1 hop names its CapCerts and its parent hop by SHA-256 digest. The
 * artifacts travel separately, in a presentation:
 *
 *     {"v": "caar.present/v1", "capcerts": [<CapCert>, ...], "hops": ["<token>", ...]}
 *
 * A presentation is unsigned. Every item is self-authenticating and is looked
 * up only by the digest of its own bytes, so swapping an item changes its
 * digest and it can never answer for another reference.
 *
 * `ArtifactCache` stores canonical bytes of artifacts that already verified,
 * keyed by computed digest, and parses a fresh copy on every read. It is
 * bounded by count, bytes per artifact, and a TTL that never outlives the
 * artifact. A hit is storage, not a verification result: every use re-checks
 * the CapCert and the hop signature.
 */

import { canonicalize, sha256B64u } from "./canonical.js";
import type { CapCert } from "./capcert.js";
import { Malformed } from "./errors.js";
import { b64uDecode, b64uEncode } from "./keys.js";

export const PRESENT_VERSION = "caar.present/v1" as const;
export const PRESENT_HEADER = "X-CAAR-Present" as const;
export const MAX_TOKEN_CHARS = 32768;
export const MAX_CAPCERT_BYTES = 65536;
export const MAX_PRESENT_CAPCERTS = 16;
export const MAX_PRESENT_HOPS = 8;
export const MAX_PRESENT_BYTES = MAX_PRESENT_CAPCERTS * MAX_CAPCERT_BYTES;
export const KIND_CAPCERT = "capcert" as const;
export const KIND_HOP = "hop" as const;
const TOKEN_RE = /^[A-Za-z0-9_.-]+$/;

export interface PresentationWire {
  v: typeof PRESENT_VERSION;
  capcerts?: CapCert[];
  hops?: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Unpadded base64url SHA-256 of the JCS bytes of the whole CapCert, signature included. */
export function capcertDigest(cert: unknown): string {
  if (!isPlainObject(cert)) {
    throw new Malformed("CapCert must be an object");
  }
  return sha256B64u(canonicalize(cert));
}

/** Unpadded base64url SHA-256 of the ASCII bytes of a hop token. */
export function tokenDigest(token: unknown): string {
  if (typeof token !== "string" || !token || token.length > MAX_TOKEN_CHARS || !TOKEN_RE.test(token)) {
    throw new Malformed("hop token must be ASCII base64url segments");
  }
  return sha256B64u(Buffer.from(token, "ascii"));
}

export function ref(kind: string, digest: string): string {
  return `${kind}:${digest}`;
}

/** Parsed presentation, indexed by computed digest. */
export class Presentation {
  readonly capcerts: Map<string, Buffer>;
  readonly hops: Map<string, string>;

  constructor(capcerts?: Map<string, Buffer>, hops?: Map<string, string>) {
    this.capcerts = new Map(capcerts ?? []);
    this.hops = new Map(hops ?? []);
  }

  capcert(digest: string): CapCert | null {
    const raw = this.capcerts.get(digest);
    return raw === undefined ? null : (JSON.parse(raw.toString("utf-8")) as CapCert);
  }

  hop(digest: string): string | null {
    return this.hops.get(digest) ?? null;
  }

  toJSON(): PresentationWire {
    const body: PresentationWire = { v: PRESENT_VERSION };
    if (this.capcerts.size > 0) {
      body.capcerts = [...this.capcerts.values()].map((raw) => JSON.parse(raw.toString("utf-8")) as CapCert);
    }
    if (this.hops.size > 0) {
      body.hops = [...this.hops.values()];
    }
    return body;
  }
}

/** Wire presentation for `capcerts` and parent `hops`. Duplicates are dropped. */
export function buildPresentation(capcerts: Iterable<CapCert> = [], hops: Iterable<string> = []): PresentationWire {
  const certs = new Map<string, Buffer>();
  for (const cert of capcerts) {
    const raw = canonicalize(cert);
    if (raw.length > MAX_CAPCERT_BYTES) {
      throw new Malformed("CapCert exceeds the presentation size limit");
    }
    const digest = sha256B64u(raw);
    if (!certs.has(digest)) {
      certs.set(digest, raw);
    }
  }
  const tokens = new Map<string, string>();
  for (const token of hops) {
    const digest = tokenDigest(token);
    if (!tokens.has(digest)) {
      tokens.set(digest, token);
    }
  }
  if (certs.size > MAX_PRESENT_CAPCERTS || tokens.size > MAX_PRESENT_HOPS) {
    throw new Malformed("presentation carries too many artifacts");
  }
  return new Presentation(certs, tokens).toJSON();
}

/** Strictly parse a wire presentation and index it by computed digest. */
export function parsePresentation(value: unknown): Presentation {
  if (value === null || value === undefined) {
    return new Presentation();
  }
  if (value instanceof Presentation) {
    return value;
  }
  if (!isPlainObject(value)) {
    throw new Malformed("presentation must be an object");
  }
  if (value.v !== PRESENT_VERSION) {
    throw new Malformed("unsupported presentation version");
  }
  const unknown = Object.keys(value).filter((key) => !["v", "capcerts", "hops"].includes(key));
  if (unknown.length > 0) {
    throw new Malformed(`presentation has unknown fields: ${unknown.sort().join(", ")}`);
  }
  const rawCerts = value.capcerts ?? [];
  const rawHops = value.hops ?? [];
  if (!Array.isArray(rawCerts) || !Array.isArray(rawHops)) {
    throw new Malformed("presentation capcerts and hops must be lists");
  }
  if (rawCerts.length > MAX_PRESENT_CAPCERTS || rawHops.length > MAX_PRESENT_HOPS) {
    throw new Malformed("presentation carries too many artifacts");
  }
  const certs = new Map<string, Buffer>();
  for (const cert of rawCerts) {
    if (!isPlainObject(cert)) {
      throw new Malformed("presentation capcerts must be objects");
    }
    const raw = canonicalize(cert);
    if (raw.length > MAX_CAPCERT_BYTES) {
      throw new Malformed("CapCert exceeds the presentation size limit");
    }
    certs.set(sha256B64u(raw), raw);
  }
  const tokens = new Map<string, string>();
  for (const token of rawHops) {
    tokens.set(tokenDigest(token), token as string);
  }
  return new Presentation(certs, tokens);
}

/** `X-CAAR-Present` value: unpadded base64url of the JCS presentation. */
export function encodePresentHeader(presentation: PresentationWire): string {
  parsePresentation(presentation);
  return b64uEncode(canonicalize(presentation));
}

export function decodePresentHeader(header: unknown): PresentationWire {
  if (typeof header !== "string" || header.length > Math.floor((MAX_PRESENT_BYTES * 4) / 3) + 4) {
    throw new Malformed("X-CAAR-Present is too large");
  }
  const raw = b64uDecode(header, PRESENT_HEADER);
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  } catch {
    throw new Malformed("X-CAAR-Present is not JSON");
  }
  if (!isPlainObject(value) || !canonicalize(value).equals(raw)) {
    throw new Malformed("X-CAAR-Present is not RFC 8785 JSON");
  }
  parsePresentation(value);
  return value as unknown as PresentationWire;
}

/** Storage the verifier uses. Implementations must key by computed digest. */
export interface ArtifactStore {
  getCapcert(digest: string, now: Date): CapCert | null;
  getHop(digest: string, now: Date): string | null;
  putCapcert(cert: CapCert, options: { expiresAt: Date; now: Date }): boolean;
  putHop(token: string, options: { expiresAt: Date; now: Date }): boolean;
}

export interface ArtifactCacheOptions {
  maxEntries?: number;
  maxArtifactBytes?: number;
  maxTtlMs?: number;
}

/** Bounded LRU of verified CapCerts and hop tokens, keyed by computed digest. */
export class ArtifactCache implements ArtifactStore {
  readonly maxEntries: number;
  readonly maxArtifactBytes: number;
  readonly maxTtlMs: number;
  private readonly tables: Record<string, Map<string, { raw: Buffer; expires: number }>> = {
    [KIND_CAPCERT]: new Map(),
    [KIND_HOP]: new Map(),
  };

  constructor(options: ArtifactCacheOptions = {}) {
    const { maxEntries = 1024, maxArtifactBytes = MAX_CAPCERT_BYTES, maxTtlMs = 60 * 60 * 1000 } = options;
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
      throw new Malformed("maxEntries must be a positive integer");
    }
    if (!Number.isSafeInteger(maxArtifactBytes) || maxArtifactBytes < 1) {
      throw new Malformed("maxArtifactBytes must be a positive integer");
    }
    if (typeof maxTtlMs !== "number" || !(maxTtlMs > 0)) {
      throw new Malformed("maxTtlMs must be positive");
    }
    this.maxEntries = maxEntries;
    this.maxArtifactBytes = maxArtifactBytes;
    this.maxTtlMs = maxTtlMs;
  }

  private get(kind: string, digest: string, now: Date): Buffer | null {
    const table = this.tables[kind]!;
    const entry = table.get(digest);
    if (entry === undefined) {
      return null;
    }
    if (now.getTime() >= entry.expires) {
      table.delete(digest);
      return null;
    }
    table.delete(digest);
    table.set(digest, entry);
    return entry.raw;
  }

  /** @internal Exposed for tests: refuses a digest that is not the digest of `raw`. */
  put(kind: string, digest: string, raw: Buffer, options: { expiresAt: Date; now: Date }): boolean {
    const nowMs = options.now.getTime();
    const expires = Math.min(options.expiresAt.getTime(), nowMs + this.maxTtlMs);
    if (raw.length > this.maxArtifactBytes || expires <= nowMs) {
      return false;
    }
    if (sha256B64u(raw) !== digest) {
      throw new Malformed("artifact digest does not match its bytes");
    }
    const table = this.tables[kind]!;
    table.delete(digest);
    table.set(digest, { raw: Buffer.from(raw), expires });
    while (table.size > this.maxEntries) {
      const oldest = table.keys().next().value as string;
      table.delete(oldest);
    }
    return true;
  }

  getCapcert(digest: string, now: Date): CapCert | null {
    const raw = this.get(KIND_CAPCERT, digest, now);
    return raw === null ? null : (JSON.parse(raw.toString("utf-8")) as CapCert);
  }

  getHop(digest: string, now: Date): string | null {
    const raw = this.get(KIND_HOP, digest, now);
    return raw === null ? null : raw.toString("ascii");
  }

  putCapcert(cert: CapCert, options: { expiresAt: Date; now: Date }): boolean {
    const raw = canonicalize(cert);
    return this.put(KIND_CAPCERT, sha256B64u(raw), raw, options);
  }

  putHop(token: string, options: { expiresAt: Date; now: Date }): boolean {
    return this.put(KIND_HOP, tokenDigest(token), Buffer.from(token, "ascii"), options);
  }

  get size(): number {
    return this.tables[KIND_CAPCERT]!.size + this.tables[KIND_HOP]!.size;
  }

  clear(): void {
    this.tables[KIND_CAPCERT]!.clear();
    this.tables[KIND_HOP]!.clear();
  }
}
